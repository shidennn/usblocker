"""Platform-independent virtual filesystem backend (`VaultFS`) over an OpenVault.

Translates standard filesystem operations (stat, listdir, open, create, read,
write, truncate, rename, mkdir, rmdir, unlink) directly into format-v1 encrypted
`.mlf` blobs and atomic `vault.mlv` commits — with zero plaintext written to disk.
"""

from __future__ import annotations

import os
import threading
import time
import unicodedata
from dataclasses import dataclass, replace
from pathlib import Path

from mlref import fsops, pathsafe
from mlref import rng as _rng
from mlref import vault as _vault
from mlref.constants import ATTR_MASK, PRODUCTION_POLICY, KdfPolicy
from mlref.errors import PathError, StateError
from mlref.fsops import Layout
from mlref.manifest import DirEntry, FileEntry
from mlref.vault import Credentials, OpenVault

from .rblob import RandomAccessBlob

FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_ARCHIVE = 0x20


def _now_ns() -> int:
    return time.time_ns()


@dataclass(frozen=True)
class VfsStat:
    path: str  # "" for root, canonical manifest path otherwise
    is_dir: bool
    size: int
    mtime_ns: int
    attrs: int


@dataclass
class _SharedBlob:
    blob: RandomAccessBlob
    mpath: str
    refcount: int = 0
    delete_on_close: bool = False


@dataclass
class _FileHandle:
    handle_id: int
    mpath: str
    shared: _SharedBlob | None  # None for directory handles
    is_dir: bool
    writable: bool
    delete_on_close: bool = False


class VaultFS:
    """Thread-safe virtual filesystem backed by an encrypted MyLocker vault."""

    def __init__(
        self,
        lay: Layout,
        ov: OpenVault,
        *,
        rng: _rng.Rng = _rng.SYSTEM,
        auto_commit: bool = True,
    ) -> None:
        self.lay = lay
        self.ov = ov
        self.rng = rng
        self.auto_commit = auto_commit
        self._lock = threading.RLock()
        self._closed = False
        self._manifest_dirty = False

        # Case-insensitive index: collision_key(mp) -> canonical mp
        self._case_map: dict[str, str] = {}
        self._rebuild_case_map()

        # Open handles & shared blob instances keyed by file_id
        self._next_handle_id = 1
        self._handles: dict[int, _FileHandle] = {}
        self._open_blobs: dict[bytes, _SharedBlob] = {}
        self._root_mtime_ns = _now_ns()

    @classmethod
    def open_vault(
        cls,
        vault_root: Path,
        creds: Credentials,
        *,
        policy: KdfPolicy = PRODUCTION_POLICY,
        rng: _rng.Rng = _rng.SYSTEM,
        auto_commit: bool = True,
    ) -> "VaultFS":
        lay = Layout(Path(vault_root).resolve())
        if not lay.vault_file.exists():
            raise StateError(f"no vault at {lay.root}")
        ov = _vault.open_vault(lay.vault_file.read_bytes(), creds, policy)
        return cls(lay, ov, rng=rng, auto_commit=auto_commit)

    # --- path normalization & lookup ----------------------------------------

    def _rebuild_case_map(self) -> None:
        self._case_map.clear()
        for p in self.ov.manifest.dirs:
            self._case_map[pathsafe.collision_key(p)] = p
        for p in self.ov.manifest.files:
            self._case_map[pathsafe.collision_key(p)] = p

    def normalize_vfs_path(self, raw_path: str) -> str:
        """Convert Windows/POSIX VFS path ('\\a\\b', '/a/b', 'a/b', '\\') to manifest path or '' for root."""
        s = raw_path.replace("\\", "/").strip("/")
        if not s or s == ".":
            return ""
        s = unicodedata.normalize("NFC", s)
        pathsafe.validate_path(s)
        return s

    def _resolve_existing(self, raw_path: str) -> str | None:
        """Return canonical manifest path (case-insensitively) or '' for root, or None if missing."""
        mp = self.normalize_vfs_path(raw_path)
        if mp == "":
            return ""
        return self._case_map.get(pathsafe.collision_key(mp))

    def _ensure_open(self) -> None:
        if self._closed:
            raise StateError("VaultFS is closed")

    def _commit_if_needed(self, force: bool = False) -> None:
        if not self._manifest_dirty and not force:
            return
        self.ov.header.epoch += 1
        fsops.commit(self.lay, self.ov, self.rng)
        self._manifest_dirty = False

    def _maybe_commit(self) -> None:
        if self.auto_commit and self._manifest_dirty:
            self._commit_if_needed()

    # --- query operations ---------------------------------------------------

    def exists(self, raw_path: str) -> bool:
        with self._lock:
            self._ensure_open()
            try:
                return self._resolve_existing(raw_path) is not None
            except PathError:
                return False

    def stat(self, raw_path: str) -> VfsStat:
        with self._lock:
            self._ensure_open()
            canon = self._resolve_existing(raw_path)
            if canon is None:
                raise FileNotFoundError(raw_path)
            if canon == "":
                return VfsStat("", True, 0, self._root_mtime_ns, FILE_ATTRIBUTE_DIRECTORY)
            de = self.ov.manifest.dirs.get(canon)
            if de is not None:
                return VfsStat(canon, True, 0, de.mtime_ns, (de.attrs & ATTR_MASK) | FILE_ATTRIBUTE_DIRECTORY)
            fe = self.ov.manifest.files[canon]
            # If currently open, reflect live size from RandomAccessBlob
            sb = self._open_blobs.get(fe.file_id)
            live_size = sb.blob.size if sb is not None else fe.size
            return VfsStat(canon, False, live_size, fe.mtime_ns, fe.attrs & ATTR_MASK)

    def listdir(self, raw_path: str = "") -> list[VfsStat]:
        with self._lock:
            self._ensure_open()
            canon = self._resolve_existing(raw_path)
            if canon is None:
                raise FileNotFoundError(raw_path)
            if canon != "" and canon not in self.ov.manifest.dirs:
                raise NotADirectoryError(raw_path)

            prefix = "" if canon == "" else canon + "/"
            results: list[VfsStat] = []

            for p, de in self.ov.manifest.dirs.items():
                if prefix:
                    if not p.startswith(prefix):
                        continue
                    rest = p[len(prefix) :]
                else:
                    rest = p
                if "/" not in rest:
                    results.append(VfsStat(p, True, 0, de.mtime_ns, (de.attrs & ATTR_MASK) | FILE_ATTRIBUTE_DIRECTORY))

            for p, fe in self.ov.manifest.files.items():
                if prefix:
                    if not p.startswith(prefix):
                        continue
                    rest = p[len(prefix) :]
                else:
                    rest = p
                if "/" not in rest:
                    sb = self._open_blobs.get(fe.file_id)
                    live_size = sb.blob.size if sb is not None else fe.size
                    results.append(VfsStat(p, False, live_size, fe.mtime_ns, fe.attrs & ATTR_MASK))

            results.sort(key=lambda st: st.path)
            return results

    # --- directory operations -----------------------------------------------

    def mkdir(self, raw_path: str, attrs: int = 0) -> VfsStat:
        with self._lock:
            self._ensure_open()
            mp = self.normalize_vfs_path(raw_path)
            if mp == "":
                raise FileExistsError("root already exists")
            if self._case_map.get(pathsafe.collision_key(mp)) is not None:
                raise FileExistsError(mp)

            # Parent directory must exist (or be root)
            if "/" in mp:
                parent_raw = mp.rsplit("/", 1)[0]
                parent = self._resolve_existing(parent_raw)
                if parent is None or parent not in self.ov.manifest.dirs:
                    raise FileNotFoundError(f"parent directory missing: {parent_raw}")
                # Rebuild path using canonical parent casing
                leaf = mp.rsplit("/", 1)[1]
                mp = f"{parent}/{leaf}"

            now = _now_ns()
            de = DirEntry(mp, now, attrs & ATTR_MASK)
            self.ov.manifest.dirs[mp] = de
            self._case_map[pathsafe.collision_key(mp)] = mp
            self._manifest_dirty = True
            self._maybe_commit()
            return VfsStat(mp, True, 0, de.mtime_ns, (de.attrs & ATTR_MASK) | FILE_ATTRIBUTE_DIRECTORY)

    def _has_children(self, canon_dir: str) -> bool:
        prefix = canon_dir + "/"
        return any(p.startswith(prefix) for p in self.ov.manifest.dirs) or any(
            p.startswith(prefix) for p in self.ov.manifest.files
        )

    def rmdir(self, raw_path: str) -> None:
        with self._lock:
            self._ensure_open()
            canon = self._resolve_existing(raw_path)
            if canon is None:
                raise FileNotFoundError(raw_path)
            if canon == "":
                raise PermissionError("cannot remove vault root")
            if canon not in self.ov.manifest.dirs:
                raise NotADirectoryError(raw_path)
            if self._has_children(canon):
                raise OSError("directory not empty")

            del self.ov.manifest.dirs[canon]
            self._case_map.pop(pathsafe.collision_key(canon), None)
            self._manifest_dirty = True
            self._maybe_commit()

    # --- file handle operations ---------------------------------------------

    def open_handle(self, raw_path: str, *, writable: bool = False) -> int:
        with self._lock:
            self._ensure_open()
            canon = self._resolve_existing(raw_path)
            if canon is None:
                raise FileNotFoundError(raw_path)

            hid = self._next_handle_id
            self._next_handle_id += 1

            if canon == "" or canon in self.ov.manifest.dirs:
                self._handles[hid] = _FileHandle(hid, canon, None, is_dir=True, writable=writable)
                return hid

            fe = self.ov.manifest.files[canon]
            sb = self._open_blobs.get(fe.file_id)
            if sb is None:
                blob_path = self.lay.blob_path(fe.file_id)
                blob = RandomAccessBlob.open(
                    blob_path,
                    vmk=self.ov.vmk,
                    vault_id=self.ov.header.vault_id,
                    chunk_log2=self.ov.header.chunk_log2,
                    content_alg=self.ov.header.content_alg,
                    expected_file_id=fe.file_id,
                    expected_header_hash=fe.header_hash,
                    expected_size=fe.size,
                    writable=True,  # always open underlying blob r+b so later write handles share cleanly
                    rng=self.rng,
                    path_label=canon,
                )
                sb = _SharedBlob(blob=blob, mpath=canon, refcount=0)
                self._open_blobs[fe.file_id] = sb

            sb.refcount += 1
            self._handles[hid] = _FileHandle(hid, canon, sb, is_dir=False, writable=writable)
            return hid

    def create_file(self, raw_path: str, *, attrs: int = 0, overwrite: bool = False) -> int:
        with self._lock:
            self._ensure_open()
            mp = self.normalize_vfs_path(raw_path)
            if mp == "":
                raise IsADirectoryError("cannot create file at vault root")

            existing = self._case_map.get(pathsafe.collision_key(mp))
            if existing is not None:
                if existing in self.ov.manifest.dirs:
                    raise IsADirectoryError(existing)
                if not overwrite:
                    raise FileExistsError(existing)
                # Overwrite existing file by opening and truncating to 0
                hid = self.open_handle(existing, writable=True)
                self.truncate(hid, 0)
                return hid

            # Ensure parent exists and use canonical parent casing
            if "/" in mp:
                parent_raw, leaf = mp.rsplit("/", 1)
                parent = self._resolve_existing(parent_raw)
                if parent is None or parent not in self.ov.manifest.dirs:
                    raise FileNotFoundError(f"parent directory missing: {parent_raw}")
                mp = f"{parent}/{leaf}"

            file_id = self.rng.bytes(32)
            blob_path = self.lay.blob_path(file_id)
            blob = RandomAccessBlob.create(
                blob_path,
                vmk=self.ov.vmk,
                vault_id=self.ov.header.vault_id,
                chunk_log2=self.ov.header.chunk_log2,
                file_id=file_id,
                rng=self.rng,
                path_label=mp,
            )

            now = _now_ns()
            fe = FileEntry(mp, file_id, 0, now, attrs & ATTR_MASK, blob.header_hash)
            self.ov.manifest.files[mp] = fe
            self._case_map[pathsafe.collision_key(mp)] = mp
            self._manifest_dirty = True
            self._maybe_commit()

            sb = _SharedBlob(blob=blob, mpath=mp, refcount=1)
            self._open_blobs[file_id] = sb

            hid = self._next_handle_id
            self._next_handle_id += 1
            self._handles[hid] = _FileHandle(hid, mp, sb, is_dir=False, writable=True)
            return hid

    def _get_file_handle(self, handle_id: int) -> _FileHandle:
        h = self._handles.get(handle_id)
        if h is None:
            raise ValueError(f"invalid handle: {handle_id}")
        return h

    def read(self, handle_id: int, offset: int, length: int) -> bytes:
        with self._lock:
            self._ensure_open()
            h = self._get_file_handle(handle_id)
            if h.is_dir or h.shared is None:
                raise IsADirectoryError(h.mpath)
            return h.shared.blob.read(offset, length)

    def write(self, handle_id: int, offset: int, data: bytes) -> int:
        with self._lock:
            self._ensure_open()
            h = self._get_file_handle(handle_id)
            if h.is_dir or h.shared is None:
                raise IsADirectoryError(h.mpath)
            if not h.writable:
                raise PermissionError("handle opened read-only")
            n = h.shared.blob.write(offset, data)
            self._sync_entry_from_blob(h.shared)
            return n

    def truncate(self, handle_id: int, new_size: int) -> None:
        with self._lock:
            self._ensure_open()
            h = self._get_file_handle(handle_id)
            if h.is_dir or h.shared is None:
                raise IsADirectoryError(h.mpath)
            if not h.writable:
                raise PermissionError("handle opened read-only")
            h.shared.blob.truncate(new_size)
            self._sync_entry_from_blob(h.shared)

    def _sync_entry_from_blob(self, sb: _SharedBlob) -> None:
        fe = self.ov.manifest.files.get(sb.mpath)
        if fe is not None:
            self.ov.manifest.files[sb.mpath] = replace(fe, size=sb.blob.size, mtime_ns=_now_ns())
            self._manifest_dirty = True

    def flush(self, handle_id: int) -> None:
        with self._lock:
            self._ensure_open()
            h = self._get_file_handle(handle_id)
            if h.shared is not None and h.shared.blob.dirty:
                h.shared.blob.flush()
                self._sync_entry_from_blob(h.shared)
                h.shared.blob.dirty = False
            self._maybe_commit()

    def mark_delete_on_close(self, handle_id: int, flag: bool = True) -> None:
        with self._lock:
            self._ensure_open()
            h = self._get_file_handle(handle_id)
            h.delete_on_close = flag
            if h.shared is not None:
                h.shared.delete_on_close = flag

    def close_handle(self, handle_id: int) -> None:
        with self._lock:
            h = self._handles.pop(handle_id, None)
            if h is None:
                return

            if h.is_dir:
                if h.delete_on_close and h.mpath in self.ov.manifest.dirs and not self._has_children(h.mpath):
                    del self.ov.manifest.dirs[h.mpath]
                    self._case_map.pop(pathsafe.collision_key(h.mpath), None)
                    self._manifest_dirty = True
                    self._maybe_commit()
                return

            sb = h.shared
            assert sb is not None
            if sb.blob.dirty:
                sb.blob.flush()
                self._sync_entry_from_blob(sb)
                sb.blob.dirty = False

            sb.refcount -= 1
            if sb.refcount <= 0:
                fid = sb.blob.file_id
                self._open_blobs.pop(fid, None)
                blob_path = sb.blob.path
                sb.blob.close()
                if sb.delete_on_close:
                    if sb.mpath in self.ov.manifest.files and self.ov.manifest.files[sb.mpath].file_id == fid:
                        del self.ov.manifest.files[sb.mpath]
                        self._case_map.pop(pathsafe.collision_key(sb.mpath), None)
                        self._manifest_dirty = True
                    # Commit manifest before deleting blob so crash leaves consistent state
                    self._maybe_commit()
                    blob_path.unlink(missing_ok=True)
                else:
                    self._maybe_commit()

    # --- metadata, unlink, rename -------------------------------------------

    def set_meta(self, raw_path: str, *, mtime_ns: int | None = None, attrs: int | None = None) -> VfsStat:
        with self._lock:
            self._ensure_open()
            canon = self._resolve_existing(raw_path)
            if canon is None:
                raise FileNotFoundError(raw_path)
            if canon == "":
                if mtime_ns is not None:
                    self._root_mtime_ns = mtime_ns
                return self.stat("")

            if canon in self.ov.manifest.dirs:
                de = self.ov.manifest.dirs[canon]
                new_de = replace(
                    de,
                    mtime_ns=de.mtime_ns if mtime_ns is None else mtime_ns,
                    attrs=de.attrs if attrs is None else (attrs & ATTR_MASK),
                )
                self.ov.manifest.dirs[canon] = new_de
                self._manifest_dirty = True
                self._maybe_commit()
                return self.stat(canon)

            fe = self.ov.manifest.files[canon]
            new_fe = replace(
                fe,
                mtime_ns=fe.mtime_ns if mtime_ns is None else mtime_ns,
                attrs=fe.attrs if attrs is None else (attrs & ATTR_MASK),
            )
            self.ov.manifest.files[canon] = new_fe
            self._manifest_dirty = True
            self._maybe_commit()
            return self.stat(canon)

    def unlink(self, raw_path: str) -> None:
        with self._lock:
            self._ensure_open()
            canon = self._resolve_existing(raw_path)
            if canon is None:
                raise FileNotFoundError(raw_path)
            if canon == "" or canon in self.ov.manifest.dirs:
                raise IsADirectoryError(raw_path)

            fe = self.ov.manifest.files.pop(canon)
            self._case_map.pop(pathsafe.collision_key(canon), None)
            self._manifest_dirty = True
            self._maybe_commit()

            sb = self._open_blobs.get(fe.file_id)
            if sb is not None:
                sb.delete_on_close = True
            else:
                self.lay.blob_path(fe.file_id).unlink(missing_ok=True)

    def rename(self, raw_src: str, raw_dst: str, *, replace_existing: bool = False) -> None:
        with self._lock:
            self._ensure_open()
            src = self._resolve_existing(raw_src)
            if src is None:
                raise FileNotFoundError(raw_src)
            if src == "":
                raise PermissionError("cannot rename vault root")

            dst_norm = self.normalize_vfs_path(raw_dst)
            if dst_norm == "":
                raise PermissionError("cannot rename onto vault root")

            # Resolve destination parent using canonical casing
            if "/" in dst_norm:
                dst_parent_raw, dst_leaf = dst_norm.rsplit("/", 1)
                dst_parent = self._resolve_existing(dst_parent_raw)
                if dst_parent is None or dst_parent not in self.ov.manifest.dirs:
                    raise FileNotFoundError(f"destination parent missing: {dst_parent_raw}")
                dst = f"{dst_parent}/{dst_leaf}"
            else:
                dst = dst_norm

            if src == dst:
                return

            src_key = pathsafe.collision_key(src)
            dst_key = pathsafe.collision_key(dst)
            case_only_rename = src_key == dst_key

            existing_dst = self._case_map.get(dst_key)
            if existing_dst is not None and not case_only_rename:
                if not replace_existing:
                    raise FileExistsError(existing_dst)
                if existing_dst in self.ov.manifest.dirs:
                    raise IsADirectoryError(existing_dst)
                # Remove overwritten target file
                old_fe = self.ov.manifest.files.pop(existing_dst)
                self._case_map.pop(dst_key, None)
                if old_fe.file_id not in self._open_blobs:
                    self.lay.blob_path(old_fe.file_id).unlink(missing_ok=True)
                else:
                    self._open_blobs[old_fe.file_id].delete_on_close = True

            if src in self.ov.manifest.files:
                fe = self.ov.manifest.files.pop(src)
                self.ov.manifest.files[dst] = replace(fe, path=dst)
                sb = self._open_blobs.get(fe.file_id)
                if sb is not None:
                    sb.mpath = dst
                for h in self._handles.values():
                    if h.mpath == src:
                        h.mpath = dst
            else:
                # Directory rename: cannot move a directory inside itself
                if dst.startswith(src + "/"):
                    raise ValueError("cannot move directory into itself")
                src_prefix = src + "/"
                dst_prefix = dst + "/"

                # Rename directory itself
                de = self.ov.manifest.dirs.pop(src)
                self.ov.manifest.dirs[dst] = replace(de, path=dst)

                # Rename descendant directories
                child_dirs = [p for p in list(self.ov.manifest.dirs) if p.startswith(src_prefix)]
                for p in child_dirs:
                    cde = self.ov.manifest.dirs.pop(p)
                    np = dst_prefix + p[len(src_prefix) :]
                    self.ov.manifest.dirs[np] = replace(cde, path=np)

                # Rename descendant files
                child_files = [p for p in list(self.ov.manifest.files) if p.startswith(src_prefix)]
                for p in child_files:
                    cfe = self.ov.manifest.files.pop(p)
                    np = dst_prefix + p[len(src_prefix) :]
                    self.ov.manifest.files[np] = replace(cfe, path=np)
                    sb = self._open_blobs.get(cfe.file_id)
                    if sb is not None:
                        sb.mpath = np

                for h in self._handles.values():
                    if h.mpath == src:
                        h.mpath = dst
                    elif h.mpath.startswith(src_prefix):
                        h.mpath = dst_prefix + h.mpath[len(src_prefix) :]

            self._rebuild_case_map()
            self._manifest_dirty = True
            self._maybe_commit()

    # --- high-level helper: import/export a file without plaintext on disk ---

    def import_bytes(self, raw_path: str, data: bytes, *, attrs: int = 0, overwrite: bool = True) -> VfsStat:
        """Write raw bytes directly into a VFS file (creating parent dirs as needed)."""
        with self._lock:
            self._ensure_open()
            mp = self.normalize_vfs_path(raw_path)
            for parent in pathsafe.parents(mp):
                if self._resolve_existing(parent) is None:
                    self.mkdir(parent)
            hid = self.create_file(mp, attrs=attrs, overwrite=overwrite)
            try:
                if data:
                    self.write(hid, 0, data)
                self.flush(hid)
            finally:
                self.close_handle(hid)
            return self.stat(mp)

    def export_bytes(self, raw_path: str) -> bytes:
        with self._lock:
            self._ensure_open()
            st = self.stat(raw_path)
            if st.is_dir:
                raise IsADirectoryError(raw_path)
            hid = self.open_handle(raw_path, writable=False)
            try:
                return self.read(hid, 0, st.size)
            finally:
                self.close_handle(hid)

    # --- lifecycle ----------------------------------------------------------

    def commit_now(self) -> None:
        with self._lock:
            self._ensure_open()
            self._commit_if_needed(force=True)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                # Flush & close all open blobs
                for sb in list(self._open_blobs.values()):
                    try:
                        if sb.blob.dirty:
                            sb.blob.flush()
                            self._sync_entry_from_blob(sb)
                            sb.blob.dirty = False
                    finally:
                        sb.blob.close()
                self._open_blobs.clear()
                self._handles.clear()

                if self._manifest_dirty:
                    self._commit_if_needed(force=True)

                try:
                    fsops.garbage_collect(self.lay, self.ov)
                except Exception:
                    pass
            finally:
                self.ov.wipe()
                self._case_map.clear()
                self._closed = True
