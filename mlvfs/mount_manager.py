"""Atomic directory-swap WinFsp mount manager with crash recovery.

Folder lifecycle (original-location transparent access):
  - At rest (USB absent): `C:\\...\\Gizli` is a normal folder holding `.mylocker\\`.
  - On mount (USB present):
      1. Journal `{orig, backing}` into `active_mounts.json` (fsync).
      2. Atomic rename `Gizli` -> `.Gizli.mlvault` (same NTFS volume, instant, hidden).
      3. Mount WinFsp directly at `C:\\...\\Gizli` backed by `.Gizli.mlvault\\.mylocker`.
  - On unmount (USB removed / exit):
      1. Stop WinFsp mount (immediately invalidating handles & removing reparse point).
      2. Flush, commit, and wipe `VaultFS` keys.
      3. Atomic rename `.Gizli.mlvault` -> `Gizli` and clear journal entry.
  - On crash/power-loss recovery:
      On startup (even without USB!), `recover_crashed_mounts()` restores any orphaned
      `.<name>.mlvault` directory back to `<name>` with zero data loss.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol

from mlref import fsops
from mlref.constants import PRODUCTION_POLICY, KdfPolicy
from mlref.vault import Credentials

from .backend import VaultFS

log = logging.getLogger(__name__)

FILE_ATTRIBUTE_HIDDEN = 0x02
FILE_ATTRIBUTE_NORMAL = 0x80


class MountHandle(Protocol):
    """Protocol satisfied by WinFspMount (and test doubles)."""

    def start(self) -> None: ...
    def stop(self) -> None: ...


MountFactory = Callable[[Path, VaultFS, str], MountHandle]


def _default_winfsp_factory(mountpoint: Path, vault_fs: VaultFS, label: str) -> MountHandle:
    from .winfsp_fs import WinFspMount

    return WinFspMount(mountpoint, vault_fs, volume_label=label)


def _set_hidden(path: Path, hidden: bool) -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
        k32.GetFileAttributesW.restype = wintypes.DWORD
        k32.SetFileAttributesW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
        k32.SetFileAttributesW.restype = wintypes.BOOL

        cur = k32.GetFileAttributesW(str(path))
        if cur == 0xFFFFFFFF:
            return
        new_attrs = (cur | FILE_ATTRIBUTE_HIDDEN) if hidden else (cur & ~FILE_ATTRIBUTE_HIDDEN)
        k32.SetFileAttributesW(str(path), new_attrs or FILE_ATTRIBUTE_NORMAL)
    except Exception:
        pass


def backing_path_for(orig_path: Path) -> Path:
    orig = Path(orig_path).resolve()
    return orig.parent / f".{orig.name}.mlvault"


@dataclass
class ActiveMount:
    mountpoint: Path
    backing_path: Path
    vault_fs: VaultFS
    handle: MountHandle
    swapped: bool  # True for in-place folder mounts; False for internal mount dirs


class MountManager:
    """Manages active VFS mounts, atomic folder swaps, and crash recovery."""

    def __init__(
        self,
        journal_path: Path,
        *,
        mount_factory: MountFactory | None = None,
    ) -> None:
        self.journal_path = Path(journal_path)
        self._mount_factory: MountFactory = mount_factory or _default_winfsp_factory
        self._lock = threading.RLock()
        self._mounts: dict[str, ActiveMount] = {}

    # --- journal persistence ------------------------------------------------

    def _read_journal(self) -> list[dict[str, str]]:
        if not self.journal_path.exists():
            return []
        try:
            data = json.loads(self.journal_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
        except Exception:
            log.warning("Could not read mount journal %s", self.journal_path)
        return []

    def _write_journal(self, entries: list[dict[str, str]]) -> None:
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.journal_path.with_suffix(".json.tmp")
        raw = json.dumps(entries, ensure_ascii=False, indent=2).encode("utf-8")
        fsops.fsync_write(tmp, raw)
        fsops.atomic_replace(tmp, self.journal_path)

    def _journal_add(self, orig: Path, backing: Path) -> None:
        entries = [e for e in self._read_journal() if e.get("orig") != str(orig)]
        entries.append({"orig": str(orig), "backing": str(backing)})
        self._write_journal(entries)

    def _journal_remove(self, orig: Path) -> None:
        entries = [e for e in self._read_journal() if e.get("orig") != str(orig)]
        self._write_journal(entries)

    # --- crash recovery -----------------------------------------------------

    def recover_crashed_mounts(self) -> list[Path]:
        """Restore any swapped folders left behind after an unexpected crash or power loss.

        Safe to call at startup even when no USB key is inserted.
        Returns list of restored original folder paths.
        """
        restored: list[Path] = []
        with self._lock:
            entries = self._read_journal()
            remaining: list[dict[str, str]] = []
            for entry in entries:
                orig = Path(entry["orig"])
                backing = Path(entry["backing"])
                key = str(orig)
                if key in self._mounts:
                    remaining.append(entry)
                    continue
                if backing.exists() and not orig.exists():
                    try:
                        _set_hidden(backing, False)
                        os.rename(backing, orig)
                        restored.append(orig)
                        log.info("Recovered crashed mount: %s -> %s", backing, orig)
                    except OSError as exc:
                        log.error("Failed to recover crashed mount %s -> %s: %s", backing, orig, exc)
                        remaining.append(entry)
                elif not backing.exists():
                    # Already restored or removed; drop stale journal record
                    continue
                else:
                    # Both exist — do not overwrite; keep journal record for inspection
                    log.warning("Both %s and %s exist during crash recovery; leaving untouched", orig, backing)
                    remaining.append(entry)
            if remaining != entries:
                self._write_journal(remaining)
        return restored

    # --- mount / unmount ----------------------------------------------------

    def is_mounted(self, mountpoint: Path) -> bool:
        with self._lock:
            return str(Path(mountpoint).resolve()) in self._mounts

    def get_vault_fs(self, mountpoint: Path) -> VaultFS | None:
        with self._lock:
            am = self._mounts.get(str(Path(mountpoint).resolve()))
            return am.vault_fs if am else None

    def active_mountpoints(self) -> list[Path]:
        with self._lock:
            return [am.mountpoint for am in self._mounts.values()]

    def mount_folder(
        self,
        orig_path: Path,
        creds: Credentials,
        *,
        policy: KdfPolicy = PRODUCTION_POLICY,
        label: str | None = None,
    ) -> VaultFS:
        """Atomically swap `orig_path` -> `.name.mlvault` and mount WinFsp at `orig_path`."""
        orig = Path(orig_path).resolve()
        key = str(orig)
        with self._lock:
            if key in self._mounts:
                return self._mounts[key].vault_fs

            backing = backing_path_for(orig)
            if not orig.exists() and backing.exists():
                # Recover inline if previous run crashed
                _set_hidden(backing, False)
                os.rename(backing, orig)

            if not orig.is_dir():
                raise FileNotFoundError(f"Vault folder does not exist: {orig}")

            # Open and verify vault BEFORE renaming so wrong password/USB never touches paths
            vfs = VaultFS.open_vault(orig, creds, policy=policy)
            try:
                self._journal_add(orig, backing)
                try:
                    os.rename(orig, backing)
                except OSError as exc:
                    self._journal_remove(orig)
                    raise PermissionError(
                        f"'{orig}' klasörü başka bir pencerede/programda açık olduğu için bağlanamadı: {exc}"
                    ) from exc

                _set_hidden(backing, True)
                # Point VaultFS Layout at the new backing location
                vfs.lay = fsops.Layout(backing)

                handle = self._mount_factory(orig, vfs, label or orig.name)
                try:
                    handle.start()
                except BaseException:
                    # Roll back folder swap cleanly
                    _set_hidden(backing, False)
                    try:
                        os.rename(backing, orig)
                        self._journal_remove(orig)
                    except OSError:
                        log.exception("Rollback rename failed for %s", backing)
                    raise

                self._mounts[key] = ActiveMount(
                    mountpoint=orig,
                    backing_path=backing,
                    vault_fs=vfs,
                    handle=handle,
                    swapped=True,
                )
                return vfs
            except BaseException:
                vfs.close()
                raise

    def mount_internal_vault(
        self,
        vault_root: Path,
        mountpoint: Path,
        creds: Credentials,
        *,
        policy: KdfPolicy = PRODUCTION_POLICY,
        label: str = "MyLockerItems",
    ) -> VaultFS:
        """Mount a central vault (e.g. for single files / EXEs) at a dedicated mountpoint path."""
        vroot = Path(vault_root).resolve()
        mp = Path(mountpoint).resolve()
        key = str(mp)
        with self._lock:
            if key in self._mounts:
                return self._mounts[key].vault_fs

            mp.parent.mkdir(parents=True, exist_ok=True)
            # WinFsp directory mounts require the mountpoint directory NOT to exist beforehand.
            if mp.exists():
                try:
                    mp.rmdir()
                except OSError as exc:
                    raise OSError(f"Mountpoint already exists and is not empty: {mp}") from exc

            vfs = VaultFS.open_vault(vroot, creds, policy=policy)
            try:
                handle = self._mount_factory(mp, vfs, label)
                handle.start()
            except BaseException:
                vfs.close()
                raise

            self._mounts[key] = ActiveMount(
                mountpoint=mp,
                backing_path=vroot,
                vault_fs=vfs,
                handle=handle,
                swapped=False,
            )
            return vfs

    def unmount(self, mountpoint: Path) -> None:
        mp = Path(mountpoint).resolve()
        key = str(mp)
        with self._lock:
            am = self._mounts.pop(key, None)
            if am is None:
                return

            try:
                am.handle.stop()
            except Exception:
                log.exception("Error stopping VFS mount %s", mp)

            try:
                am.vault_fs.close()
            except Exception:
                log.exception("Error closing VaultFS %s", mp)

            if am.swapped:
                _set_hidden(am.backing_path, False)
                last_err: OSError | None = None
                # Brief retry window while WinFsp finishes removing the reparse point
                for _ in range(25):
                    try:
                        if am.backing_path.exists() and not am.mountpoint.exists():
                            os.rename(am.backing_path, am.mountpoint)
                        last_err = None
                        break
                    except OSError as exc:
                        last_err = exc
                        time.sleep(0.05)
                if last_err is not None:
                    log.error(
                        "Failed to restore %s -> %s after unmount: %s",
                        am.backing_path,
                        am.mountpoint,
                        last_err,
                    )
                else:
                    self._journal_remove(am.mountpoint)

    def unmount_all(self) -> None:
        with self._lock:
            keys = list(self._mounts.keys())
        for k in keys:
            self.unmount(Path(k))
