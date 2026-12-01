"""Windows WinFsp filesystem adapter bridging `winfspy` to `VaultFS`.

Enables transparent, zero-plaintext-on-disk read/write access and direct `.exe`
execution from an encrypted MyLocker vault mounted either at a directory path
(e.g. `C:\\Users\\...\\Gizli`) or a drive letter.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mlref.errors import PathError

from .backend import FILE_ATTRIBUTE_DIRECTORY, VaultFS, VfsStat

log = logging.getLogger(__name__)

# Windows FILETIME epoch: 100-ns intervals between 1601-01-01 and 1970-01-01
_EPOCH_DIFF_100NS = 116444736000000000
_FILE_ATTRIBUTE_NORMAL = 0x80
_FILE_ATTRIBUTE_ARCHIVE = 0x20
_ALLOCATION_UNIT = 4096


def _ns_to_filetime(mtime_ns: int) -> int:
    if mtime_ns <= 0:
        return _EPOCH_DIFF_100NS
    return (mtime_ns // 100) + _EPOCH_DIFF_100NS


def _filetime_to_ns(ft: int) -> int:
    if ft <= _EPOCH_DIFF_100NS:
        return 0
    return (ft - _EPOCH_DIFF_100NS) * 100


def _stat_to_file_info(st: VfsStat) -> dict[str, Any]:
    ft = _ns_to_filetime(st.mtime_ns)
    if st.is_dir:
        attrs = st.attrs | FILE_ATTRIBUTE_DIRECTORY
        alloc = 0
        size = 0
    else:
        attrs = (st.attrs & ~FILE_ATTRIBUTE_DIRECTORY) or _FILE_ATTRIBUTE_ARCHIVE
        size = st.size
        alloc = ((size + _ALLOCATION_UNIT - 1) // _ALLOCATION_UNIT) * _ALLOCATION_UNIT
    return {
        "file_attributes": attrs,
        "allocation_size": alloc,
        "file_size": size,
        "creation_time": ft,
        "last_access_time": ft,
        "last_write_time": ft,
        "change_time": ft,
        "index_number": 0,
    }


@dataclass
class _OpenContext:
    handle_id: int
    path: str
    is_dir: bool


def _build_winfsp_operations_class():
    """Dynamically construct the winfspy Operations subclass on Windows."""
    from winfspy import (
        BaseFileSystemOperations,
        CREATE_FILE_CREATE_OPTIONS,
        FILE_ATTRIBUTE,
        NTStatusAccessDenied,
        NTStatusDirectoryNotEmpty,
        NTStatusEndOfFile,
        NTStatusFileIsADirectory,
        NTStatusMediaWriteProtected,
        NTStatusNotADirectory,
        NTStatusObjectNameCollision,
        NTStatusObjectNameInvalid,
        NTStatusObjectNameNotFound,
    )
    from winfspy.plumbing.security_descriptor import SecurityDescriptor

    # Full control for Owner, Administrators, SYSTEM (includes FILE_GENERIC_EXECUTE for .exe launch)
    DEFAULT_SD = SecurityDescriptor.from_string("D:P(A;;FA;;;OW)(A;;FA;;;BA)(A;;FA;;;SY)")

    class VaultWinFspOperations(BaseFileSystemOperations):
        def __init__(self, vault_fs: VaultFS, *, volume_label: str = "MyLocker", read_only: bool = False):
            super().__init__()
            self.vfs = vault_fs
            self.volume_label = volume_label
            self.read_only = read_only
            self._lock = threading.RLock()

        def _translate_error(self, exc: Exception) -> None:
            if isinstance(exc, FileNotFoundError):
                raise NTStatusObjectNameNotFound() from exc
            if isinstance(exc, FileExistsError):
                raise NTStatusObjectNameCollision() from exc
            if isinstance(exc, NotADirectoryError):
                raise NTStatusNotADirectory() from exc
            if isinstance(exc, IsADirectoryError):
                raise NTStatusFileIsADirectory() from exc
            if isinstance(exc, PermissionError):
                raise NTStatusAccessDenied() from exc
            if isinstance(exc, PathError):
                raise NTStatusObjectNameInvalid() from exc
            if isinstance(exc, OSError) and "not empty" in str(exc).lower():
                raise NTStatusDirectoryNotEmpty() from exc
            raise NTStatusAccessDenied() from exc

        def get_volume_info(self):
            # Report generous virtual space based on underlying backing volume if available
            total = 64 * 1024 * 1024 * 1024
            free = 32 * 1024 * 1024 * 1024
            try:
                import shutil

                usage = shutil.disk_usage(self.vfs.lay.root)
                total = usage.total
                free = usage.free
            except Exception:
                pass
            return {
                "total_size": total,
                "free_size": free,
                "volume_label": self.volume_label,
            }

        def set_volume_label(self, volume_label: str):
            self.volume_label = volume_label

        def get_security_by_name(self, file_name: str):
            try:
                st = self.vfs.stat(file_name)
            except Exception as exc:
                self._translate_error(exc)
            info = _stat_to_file_info(st)
            return info["file_attributes"], DEFAULT_SD.handle, DEFAULT_SD.size

        def get_security(self, file_context: _OpenContext):
            return DEFAULT_SD

        def set_security(self, file_context: _OpenContext, security_information, modification_descriptor):
            if self.read_only:
                raise NTStatusMediaWriteProtected()
            return DEFAULT_SD

        def open(self, file_name: str, create_options: int, granted_access: int):
            try:
                st = self.vfs.stat(file_name)
                is_dir_req = bool(create_options & CREATE_FILE_CREATE_OPTIONS.FILE_DIRECTORY_FILE)
                is_nondir_req = bool(create_options & CREATE_FILE_CREATE_OPTIONS.FILE_NON_DIRECTORY_FILE)
                if is_dir_req and not st.is_dir:
                    raise NTStatusNotADirectory()
                if is_nondir_req and st.is_dir:
                    raise NTStatusFileIsADirectory()
                hid = self.vfs.open_handle(file_name, writable=not self.read_only)
                return _OpenContext(handle_id=hid, path=st.path, is_dir=st.is_dir)
            except (NTStatusNotADirectory, NTStatusFileIsADirectory):
                raise
            except Exception as exc:
                self._translate_error(exc)

        def create(
            self,
            file_name: str,
            create_options: int,
            granted_access: int,
            file_attributes: int,
            security_descriptor,
            allocation_size: int,
        ):
            if self.read_only:
                raise NTStatusMediaWriteProtected()
            try:
                is_dir = bool(create_options & CREATE_FILE_CREATE_OPTIONS.FILE_DIRECTORY_FILE)
                if is_dir:
                    st = self.vfs.mkdir(file_name, attrs=file_attributes)
                    hid = self.vfs.open_handle(st.path, writable=True)
                    return _OpenContext(handle_id=hid, path=st.path, is_dir=True)
                hid = self.vfs.create_file(file_name, attrs=file_attributes, overwrite=False)
                st = self.vfs.stat(file_name)
                return _OpenContext(handle_id=hid, path=st.path, is_dir=False)
            except Exception as exc:
                self._translate_error(exc)

        def overwrite(self, file_context: _OpenContext, file_attributes: int, replace_file_attributes: bool, allocation_size: int):
            if self.read_only:
                raise NTStatusMediaWriteProtected()
            try:
                self.vfs.truncate(file_context.handle_id, 0)
                if replace_file_attributes:
                    self.vfs.set_meta(file_context.path, attrs=file_attributes)
            except Exception as exc:
                self._translate_error(exc)

        def close(self, file_context: _OpenContext):
            try:
                self.vfs.close_handle(file_context.handle_id)
            except Exception:
                log.exception("Error closing VaultFS handle %s", file_context.handle_id)

        def cleanup(self, file_context: _OpenContext, file_name: str | None, flags: int):
            # FspCleanupDelete == 0x01
            if flags & 0x01 and not self.read_only:
                try:
                    self.vfs.mark_delete_on_close(file_context.handle_id, True)
                except Exception:
                    log.exception("Error marking delete-on-close for %s", file_context.path)
            try:
                self.vfs.flush(file_context.handle_id)
            except Exception:
                pass

        def get_file_info(self, file_context: _OpenContext):
            try:
                st = self.vfs.stat(file_context.path)
                return _stat_to_file_info(st)
            except Exception as exc:
                self._translate_error(exc)

        def set_basic_info(
            self,
            file_context: _OpenContext,
            file_attributes: int,
            creation_time: int,
            last_access_time: int,
            last_write_time: int,
            change_time: int,
            file_info: dict[str, Any],
        ):
            if self.read_only:
                raise NTStatusMediaWriteProtected()
            try:
                attrs = None if file_attributes == FILE_ATTRIBUTE.INVALID_FILE_ATTRIBUTES else file_attributes
                mtime_ns = _filetime_to_ns(last_write_time) if last_write_time else None
                st = self.vfs.set_meta(file_context.path, mtime_ns=mtime_ns, attrs=attrs)
                return _stat_to_file_info(st)
            except Exception as exc:
                self._translate_error(exc)

        def set_file_size(self, file_context: _OpenContext, new_size: int, set_allocation_size: bool):
            if self.read_only:
                raise NTStatusMediaWriteProtected()
            if set_allocation_size:
                # Allocation size hint; only shrink if smaller than current EOF
                st = self.vfs.stat(file_context.path)
                if new_size >= st.size:
                    return
            try:
                self.vfs.truncate(file_context.handle_id, new_size)
            except Exception as exc:
                self._translate_error(exc)

        def read(self, file_context: _OpenContext, offset: int, length: int) -> bytes:
            try:
                st = self.vfs.stat(file_context.path)
                if offset >= st.size:
                    raise NTStatusEndOfFile()
                return self.vfs.read(file_context.handle_id, offset, length)
            except NTStatusEndOfFile:
                raise
            except Exception as exc:
                self._translate_error(exc)

        def write(self, file_context: _OpenContext, buffer: bytes, offset: int, write_to_end_of_file: bool, constrained_io: bool):
            if self.read_only:
                raise NTStatusMediaWriteProtected()
            try:
                st = self.vfs.stat(file_context.path)
                if constrained_io:
                    if offset >= st.size:
                        return 0
                    buffer = buffer[: st.size - offset]
                if write_to_end_of_file:
                    offset = st.size
                written = self.vfs.write(file_context.handle_id, offset, bytes(buffer))
                return written
            except Exception as exc:
                self._translate_error(exc)

        def flush(self, file_context: _OpenContext | None):
            if file_context is not None:
                try:
                    self.vfs.flush(file_context.handle_id)
                except Exception as exc:
                    self._translate_error(exc)
            else:
                self.vfs.commit_now()

        def can_delete(self, file_context: _OpenContext, file_name: str):
            if self.read_only:
                raise NTStatusMediaWriteProtected()
            if file_context.is_dir:
                children = self.vfs.listdir(file_context.path)
                if children:
                    raise NTStatusDirectoryNotEmpty()

        def rename(self, file_context: _OpenContext, file_name: str, new_file_name: str, replace_if_exists: bool):
            if self.read_only:
                raise NTStatusMediaWriteProtected()
            try:
                self.vfs.rename(file_name, new_file_name, replace_existing=replace_if_exists)
                st = self.vfs.stat(new_file_name)
                file_context.path = st.path
            except Exception as exc:
                self._translate_error(exc)

        def read_directory(self, file_context: _OpenContext, marker: str | None):
            try:
                entries: list[dict[str, Any]] = []
                # Include "." and ".." for non-root directories
                cur_st = self.vfs.stat(file_context.path)
                if file_context.path != "":
                    dot = _stat_to_file_info(cur_st)
                    dot["file_name"] = "."
                    entries.append(dot)

                    parent_path = file_context.path.rsplit("/", 1)[0] if "/" in file_context.path else ""
                    p_st = self.vfs.stat(parent_path)
                    dotdot = _stat_to_file_info(p_st)
                    dotdot["file_name"] = ".."
                    entries.append(dotdot)

                for child in self.vfs.listdir(file_context.path):
                    leaf = child.path.rsplit("/", 1)[-1]
                    info = _stat_to_file_info(child)
                    info["file_name"] = leaf
                    entries.append(info)

                if marker is not None:
                    for idx, e in enumerate(entries):
                        if e["file_name"] == marker:
                            return entries[idx + 1 :]
                    return []
                return entries
            except Exception as exc:
                self._translate_error(exc)

    return VaultWinFspOperations


class WinFspMount:
    """Lifecycle wrapper around a mounted `winfspy.FileSystem` instance."""

    def __init__(
        self,
        mountpoint: Path | str,
        vault_fs: VaultFS,
        *,
        volume_label: str = "MyLocker",
        read_only: bool = False,
    ) -> None:
        self.mountpoint = str(mountpoint)
        self.vault_fs = vault_fs
        self.volume_label = volume_label
        self.read_only = read_only
        self._fs: Any = None
        self._running = False

    def start(self) -> None:
        if self._running:
            return
        from winfspy import FileSystem

        ops_cls = _build_winfsp_operations_class()
        ops = ops_cls(self.vault_fs, volume_label=self.volume_label, read_only=self.read_only)
        self._fs = FileSystem(
            self.mountpoint,
            ops,
            sector_size=512,
            sectors_per_allocation_unit=8,
            volume_creation_time=_ns_to_filetime(self.vault_fs.stat("").mtime_ns),
            volume_serial_number=int.from_bytes(self.vault_fs.ov.header.vault_id[:4], "little"),
            file_info_timeout=1000,
            case_sensitive_search=False,
            case_preserved_names=True,
            unicode_on_disk=True,
            persistent_acls=True,
            post_cleanup_when_modified_only=True,
            um_file_context_is_user_context2=True,
            file_system_name="MyLockerFS",
        )
        self._fs.start()
        self._running = True

    def stop(self) -> None:
        if not self._running:
            return
        try:
            if self._fs is not None:
                self._fs.stop()
        finally:
            self._fs = None
            self._running = False

    @property
    def is_running(self) -> bool:
        return self._running
