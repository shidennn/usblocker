"""Central MyLocker SessionManager coordinating USB auth, VFS mounts, files, folders, and EXEs."""

from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from mlref import fsops, ops
from mlref import rng as _rng
from mlref import vault as _vault
from mlref.constants import PRODUCTION_POLICY, SLOT_USB, SLOT_USB_PASSWORD, VAULT_DIR, VAULT_FILE, KdfPolicy
from mlref.errors import AuthError, MyLockerError, StateError
from mlref.keyfile import KeyFile
from mlref.vault import Credentials, parse_unauthenticated
from mlvfs.backend import VaultFS
from mlvfs.mount_manager import MountManager

from .dpapi import DeviceAuthStore
from .launcher import (
    ProcessTracker,
    StubLauncherServer,
    find_stub_binary,
    parse_stub_overlay,
    register_mlock_association,
    write_stub_file,
)
from .registry import ProtectedItem, Registry

log = logging.getLogger(__name__)


@dataclass
class AuthResult:
    unlocked: bool
    needs_password: bool = False
    used_remembered: bool = False
    mounted_count: int = 0
    errors: list[str] = field(default_factory=list)


class SessionManager:
    """Owns the active USB session, mounts, protected items, and launched `.exe` processes."""

    def __init__(
        self,
        *,
        registry: Registry | None = None,
        mount_manager: MountManager | None = None,
        auth_store: DeviceAuthStore | None = None,
        policy: KdfPolicy = PRODUCTION_POLICY,
        rng: _rng.Rng = _rng.SYSTEM,
        stub_binary_path: Path | None = None,
    ) -> None:
        self.registry = registry or Registry()
        self.mounts = mount_manager or MountManager(self.registry.mount_journal_path)
        self.auth_store = auth_store or DeviceAuthStore(self.registry.base_dir)
        self.policy = policy
        self.rng = rng
        self._stub_binary_override = stub_binary_path

        self._lock = threading.RLock()
        self._active_keyfile: KeyFile | None = None
        self._active_creds: Credentials | None = None
        self._remember_active: bool = False
        self._items_vfs: VaultFS | None = None

        self.procs = ProcessTracker()
        self.ipc = StubLauncherServer(self._handle_stub_ipc)

        # Always recover any swapped folders from an unexpected crash/reboot
        self.recovered_folders = self.mounts.recover_crashed_mounts()

    # --- state properties ---------------------------------------------------

    @property
    def is_unlocked(self) -> bool:
        with self._lock:
            return self._active_keyfile is not None and self._active_creds is not None

    @property
    def active_key_id(self) -> str | None:
        with self._lock:
            return self._active_keyfile.key_id.hex() if self._active_keyfile else None

    @property
    def active_keyfile(self) -> KeyFile | None:
        with self._lock:
            return self._active_keyfile

    def _vault_needs_password(self, vault_root: Path) -> bool:
        vfile = Path(vault_root) / VAULT_DIR / VAULT_FILE
        if not vfile.is_file():
            return False
        try:
            hdr, *_ = parse_unauthenticated(vfile.read_bytes())
            return any(s.slot_type == SLOT_USB_PASSWORD for s in hdr.slots)
        except Exception:
            return False

    def _any_vault_needs_password(self, key_id_hex: str) -> bool:
        if self._vault_needs_password(self.registry.items_vault_dir):
            return True
        for item in self.registry.list_items(key_id=key_id_hex, kind="folder"):
            if self._vault_needs_password(Path(item.original_path)):
                return True
        return False

    # --- authentication & mounting ------------------------------------------

    def authenticate_usb(
        self,
        keyfile: KeyFile,
        *,
        password: str | None = None,
        remember_device: bool = False,
        enable_vfs: bool = True,
    ) -> AuthResult:
        """Authenticate an inserted USB key and mount all matching protected vaults."""
        with self._lock:
            kid_hex = keyfile.key_id.hex()
            used_remembered = False
            cached_kpws: dict[tuple[bytes, bytes, int, int], bytes] = {}

            if password is None:
                rem = self.auth_store.load(keyfile)
                if rem is not None:
                    password = rem.password
                    cached_kpws = dict(rem.precomputed_k_pw)
                    used_remembered = True

            # Check if we actually need a password to unlock any existing vault
            needs_pw = self._any_vault_needs_password(kid_hex)
            if needs_pw and not password and not cached_kpws:
                return AuthResult(unlocked=False, needs_password=True)

            creds = Credentials(keyfiles=(keyfile,), password=password, precomputed_k_pw=cached_kpws)
            errors: list[str] = []
            mounted = 0

            # 1) Mount central items_vault if it exists
            items_vfile = self.registry.items_vault_dir / VAULT_DIR / VAULT_FILE
            if items_vfile.is_file():
                try:
                    if enable_vfs:
                        self._items_vfs = self.mounts.mount_internal_vault(
                            self.registry.items_vault_dir,
                            self.registry.items_mount_dir,
                            creds,
                            policy=self.policy,
                        )
                        mounted += 1
                    else:
                        # Validate credentials even if VFS is unavailable
                        _vault.open_vault(items_vfile.read_bytes(), creds, self.policy).wipe()
                except AuthError:
                    return AuthResult(unlocked=False, needs_password=True, errors=["Yanlış parola veya USB anahtarı."])
                except Exception as exc:
                    errors.append(f"Merkezi öğe kasası bağlanamadı: {exc}")

            # 2) Mount all registered folder vaults for this USB key
            for item in self.registry.list_items(key_id=kid_hex, kind="folder"):
                folder = Path(item.original_path)
                if not folder.exists() and not (folder.parent / f".{folder.name}.mlvault").exists():
                    errors.append(f"Klasör bulunamadı: {folder}")
                    continue
                try:
                    if enable_vfs:
                        self.mounts.mount_folder(folder, creds, policy=self.policy, label=item.display_name)
                        mounted += 1
                    else:
                        vfile = folder / VAULT_DIR / VAULT_FILE
                        if vfile.is_file():
                            _vault.open_vault(vfile.read_bytes(), creds, self.policy).wipe()
                except AuthError:
                    # Roll back any mounts already started on auth failure
                    self.mounts.unmount_all()
                    self._items_vfs = None
                    return AuthResult(unlocked=False, needs_password=True, errors=["Yanlış parola veya USB anahtarı."])
                except Exception as exc:
                    errors.append(f"{item.display_name}: {exc}")

            self._active_keyfile = keyfile
            self._active_creds = creds
            self._remember_active = remember_device or used_remembered

            if self._remember_active and self.auth_store.is_supported and password is not None:
                try:
                    self.auth_store.save(keyfile, password, creds.precomputed_k_pw)
                except Exception as exc:
                    log.warning("Could not persist DPAPI remembered credentials: %s", exc)

            if enable_vfs:
                self.ipc.start()

            return AuthResult(
                unlocked=True,
                needs_password=False,
                used_remembered=used_remembered,
                mounted_count=mounted,
                errors=errors,
            )

    def lock_session(self) -> None:
        """Immediately terminate running encrypted EXEs, unmount all VFS vaults, and clear secrets."""
        with self._lock:
            try:
                self.procs.terminate_all()
            except Exception:
                log.exception("Error terminating tracked processes")

            try:
                self.ipc.stop()
            except Exception:
                log.exception("Error stopping stub IPC server")

            try:
                self.mounts.unmount_all()
            except Exception:
                log.exception("Error unmounting VFS vaults")

            self._items_vfs = None
            if self._active_creds is not None:
                self._active_creds.precomputed_k_pw.clear()
            self._active_creds = None
            self._active_keyfile = None
            self._remember_active = False

    def forget_this_device(self, key_id_hex: str | None = None) -> None:
        kid = key_id_hex or self.active_key_id
        if kid:
            self.auth_store.forget(kid)
            if kid == self.active_key_id:
                self._remember_active = False

    # --- central items_vault bootstrap --------------------------------------

    def _ensure_items_vault_mounted(self, *, enable_vfs: bool = True) -> VaultFS:
        if not self.is_unlocked or self._active_keyfile is None or self._active_creds is None:
            raise StateError("USB oturumu açık değil.")

        if self._items_vfs is not None:
            return self._items_vfs

        vroot = self.registry.items_vault_dir
        vfile = vroot / VAULT_DIR / VAULT_FILE
        if not vfile.is_file():
            vroot.mkdir(parents=True, exist_ok=True)
            ops.init(
                vroot,
                self._active_keyfile,
                self._active_creds.password,
                with_recovery=False,
                policy=self.policy,
                rng=self.rng,
            )

        if enable_vfs:
            self._items_vfs = self.mounts.mount_internal_vault(
                vroot,
                self.registry.items_mount_dir,
                self._active_creds,
                policy=self.policy,
            )
            self.ipc.start()
        else:
            self._items_vfs = VaultFS.open_vault(vroot, self._active_creds, policy=self.policy, rng=self.rng)
        return self._items_vfs

    # --- protecting items ---------------------------------------------------

    def protect_folder(
        self,
        folder_path: Path | str,
        *,
        with_recovery: bool = False,
        mount_immediately: bool = True,
    ) -> tuple[ProtectedItem, str | None]:
        """Encrypt `folder_path` in place, register it, and transparently mount it at its original path."""
        with self._lock:
            if not self.is_unlocked or self._active_keyfile is None or self._active_creds is None:
                raise StateError("Klasör kilitlemek için önce USB anahtarınızı doğrulayın.")

            folder = Path(folder_path).resolve()
            if not folder.is_dir():
                raise FileNotFoundError(f"Klasör bulunamadı: {folder}")

            existing = self.registry.find_by_path(folder)
            if existing is not None:
                raise StateError(f"Bu klasör zaten koruma listesinde: {folder}")

            vfile = folder / VAULT_DIR / VAULT_FILE
            recovery_key: str | None = None
            if not vfile.is_file():
                rep = ops.init(
                    folder,
                    self._active_keyfile,
                    self._active_creds.password,
                    with_recovery=with_recovery,
                    policy=self.policy,
                    rng=self.rng,
                )
                recovery_key = rep.recovery_key

            hdr, *_ = parse_unauthenticated(vfile.read_bytes())
            item = ProtectedItem(
                item_id=self.rng.bytes(16).hex(),
                kind="folder",
                original_path=str(folder),
                key_id=self._active_keyfile.key_id.hex(),
                vault_id=hdr.vault_id.hex(),
                display_name=folder.name,
                link_mode="dir_mount",
            )
            self.registry.add(item)

            if mount_immediately:
                self.mounts.mount_folder(folder, self._active_creds, policy=self.policy, label=item.display_name)
                if self._remember_active and self.auth_store.is_supported and self._active_creds.password is not None:
                    self.auth_store.save(
                        self._active_keyfile,
                        self._active_creds.password,
                        self._active_creds.precomputed_k_pw,
                    )
            return item, recovery_key

    def attach_existing_vault(self, folder_path: Path | str, *, mount_immediately: bool = True) -> ProtectedItem:
        """Register an already-encrypted MyLocker folder (e.g. copied from another PC) and mount it."""
        with self._lock:
            folder = Path(folder_path).resolve()
            vfile = folder / VAULT_DIR / VAULT_FILE
            if not vfile.is_file():
                raise StateError(f"Seçilen klasörde MyLocker kasası bulunamadı: {folder}")
            item, _ = self.protect_folder(folder, with_recovery=False, mount_immediately=mount_immediately)
            return item

    def protect_file(self, file_path: Path | str, *, enable_vfs: bool = True) -> ProtectedItem:
        """Encrypt a single file into the central items vault and link it at its original location."""
        with self._lock:
            if not self.is_unlocked or self._active_keyfile is None or self._active_creds is None:
                raise StateError("Dosya kilitlemek için önce USB anahtarınızı doğrulayın.")

            src = Path(file_path).resolve()
            if not src.is_file():
                raise FileNotFoundError(f"Dosya bulunamadı: {src}")
            if self.registry.find_by_path(src) is not None:
                raise StateError(f"Bu dosya zaten koruma listesinde: {src}")

            vfs = self._ensure_items_vault_mounted(enable_vfs=enable_vfs)
            item_id = self.rng.bytes(16).hex()
            rel_path = f"files/{item_id}/{src.name}"

            # Stream file into encrypted VFS blob without creating any extra plaintext copy
            vfs.import_bytes(rel_path, src.read_bytes())

            # Securely remove original plaintext
            fsops.secure_delete(src, self.rng)

            # Create transparent original-location link
            vfs_target = self.registry.items_mount_dir / Path(rel_path)
            link_mode: str = "symlink"
            try:
                os.symlink(vfs_target, src)
            except OSError:
                # Fallback when Windows Developer Mode / SeCreateSymbolicLinkPrivilege is unavailable
                link_mode = "mlock"
                mlock_path = src.with_name(src.name + ".mlock")
                meta = {"v": 1, "item_id": item_id, "name": src.name}
                mlock_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
                register_mlock_association()

            item = ProtectedItem(
                item_id=item_id,
                kind="file",
                original_path=str(src),
                key_id=self._active_keyfile.key_id.hex(),
                vault_id=vfs.ov.header.vault_id.hex(),
                display_name=src.name,
                link_mode=link_mode,  # type: ignore[arg-type]
                vault_rel_path=rel_path,
            )
            return self.registry.add(item)

    def protect_exe(self, exe_path: Path | str, *, enable_vfs: bool = True) -> ProtectedItem:
        """Encrypt a standalone `.exe` into the central items vault and place `mlstub.exe` at original path."""
        with self._lock:
            if not self.is_unlocked or self._active_keyfile is None or self._active_creds is None:
                raise StateError("Uygulama kilitlemek için önce USB anahtarınızı doğrulayın.")

            src = Path(exe_path).resolve()
            if not src.is_file():
                raise FileNotFoundError(f"Uygulama dosyası bulunamadı: {src}")
            if parse_stub_overlay(src) is not None:
                raise StateError("Bu dosya zaten bir MyLocker kilitli uygulama başlatıcısı.")
            if self.registry.find_by_path(src) is not None:
                raise StateError(f"Bu uygulama zaten koruma listesinde: {src}")

            stub_bin = self._stub_binary_override or find_stub_binary()
            if stub_bin is None or not stub_bin.is_file():
                raise StateError(
                    "mlstub.exe bulunamadı! Önce mlstub/build.bat (veya mlstub/build_linux_cross.sh) ile derleyin."
                )

            vfs = self._ensure_items_vault_mounted(enable_vfs=enable_vfs)
            item_id = self.rng.bytes(16).hex()
            rel_path = f"apps/{item_id}/{src.name}"

            vfs.import_bytes(rel_path, src.read_bytes())
            fsops.secure_delete(src, self.rng)
            write_stub_file(stub_bin, src, item_id)

            item = ProtectedItem(
                item_id=item_id,
                kind="exe",
                original_path=str(src),
                key_id=self._active_keyfile.key_id.hex(),
                vault_id=vfs.ov.header.vault_id.hex(),
                display_name=src.name,
                link_mode="stub",
                vault_rel_path=rel_path,
            )
            return self.registry.add(item)

    # --- permanently unprotecting items -------------------------------------

    def unprotect_item(self, item_id: str) -> None:
        """Permanently decrypt a protected folder, file, or exe back to normal plaintext."""
        with self._lock:
            if not self.is_unlocked or self._active_creds is None:
                raise StateError("Korumayı kaldırmak için USB anahtarınızın takılı ve doğrulanmış olması gerekir.")

            item = self.registry.get(item_id)
            if item is None:
                raise StateError(f"Öğe bulunamadı: {item_id}")

            orig = Path(item.original_path)

            if item.kind == "folder":
                if self.mounts.is_mounted(orig):
                    self.mounts.unmount(orig)
                # Extract all files back to orig and delete .mylocker
                ops.unlock(orig, self._active_creds, policy=self.policy, rng=self.rng)
                vdir = orig / VAULT_DIR
                if vdir.is_dir():
                    shutil.rmtree(vdir)
                self.registry.remove(item_id)
                return

            # File or exe in central items_vault
            vfs = self._ensure_items_vault_mounted(enable_vfs=self.mounts.is_mounted(self.registry.items_mount_dir))
            assert item.vault_rel_path is not None
            data = vfs.export_bytes(item.vault_rel_path)

            if item.kind == "exe":
                self.procs.terminate_all()
                if orig.exists() or orig.is_symlink():
                    orig.unlink()
                fsops.fsync_write(orig, data)
            else:
                if item.link_mode == "symlink":
                    if orig.is_symlink() or orig.exists():
                        orig.unlink()
                else:
                    mlock_path = orig.with_name(orig.name + ".mlock")
                    mlock_path.unlink(missing_ok=True)
                fsops.fsync_write(orig, data)

            # Remove from central vault
            vfs.unlink(item.vault_rel_path)
            parent_dir = item.vault_rel_path.rsplit("/", 1)[0]
            try:
                vfs.rmdir(parent_dir)
            except OSError:
                pass
            self.registry.remove(item_id)

    # --- launching / opening items ------------------------------------------

    def _handle_stub_ipc(
        self,
        item_id: str | None,
        stub_path: str | None,
        cwd: str | None,
        raw_args: str | None,
    ) -> tuple[bool, str]:
        with self._lock:
            if not self.is_unlocked or self._items_vfs is None:
                return False, "Bu uygulama MyLocker ile kilitlidir. Çalıştırmak için USB anahtarınızı takın."

            item = self.registry.get(item_id) if item_id else None
            if item is None and stub_path:
                item = self.registry.find_by_path(stub_path)
            if item is None or item.kind != "exe" or not item.vault_rel_path:
                return False, "Kilitli uygulama kaydı bulunamadı."

            vfs_exe = self.registry.items_mount_dir / Path(item.vault_rel_path)
            if not vfs_exe.is_file():
                return False, "Şifreli uygulama VFS üzerinde hazır değil."

            parsed_args = shlex.split(raw_args, posix=False) if raw_args else []
            work_dir = Path(cwd) if cwd else Path(item.original_path).parent
            pid = self.procs.launch(vfs_exe, cwd=work_dir, args=parsed_args)
            return True, f"Başlatıldı (PID={pid})"

    def open_item(self, item_id: str) -> None:
        """Open a folder/file or launch a protected `.exe` while USB is unlocked."""
        with self._lock:
            if not self.is_unlocked:
                raise StateError("Erişim için USB anahtarınızı takıp doğrulayın.")
            item = self.registry.get(item_id)
            if item is None:
                raise StateError("Öğe bulunamadı.")

            if item.kind == "exe":
                ok, msg = self._handle_stub_ipc(item.item_id, item.original_path, str(Path(item.original_path).parent), None)
                if not ok:
                    raise MyLockerError(msg)
                return

            if item.kind == "folder":
                target = Path(item.original_path)
            else:
                if item.link_mode == "symlink":
                    target = Path(item.original_path)
                else:
                    assert item.vault_rel_path is not None
                    target = self.registry.items_mount_dir / Path(item.vault_rel_path)

            if sys.platform == "win32":
                os.startfile(str(target))  # type: ignore[attr-defined]

    def item_status(self, item: ProtectedItem) -> str:
        """Return human-readable live status for UI display."""
        if not self.is_unlocked:
            return "🔒 Şifreli (USB Bekleniyor)"
        if item.kind == "folder":
            if self.mounts.is_mounted(Path(item.original_path)):
                return "🔓 Şifreli — USB ile Erişilebilir"
            return "⚠️ Bağlanamadı"
        if self.mounts.is_mounted(self.registry.items_mount_dir):
            return "🔓 Şifreli — USB ile Erişilebilir"
        return "🔒 Şifreli (VFS Aktif Değil)"
