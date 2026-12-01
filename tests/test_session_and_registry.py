"""Tests for Registry, DPAPI DeviceAuthStore, MountManager crash recovery, and SessionManager."""

from pathlib import Path

from mlref import ops
from mlref.crypto import aead_decrypt, aead_encrypt
from mlref.vault import Credentials
from mlsession.dpapi import DeviceAuthStore
from mlsession.launcher import parse_stub_overlay
from mlsession.registry import Registry
from mlsession.session import SessionManager
from mlvfs.mount_manager import MountManager, backing_path_for


class FakeMountHandle:
    """In-process fake WinFsp mount for platform-independent testing."""

    def __init__(self, mountpoint: Path, vault_fs, label: str, *, fail_on_start: bool = False):
        self.mountpoint = Path(mountpoint)
        self.vault_fs = vault_fs
        self.label = label
        self.fail_on_start = fail_on_start
        self.started = False

    def start(self) -> None:
        if self.fail_on_start:
            raise RuntimeError("simulated WinFsp start failure")
        self.started = True

    def stop(self) -> None:
        self.started = False


def _mock_dpapi_pair():
    """Simulates Windows DPAPI bound to (machine_secret || entropy) using AES-256-GCM."""
    machine_key = b"\x55" * 32

    def protect(data: bytes, entropy: bytes) -> bytes:
        assert len(entropy) == 32
        nonce = b"\xaa" * 12
        return aead_encrypt(entropy, nonce, data, machine_key)

    def unprotect(blob: bytes, entropy: bytes) -> bytes:
        assert len(entropy) == 32
        nonce = b"\xaa" * 12
        return aead_decrypt(entropy, nonce, blob, machine_key)

    return protect, unprotect


def test_dpapi_device_remember_requires_matching_usb(tmp_path, keyfile, keyfile2):
    protect, unprotect = _mock_dpapi_pair()
    store = DeviceAuthStore(tmp_path, protect_fn=protect, unprotect_fn=unprotect)

    k_pw_entry = {(keyfile.key_id, b"\x01" * 16, 8, 1): b"\x99" * 32}
    store.save(keyfile, "my-secret-pw", k_pw_entry)
    assert store.has_remembered(keyfile.key_id.hex())

    loaded = store.load(keyfile)
    assert loaded is not None
    assert loaded.password == "my-secret-pw"
    assert loaded.precomputed_k_pw == k_pw_entry

    # Wrong USB cannot decrypt even if file is renamed to match keyfile2's key_id
    src = tmp_path / f"device_auth_{keyfile.key_id.hex()}.bin"
    dst = tmp_path / f"device_auth_{keyfile2.key_id.hex()}.bin"
    dst.write_bytes(src.read_bytes())
    assert store.load(keyfile2) is None

    store.forget(keyfile.key_id.hex())
    assert not store.has_remembered(keyfile.key_id.hex())


def test_mount_manager_swap_unmount_rollback_and_crash_recovery(tmp_path, fast, keyfile):
    folder = tmp_path / "Gizli"
    folder.mkdir()
    (folder / "doc.txt").write_bytes(b"Confidential")
    ops.init(folder, keyfile, "pw", with_recovery=False, policy=fast, chunk_log2=12)

    journal = tmp_path / "state" / "active_mounts.json"
    creds = Credentials(keyfiles=(keyfile,), password="pw")

    # 1) Mount failure rolls back atomic rename cleanly
    mm_fail = MountManager(
        journal, mount_factory=lambda mp, vfs, lbl: FakeMountHandle(mp, vfs, lbl, fail_on_start=True)
    )
    try:
        mm_fail.mount_folder(folder, creds, policy=fast)
        assert False, "expected mount failure"
    except RuntimeError:
        pass
    assert folder.is_dir()
    assert not backing_path_for(folder).exists()

    # 2) Normal mount swaps Gizli -> .Gizli.mlvault; unmount restores it
    mm = MountManager(journal, mount_factory=lambda mp, vfs, lbl: FakeMountHandle(mp, vfs, lbl))
    vfs = mm.mount_folder(folder, creds, policy=fast)
    assert not folder.exists()
    assert backing_path_for(folder).is_dir()
    assert vfs.export_bytes("doc.txt") == b"Confidential"

    mm.unmount(folder)
    assert folder.is_dir()
    assert not backing_path_for(folder).exists()

    # 3) Crash recovery: mount, then abandon without calling unmount (simulating power cut)
    mm2 = MountManager(journal, mount_factory=lambda mp, vfs, lbl: FakeMountHandle(mp, vfs, lbl))
    vfs2 = mm2.mount_folder(folder, creds, policy=fast)
    assert backing_path_for(folder).is_dir()
    vfs2.close()  # close handles without unmounting

    mm_reboot = MountManager(journal, mount_factory=lambda mp, vfs, lbl: FakeMountHandle(mp, vfs, lbl))
    recovered = mm_reboot.recover_crashed_mounts()
    assert recovered == [folder.resolve()]
    assert folder.is_dir()
    assert not backing_path_for(folder).exists()


def test_session_manager_full_lifecycle_folder_file_and_exe(tmp_path, fast, keyfile):
    data_dir = tmp_path / "mylocker_data"
    reg = Registry(data_dir)
    mm = MountManager(reg.mount_journal_path, mount_factory=lambda mp, vfs, lbl: FakeMountHandle(mp, vfs, lbl))
    protect, unprotect = _mock_dpapi_pair()
    auth_store = DeviceAuthStore(data_dir, protect_fn=protect, unprotect_fn=unprotect)

    fake_stub = tmp_path / "mlstub.exe"
    fake_stub.write_bytes(b"MZ-FAKE-STUB-BINARY")

    sm = SessionManager(
        registry=reg,
        mount_manager=mm,
        auth_store=auth_store,
        policy=fast,
        stub_binary_path=fake_stub,
    )

    # First auth with password + remember_device=True
    res = sm.authenticate_usb(keyfile, password="vault-password", remember_device=True, enable_vfs=True)
    assert res.unlocked and not res.needs_password

    # 1) Protect a folder
    folder = tmp_path / "MyDocs"
    folder.mkdir()
    (folder / "secret.txt").write_bytes(b"Folder Secret")
    f_item, _ = sm.protect_folder(folder, with_recovery=False, mount_immediately=True)
    assert f_item.kind == "folder"
    assert mm.is_mounted(folder)
    assert mm.get_vault_fs(folder).export_bytes("secret.txt") == b"Folder Secret"

    # 2) Protect a single file
    single = tmp_path / "contract.pdf"
    single.write_bytes(b"%PDF-1.7 SECRET")
    s_item = sm.protect_file(single, enable_vfs=True)
    assert s_item.kind == "file"
    assert s_item.link_mode == "symlink"
    assert single.is_symlink()

    # 3) Protect a standalone .exe
    exe = tmp_path / "tool.exe"
    orig_exe_bytes = b"MZ-REAL-SECRET-EXECUTABLE-BYTES"
    exe.write_bytes(orig_exe_bytes)
    e_item = sm.protect_exe(exe, enable_vfs=True)
    assert e_item.kind == "exe"
    assert parse_stub_overlay(exe) == e_item.item_id
    assert orig_exe_bytes not in exe.read_bytes()

    # Simulate USB unplugged -> everything locks & unmounts
    sm.lock_session()
    assert not sm.is_unlocked
    assert folder.is_dir()  # restored back to encrypted folder at original path
    assert not (folder / "secret.txt").exists()  # no plaintext on disk!
    assert not mm.active_mountpoints()

    # Simulate USB re-inserted on the SAME device -> auto-unlocks via DPAPI without asking password!
    res2 = sm.authenticate_usb(keyfile, password=None, enable_vfs=True)
    assert res2.unlocked and res2.used_remembered
    assert mm.is_mounted(folder)
    assert mm.is_mounted(reg.items_mount_dir)

    # Permanently unprotect all 3 items -> original plaintext restored
    sm.unprotect_item(e_item.item_id)
    assert exe.read_bytes() == orig_exe_bytes
    assert parse_stub_overlay(exe) is None

    sm.unprotect_item(s_item.item_id)
    assert not single.is_symlink()
    assert single.read_bytes() == b"%PDF-1.7 SECRET"

    sm.unprotect_item(f_item.item_id)
    assert (folder / "secret.txt").read_bytes() == b"Folder Secret"
    assert not (folder / ".mylocker").exists()
    assert reg.list_items() == []

    sm.lock_session()
