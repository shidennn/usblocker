"""Tests for platform-independent VaultFS backend and format-v1 verification compatibility."""

import pytest

from mlref import ops
from mlref.errors import PathError
from mlref.vault import Credentials
from mlvfs.backend import VaultFS


def _init_folder_vault(tmp_path, fast, keyfile):
    folder = tmp_path / "vault_folder"
    folder.mkdir()
    (folder / "hello.txt").write_bytes(b"Hello World")
    sub = folder / "docs"
    sub.mkdir()
    (sub / "note.txt").write_bytes(b"Initial Note")

    ops.init(folder, keyfile, "secret-pw", with_recovery=False, policy=fast, chunk_log2=12)
    # Plaintext must be gone after init
    assert not (folder / "hello.txt").exists()
    assert not (folder / "docs").exists()
    return folder, Credentials(keyfiles=(keyfile,), password="secret-pw")


def test_vfs_read_write_create_rename_delete_and_verify(tmp_path, fast, keyfile):
    folder, creds = _init_folder_vault(tmp_path, fast, keyfile)

    vfs = VaultFS.open_vault(folder, creds, policy=fast)
    try:
        # Case-insensitive stat & read
        st = vfs.stat("HELLO.TXT")
        assert st.path == "hello.txt"
        assert not st.is_dir and st.size == 11

        h = vfs.open_handle("\\docs\\note.txt", writable=True)
        assert vfs.read(h, 0, 100) == b"Initial Note"
        vfs.write(h, 8, b"Updated Note!")
        vfs.flush(h)
        vfs.close_handle(h)

        # Create directory and file inside it
        vfs.mkdir("projects")
        h2 = vfs.create_file("projects/plan.bin")
        payload = bytes(range(256)) * 30  # > 1 chunk (4096B)
        vfs.write(h2, 0, payload)
        vfs.close_handle(h2)

        # Rename file (including case-only rename)
        vfs.rename("hello.txt", "Hello.txt")
        assert vfs.stat("hello.txt").path == "Hello.txt"
        vfs.rename("Hello.txt", "projects/greeting.txt")
        assert not vfs.exists("hello.txt")
        assert vfs.export_bytes("projects/greeting.txt") == b"Hello World"

        # Rename directory with descendants
        vfs.rename("projects", "work")
        assert vfs.exists("work/plan.bin")
        assert vfs.exists("work/greeting.txt")
        assert not vfs.exists("projects")

        # Delete file & empty directory
        vfs.unlink("docs/note.txt")
        vfs.rmdir("docs")
        assert not vfs.exists("docs")

        # Root listing
        names = [e.path for e in vfs.listdir("")]
        assert names == ["work"]
    finally:
        vfs.close()

    # VaultFS.close() must wipe VMK
    assert vfs.ov.vmk == b""

    # Verify with standard mlref.ops.verify() — proves 100% format-v1 compliance!
    errs = ops.verify(folder, creds, policy=fast)
    assert errs == []

    # Re-open with a fresh VaultFS and confirm persistence
    vfs2 = VaultFS.open_vault(folder, creds, policy=fast)
    try:
        assert vfs2.export_bytes("work/plan.bin") == bytes(range(256)) * 30
        assert vfs2.export_bytes("work/greeting.txt") == b"Hello World"
    finally:
        vfs2.close()


def test_vfs_delete_on_close_and_path_traversal_rejected(tmp_path, fast, keyfile):
    folder, creds = _init_folder_vault(tmp_path, fast, keyfile)
    vfs = VaultFS.open_vault(folder, creds, policy=fast)
    try:
        # Path traversal must be rejected
        with pytest.raises(PathError):
            vfs.create_file("../escape.txt")
        with pytest.raises(PathError):
            vfs.stat("docs/../hello.txt")

        # Delete-on-close keeps blob readable until last handle closes
        h = vfs.open_handle("hello.txt", writable=True)
        vfs.mark_delete_on_close(h, True)
        assert vfs.read(h, 0, 5) == b"Hello"
        vfs.close_handle(h)
        assert not vfs.exists("hello.txt")
    finally:
        vfs.close()

    assert ops.verify(folder, creds, policy=fast) == []
