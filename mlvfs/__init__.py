"""MyLocker transparent Virtual File System (VFS) layer.

Provides:
- `rblob.RandomAccessBlob`: format-v1 compatible random-access chunked AES-256-GCM I/O
- `backend.VaultFS`: platform-independent thread-safe virtual filesystem over an OpenVault
- `winfsp_fs`: Windows WinFsp filesystem adapter (Windows only)
- `mount_manager`: atomic directory-swap mounting & crash recovery
- `winfsp_installer`: WinFsp detection and embedded MSI installation helper
"""

from .backend import VaultFS, VfsStat
from .rblob import RandomAccessBlob

__all__ = ["RandomAccessBlob", "VaultFS", "VfsStat"]
