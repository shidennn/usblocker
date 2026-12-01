"""Per-device credential remembering using Windows DPAPI + USB-derived entropy.

Security model:
- `pOptionalEntropy = HKDF(K_usb, salt=key_id, info="MyLocker/v1/device-remember", 32)`
- `K_usb` is NEVER stored on the host.
- Without the USB inserted, even local Administrator/SYSTEM cannot decrypt the
  stored DPAPI blob because `pOptionalEntropy` requires `K_usb`.
- On another computer, the DPAPI blob does not exist (and is bound to this
  Windows user + machine), so the user is prompted for their password once.
- Trade-off (explicitly opt-in): if an attacker steals BOTH this specific PC's
  logged-in Windows account AND the physical USB key, password entry is bypassed
  on this device.
"""

from __future__ import annotations

import base64
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from mlref import fsops
from mlref.crypto import hkdf
from mlref.keyfile import KeyFile

L_DEVICE_REMEMBER = b"MyLocker/v1/device-remember"

ProtectFn = Callable[[bytes, bytes], bytes]
UnprotectFn = Callable[[bytes, bytes], bytes]


def _derive_entropy(keyfile: KeyFile) -> bytes:
    return hkdf(keyfile.k_usb, keyfile.key_id, L_DEVICE_REMEMBER, 32)


def _win_dpapi_protect(data: bytes, entropy: bytes) -> bytes:
    if sys.platform != "win32":
        raise NotImplementedError("Windows DPAPI is only available on Windows")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    in_buf = ctypes.create_string_buffer(data, len(data))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = DATA_BLOB(len(data), in_buf)
    ent_blob = DATA_BLOB(len(entropy), ent_buf)
    out_blob = DATA_BLOB()

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "MyLockerDeviceRemember",
        ctypes.byref(ent_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _win_dpapi_unprotect(blob_bytes: bytes, entropy: bytes) -> bytes:
    if sys.platform != "win32":
        raise NotImplementedError("Windows DPAPI is only available on Windows")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    in_buf = ctypes.create_string_buffer(blob_bytes, len(blob_bytes))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = DATA_BLOB(len(blob_bytes), in_buf)
    ent_blob = DATA_BLOB(len(entropy), ent_buf)
    out_blob = DATA_BLOB()

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


@dataclass
class RememberedSecret:
    password: str | None
    precomputed_k_pw: dict[tuple[bytes, bytes, int, int], bytes]


class DeviceAuthStore:
    """Stores and loads DPAPI+USB-entropy protected device credentials."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        protect_fn: ProtectFn | None = None,
        unprotect_fn: UnprotectFn | None = None,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._protect = protect_fn or _win_dpapi_protect
        self._unprotect = unprotect_fn or _win_dpapi_unprotect

    @property
    def is_supported(self) -> bool:
        return sys.platform == "win32" or (
            self._protect is not _win_dpapi_protect and self._unprotect is not _win_dpapi_unprotect
        )

    def _path(self, key_id_hex: str) -> Path:
        return self.cache_dir / f"device_auth_{key_id_hex}.bin"

    def has_remembered(self, key_id_hex: str) -> bool:
        return self._path(key_id_hex).is_file()

    def save(
        self,
        keyfile: KeyFile,
        password: str | None,
        precomputed_k_pw: dict[tuple[bytes, bytes, int, int], bytes] | None = None,
    ) -> None:
        entries = []
        for (kid, pw_salt, m_kib, t), k_pw in (precomputed_k_pw or {}).items():
            entries.append(
                {
                    "kid": kid.hex(),
                    "salt": pw_salt.hex(),
                    "m": m_kib,
                    "t": t,
                    "k": base64.b64encode(k_pw).decode("ascii"),
                }
            )
        payload = json.dumps({"v": 1, "pw": password, "kpws": entries}).encode("utf-8")
        entropy = _derive_entropy(keyfile)
        protected = self._protect(payload, entropy)

        dst = self._path(keyfile.key_id.hex())
        tmp = dst.with_suffix(".bin.tmp")
        fsops.fsync_write(tmp, protected)
        fsops.atomic_replace(tmp, dst)

    def load(self, keyfile: KeyFile) -> RememberedSecret | None:
        p = self._path(keyfile.key_id.hex())
        if not p.is_file():
            return None
        try:
            entropy = _derive_entropy(keyfile)
            raw = self._unprotect(p.read_bytes(), entropy)
            obj = json.loads(raw.decode("utf-8"))
            if obj.get("v") != 1:
                return None
            kpws: dict[tuple[bytes, bytes, int, int], bytes] = {}
            for e in obj.get("kpws", []):
                key = (bytes.fromhex(e["kid"]), bytes.fromhex(e["salt"]), int(e["m"]), int(e["t"]))
                kpws[key] = base64.b64decode(e["k"])
            return RememberedSecret(password=obj.get("pw"), precomputed_k_pw=kpws)
        except Exception:
            return None

    def forget(self, key_id_hex: str) -> None:
        self._path(key_id_hex).unlink(missing_ok=True)
