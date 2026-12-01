"""WinFsp driver detection and embedded offline MSI installer helper (Windows)."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path


def _winfsp_candidate_dlls() -> list[Path]:
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    return [
        Path(pf86) / "WinFsp" / "bin" / "winfsp-x64.dll",
        Path(pf) / "WinFsp" / "bin" / "winfsp-x64.dll",
        Path(pf86) / "WinFsp" / "bin" / "winfsp-x86.dll",
    ]


def is_winfsp_installed() -> bool:
    """Return True if the WinFsp runtime DLL is installed on this Windows host."""
    if sys.platform != "win32":
        return False

    for dll in _winfsp_candidate_dlls():
        if dll.is_file():
            return True

    try:
        import winreg

        for hive in (winreg.HKEY_LOCAL_MACHINE,):
            for subkey in (r"SOFTWARE\WinFsp", r"SOFTWARE\WOW6432Node\WinFsp"):
                try:
                    with winreg.OpenKey(hive, subkey) as k:
                        install_dir, _ = winreg.QueryValueEx(k, "InstallDir")
                        if install_dir:
                            p = Path(install_dir) / "bin" / "winfsp-x64.dll"
                            if p.is_file():
                                return True
                except OSError:
                    continue
    except Exception:
        pass
    return False


def is_winfspy_available() -> bool:
    """Return True if both WinFsp driver and the `winfspy` Python binding are importable."""
    if not is_winfsp_installed():
        return False
    try:
        import winfspy  # noqa: F401

        return True
    except Exception:
        return False


def find_bundled_winfsp_msi(extra_roots: list[Path] | None = None) -> Path | None:
    """Locate an embedded `drivers/winfsp*.msi` installer inside the app bundle or USB drive."""
    roots: list[Path] = []
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        roots.append(exe_dir)
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            roots.append(Path(meipass))
    else:
        roots.append(Path(__file__).resolve().parent.parent)

    if extra_roots:
        roots.extend(extra_roots)

    for root in roots:
        for sub in (root / "drivers", root / "MyLocker" / "drivers"):
            if sub.is_dir():
                exact = sub / "winfsp.msi"
                if exact.is_file():
                    return exact
                matches = sorted(sub.glob("winfsp*.msi"), reverse=True)
                if matches:
                    return matches[0]
    return None


def install_winfsp_msi(msi_path: Path, *, timeout_s: float = 120.0) -> tuple[bool, str]:
    """Install a bundled WinFsp MSI silently with UAC elevation on Windows.

    Returns (success, message).
    """
    if sys.platform != "win32":
        return False, "WinFsp kurulumu yalnızca Windows ortamında desteklenir."
    msi_path = Path(msi_path).resolve()
    if not msi_path.is_file():
        return False, f"WinFsp kurulum dosyası bulunamadı: {msi_path}"

    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    SEE_MASK_NOCLOSEPROCESS = 0x00000040
    SW_HIDE = 0
    WAIT_OBJECT_0 = 0x00000000

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = "msiexec.exe"
    sei.lpParameters = f'/i "{msi_path}" /qn /norestart'
    sei.nShow = SW_HIDE

    ok = shell32.ShellExecuteExW(ctypes.byref(sei))
    if not ok:
        err = ctypes.get_last_error()
        if err == 1223:  # ERROR_CANCELLED (user declined UAC)
            return False, "Yönetici izni (UAC) reddedildiği için WinFsp kurulumu iptal edildi."
        return False, f"WinFsp kurulumu başlatılamadı (WinError {err})."

    try:
        if sei.hProcess:
            res = kernel32.WaitForSingleObject(sei.hProcess, int(timeout_s * 1000))
            if res != WAIT_OBJECT_0:
                return False, "WinFsp kurulumu zaman aşımına uğradı."
            exit_code = wintypes.DWORD(0)
            kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code))
            # 0 = success, 3010 = success (reboot recommended)
            if exit_code.value not in (0, 3010):
                return False, f"WinFsp MSI kurulumu hata koduyla sonlandı: {exit_code.value}"
    finally:
        if sei.hProcess:
            kernel32.CloseHandle(sei.hProcess)

    # Brief wait for DLL registration to settle
    for _ in range(10):
        if is_winfsp_installed():
            return True, "WinFsp sürücüsü başarıyla kuruldu."
        time.sleep(0.2)

    return False, "Kurulum tamamlandı ancak WinFsp DLL dosyası doğrulanamadı (yeniden başlatma gerekebilir)."
