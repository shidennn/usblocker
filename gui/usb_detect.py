"""USB removable drive discovery and Windows device/power event monitoring."""

from __future__ import annotations

import ctypes
import glob
import os
import sys
import threading
import time
from typing import Callable

DRIVE_REMOVABLE = 2


def get_removable_drives() -> list[str]:
    """Returns a list of removable drive roots, e.g., ['D:\\', 'E:\\']."""
    if sys.platform != "win32":
        return []
    drives: list[str] = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if bitmask & 1:
            drive = f"{letter}:\\"
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive)
            if drive_type == DRIVE_REMOVABLE:
                drives.append(drive)
        bitmask >>= 1
    return drives


def find_keyfiles(drive_path: str) -> list[str]:
    """Searches for .mlk keyfiles in `<drive>/MyLocker/keys`."""
    keys_dir = os.path.join(drive_path, "MyLocker", "keys")
    if not os.path.isdir(keys_dir):
        return []
    return sorted(glob.glob(os.path.join(keys_dir, "*.mlk")))


def scan_for_keys() -> list[str]:
    """Scans all removable drives and returns a list of discovered `.mlk` key files."""
    found_keys: list[str] = []
    for drive in get_removable_drives():
        found_keys.extend(find_keyfiles(drive))
    return found_keys


class UsbEventMonitor:
    """Monitors USB key arrival/removal and Windows suspend/shutdown events.

    Combines a fast 0.5s polling fallback with native Windows `WM_DEVICECHANGE`
    and `WM_POWERBROADCAST` notifications when running on Windows.
    """

    def __init__(
        self,
        *,
        on_key_inserted: Callable[[str], None],
        on_key_removed: Callable[[], None],
        on_system_suspend: Callable[[], None] | None = None,
        poll_interval_s: float = 0.5,
    ) -> None:
        self._on_inserted = on_key_inserted
        self._on_removed = on_key_removed
        self._on_suspend = on_system_suspend or on_key_removed
        self._poll_interval = poll_interval_s
        self._stop = threading.Event()
        self._current_key: str | None = None
        self._lock = threading.Lock()
        self._poll_thread: threading.Thread | None = None
        self._win_thread: threading.Thread | None = None
        self._hwnd = None

    def start(self) -> None:
        self._stop.clear()
        self._poll_thread = threading.Thread(target=self._poll_loop, name="MyLockerUsbPoll", daemon=True)
        self._poll_thread.start()
        if sys.platform == "win32":
            self._win_thread = threading.Thread(target=self._win_event_loop, name="MyLockerWinEvents", daemon=True)
            self._win_thread.start()

    def stop(self) -> None:
        self._stop.set()
        if sys.platform == "win32" and self._hwnd:
            try:
                WM_CLOSE = 0x0010
                ctypes.windll.user32.PostMessageW(self._hwnd, WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._poll_thread:
            self._poll_thread.join(timeout=1.5)
        if self._win_thread:
            self._win_thread.join(timeout=1.5)

    def _check_now(self) -> None:
        keys = scan_for_keys()
        with self._lock:
            if keys:
                if self._current_key != keys[0]:
                    self._current_key = keys[0]
                    cb_arg = keys[0]
                    event = "insert"
                else:
                    event = None
                    cb_arg = None
            else:
                if self._current_key is not None:
                    self._current_key = None
                    event = "remove"
                    cb_arg = None
                else:
                    event = None
                    cb_arg = None

        if event == "insert" and cb_arg is not None:
            self._on_inserted(cb_arg)
        elif event == "remove":
            self._on_removed()

    def _poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._check_now()
            except Exception:
                pass
            self._stop.wait(self._poll_interval)

    def _win_event_loop(self) -> None:
        """Hidden Win32 message-only window catching WM_DEVICECHANGE & WM_POWERBROADCAST."""
        try:
            from ctypes import wintypes

            user32 = ctypes.WinDLL("user32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

            WM_DESTROY = 0x0002
            WM_QUERYENDSESSION = 0x0011
            WM_ENDSESSION = 0x0016
            WM_POWERBROADCAST = 0x0218
            WM_DEVICECHANGE = 0x0219

            PBT_APMSUSPEND = 0x0004
            DBT_DEVICEARRIVAL = 0x8000
            DBT_DEVICEQUERYREMOVE = 0x8001
            DBT_DEVICEREMOVECOMPLETE = 0x8004

            WNDPROC = ctypes.WINFUNCTYPE(
                ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
            )

            class WNDCLASSEXW(ctypes.Structure):
                _fields_ = [
                    ("cbSize", wintypes.UINT),
                    ("style", wintypes.UINT),
                    ("lpfnWndProc", WNDPROC),
                    ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE),
                    ("hIcon", wintypes.HICON),
                    ("hCursor", wintypes.HCURSOR),
                    ("hbrBackground", wintypes.HBRUSH),
                    ("lpszMenuName", wintypes.LPCWSTR),
                    ("lpszClassName", wintypes.LPCWSTR),
                    ("hIconSm", wintypes.HICON),
                ]

            def wnd_proc(hwnd, msg, wparam, lparam):
                if msg == WM_DEVICECHANGE:
                    if wparam == DBT_DEVICEQUERYREMOVE:
                        # Safe-eject requested: lock & unmount BEFORE OS detaches the drive
                        self._on_suspend()
                    elif wparam in (DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE):
                        self._check_now()
                elif msg == WM_POWERBROADCAST and wparam == PBT_APMSUSPEND:
                    self._on_suspend()
                elif msg in (WM_QUERYENDSESSION, WM_ENDSESSION):
                    self._on_suspend()
                    if msg == WM_QUERYENDSESSION:
                        return 1
                elif msg == WM_DESTROY:
                    user32.PostQuitMessage(0)
                    return 0
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            proc = WNDPROC(wnd_proc)
            hinst = kernel32.GetModuleHandleW(None)
            cls_name = f"MyLockerEventWnd_{os.getpid()}"

            wc = WNDCLASSEXW()
            wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
            wc.lpfnWndProc = proc
            wc.hInstance = hinst
            wc.lpszClassName = cls_name

            user32.RegisterClassExW(ctypes.byref(wc))
            hwnd = user32.CreateWindowExW(0, cls_name, "MyLockerEvents", 0, 0, 0, 0, 0, None, None, hinst, None)
            self._hwnd = hwnd
            if not hwnd:
                return

            msg = wintypes.MSG()
            while not self._stop.is_set() and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            # Polling loop still provides reliable fallback detection
            pass
