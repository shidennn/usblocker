"""Named Pipe IPC server for `mlstub.exe` + Windows Job Object lifecycle manager.

When the user double-clicks a locked `.exe` (which is a copy of `mlstub.exe`
with a 24-byte `MLSTUB\\0\\0 + item_id[16]` overlay):
  1. `mlstub.exe` connects to `\\\\.\\pipe\\MyLocker-Launcher-<USER_SID>`.
  2. Sends a length-prefixed JSON request `{item_id, stub_path, cwd, args}`.
  3. If USB is connected and the central items vault is mounted via WinFsp,
     `StubLauncherServer` starts the real encrypted `.exe` directly from the
     VFS mountpoint via `CreateProcessW` inside a Windows Job Object.
  4. When the USB is removed, `terminate_all()` closes/terminates all Job
     Objects so every launched `.exe` (and its children) exits cleanly before
     WinFsp unmounts.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import struct
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

STUB_OVERLAY_MAGIC = b"MLSTUB\x00\x00"
STUB_OVERLAY_LEN = 24  # 8-byte magic + 16-byte item_id
MAX_IPC_MSG = 65536


# --- stub binary helpers ----------------------------------------------------

def find_stub_binary(extra_roots: list[Path] | None = None) -> Path | None:
    """Find compiled `mlstub.exe` in the app directory or repo."""
    roots: list[Path] = []
    if getattr(sys, "frozen", False):
        roots.append(Path(sys.executable).resolve().parent)
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            roots.append(Path(meipass))
    else:
        roots.append(Path(__file__).resolve().parent.parent)
    if extra_roots:
        roots.extend(extra_roots)

    for root in roots:
        for candidate in (root / "mlstub" / "mlstub.exe", root / "mlstub.exe"):
            if candidate.is_file():
                return candidate
    return None


def write_stub_file(stub_template: Path, dst_exe: Path, item_id_hex: str) -> None:
    """Copy `mlstub.exe` to `dst_exe` and append the 24-byte overlay identifying `item_id`."""
    raw_id = bytes.fromhex(item_id_hex)
    if len(raw_id) != 16:
        raise ValueError("item_id must be 16 bytes (32 hex chars)")
    dst_exe = Path(dst_exe)
    shutil.copyfile(stub_template, dst_exe)
    with open(dst_exe, "ab") as f:
        f.write(STUB_OVERLAY_MAGIC + raw_id)
        f.flush()
        os.fsync(f.fileno())


def parse_stub_overlay(exe_path: Path) -> str | None:
    """Return `item_id_hex` if `exe_path` ends with a valid MLSTUB overlay, else None."""
    p = Path(exe_path)
    try:
        size = p.stat().st_size
        if size < STUB_OVERLAY_LEN:
            return None
        with open(p, "rb") as f:
            f.seek(size - STUB_OVERLAY_LEN)
            tail = f.read(STUB_OVERLAY_LEN)
        if tail[:8] == STUB_OVERLAY_MAGIC:
            return tail[8:].hex()
    except OSError:
        return None
    return None


# --- Windows user SID & Job Object helpers ----------------------------------

def get_current_user_sid() -> str:
    """Return current Windows user SID string (e.g. 'S-1-5-21-...')."""
    if sys.platform != "win32":
        return f"uid-{os.getuid()}"
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    TOKEN_QUERY = 0x0008
    TokenUser = 1

    h_token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(h_token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(h_token, TokenUser, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(h_token, TokenUser, buf, needed.value, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER starts with PSID (pointer at offset 0)
        psid = ctypes.c_void_p.from_buffer(buf).value
        sid_str_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(psid), ctypes.byref(sid_str_ptr)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return sid_str_ptr.value
        finally:
            kernel32.LocalFree(sid_str_ptr)
    finally:
        kernel32.CloseHandle(h_token)


def launcher_pipe_name() -> str:
    return rf"\\.\pipe\MyLocker-Launcher-{get_current_user_sid()}"


class ProcessTracker:
    """Tracks launched encrypted executables and terminates them cleanly on USB removal."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._job_handle: int | None = None
        self._procs: list[subprocess.Popen] = []

    def _ensure_job(self) -> int | None:
        if sys.platform != "win32":
            return None
        if self._job_handle is not None:
            return self._job_handle
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        h_job = kernel32.CreateJobObjectW(None, None)
        if not h_job:
            log.warning("CreateJobObjectW failed: %s", ctypes.get_last_error())
            return None

        # Set JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so closing the job kills all descendants
        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in ("r", "w", "o", "rt", "wt", "ot")]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        JobObjectExtendedLimitInformation = 9
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        kernel32.SetInformationJobObject(
            wintypes.HANDLE(h_job),
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        self._job_handle = h_job
        return h_job

    def launch(self, exe_path: Path, *, cwd: Path | None = None, args: list[str] | None = None) -> int:
        """Start `exe_path` and register it under our Job Object. Returns PID."""
        cmd = [str(exe_path), *(args or [])]
        work_dir = str(cwd) if cwd and Path(cwd).is_dir() else str(exe_path.parent)
        with self._lock:
            proc = subprocess.Popen(cmd, cwd=work_dir)
            self._procs.append(proc)
            if sys.platform == "win32":
                h_job = self._ensure_job()
                if h_job:
                    import ctypes
                    from ctypes import wintypes

                    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    PROCESS_SET_QUOTA = 0x0100
                    PROCESS_TERMINATE = 0x0001
                    h_proc = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, proc.pid)
                    if h_proc:
                        try:
                            kernel32.AssignProcessToJobObject(wintypes.HANDLE(h_job), wintypes.HANDLE(h_proc))
                        finally:
                            kernel32.CloseHandle(h_proc)
            return proc.pid

    def terminate_all(self) -> None:
        """Immediately terminate all launched executables and child process trees."""
        with self._lock:
            if sys.platform == "win32" and self._job_handle is not None:
                import ctypes
                from ctypes import wintypes

                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                try:
                    kernel32.TerminateJobObject(wintypes.HANDLE(self._job_handle), 1)
                finally:
                    kernel32.CloseHandle(wintypes.HANDLE(self._job_handle))
                    self._job_handle = None

            for p in self._procs:
                if p.poll() is None:
                    try:
                        p.terminate()
                        p.wait(timeout=1.5)
                    except Exception:
                        try:
                            p.kill()
                        except Exception:
                            pass
            self._procs.clear()


# --- Named Pipe IPC server (Windows) ----------------------------------------

LaunchCallback = Callable[[str | None, str | None, str | None, str | None], tuple[bool, str]]


class StubLauncherServer:
    """Named Pipe server answering launch requests from `mlstub.exe`."""

    def __init__(self, on_launch: LaunchCallback) -> None:
        self._on_launch = on_launch
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.pipe_name = launcher_pipe_name()

    def start(self) -> None:
        if sys.platform != "win32":
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve_loop, name="MyLockerStubIPC", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if sys.platform == "win32":
            # Poke pipe to unblock ConnectNamedPipe
            try:
                with open(self.pipe_name, "r+b", buffering=0):
                    pass
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _create_pipe(self):
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        PIPE_ACCESS_DUPLEX = 0x00000003
        PIPE_TYPE_BYTE = 0x00000000
        PIPE_READMODE_BYTE = 0x00000000
        PIPE_WAIT = 0x00000000
        PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
        SDDL_REVISION_1 = 1

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL),
            ]

        sid = get_current_user_sid()
        sddl = f"D:P(A;;GA;;;{sid})"
        sd = ctypes.c_void_p()
        sa_ptr = None
        if advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, ctypes.byref(sd), None
        ):
            sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd.value, False)
            sa_ptr = ctypes.byref(sa)

        try:
            kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
            h_pipe = kernel32.CreateNamedPipeW(
                self.pipe_name,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                16,
                MAX_IPC_MSG,
                MAX_IPC_MSG,
                0,
                sa_ptr,
            )
            return h_pipe
        finally:
            if sd.value:
                kernel32.LocalFree(sd)

    def _serve_loop(self) -> None:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        ERROR_PIPE_CONNECTED = 535

        while not self._stop.is_set():
            h_pipe = self._create_pipe()
            if not h_pipe or h_pipe == INVALID_HANDLE_VALUE:
                log.error("CreateNamedPipeW failed: %s", ctypes.get_last_error())
                self._stop.wait(1.0)
                continue

            try:
                connected = kernel32.ConnectNamedPipe(h_pipe, None)
                if not connected and ctypes.get_last_error() != ERROR_PIPE_CONNECTED:
                    continue
                if self._stop.is_set():
                    break
                self._handle_client(kernel32, h_pipe)
            except Exception:
                log.exception("Error handling stub IPC client")
            finally:
                kernel32.DisconnectNamedPipe(h_pipe)
                kernel32.CloseHandle(h_pipe)

    def _handle_client(self, kernel32, h_pipe) -> None:
        import ctypes
        from ctypes import wintypes

        hdr = ctypes.create_string_buffer(4)
        n_read = wintypes.DWORD(0)
        if not kernel32.ReadFile(h_pipe, hdr, 4, ctypes.byref(n_read), None) or n_read.value != 4:
            return
        (msg_len,) = struct.unpack("<I", hdr.raw)
        if msg_len == 0 or msg_len > MAX_IPC_MSG:
            return

        body = ctypes.create_string_buffer(msg_len)
        got = 0
        while got < msg_len:
            chunk_read = wintypes.DWORD(0)
            ok = kernel32.ReadFile(
                h_pipe,
                ctypes.byref(body, got),
                msg_len - got,
                ctypes.byref(chunk_read),
                None,
            )
            if not ok or chunk_read.value == 0:
                return
            got += chunk_read.value

        try:
            req = json.loads(body.raw.decode("utf-8"))
            ok, message = self._on_launch(
                req.get("item_id"),
                req.get("stub_path"),
                req.get("cwd"),
                req.get("args"),
            )
            resp = json.dumps({"ok": ok, "message": message}, ensure_ascii=False).encode("utf-8")
        except Exception as exc:
            resp = json.dumps({"ok": False, "message": str(exc)}, ensure_ascii=False).encode("utf-8")

        framed = struct.pack("<I", len(resp)) + resp
        written = wintypes.DWORD(0)
        kernel32.WriteFile(h_pipe, framed, len(framed), ctypes.byref(written), None)
        kernel32.FlushFileBuffers(h_pipe)


# --- Windows HKCU .mlock fallback association -------------------------------

def register_mlock_association(app_command: str | None = None) -> bool:
    """Register per-user (no-admin) `.mlock` file association in HKCU."""
    if sys.platform != "win32":
        return False
    try:
        import winreg

        if app_command is None:
            if getattr(sys, "frozen", False):
                app_command = f'"{sys.executable}" --open-mlock "%1"'
            else:
                app_py = Path(__file__).resolve().parent.parent / "gui" / "app.py"
                app_command = f'"{sys.executable}" "{app_py}" --open-mlock "%1"'

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\.mlock") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "MyLocker.LockedFile")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\MyLocker.LockedFile") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "MyLocker Şifreli Dosya")
        with winreg.CreateKey(
            winreg.HKEY_CURRENT_USER, r"Software\Classes\MyLocker.LockedFile\shell\open\command"
        ) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, app_command)
        return True
    except OSError:
        return False
