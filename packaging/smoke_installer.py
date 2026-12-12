"""Install, launch through the Start Menu shortcut, and uninstall SCOPE."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

from smoke_gui import WINDOW_PREFIX, _close_window, _windows


def _wait_for_absence(path: Path, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not path.exists():
            return
        time.sleep(0.25)
    raise AssertionError(f"Path was not removed: {path.name}")


def _wait_for_install_removal(path: Path, timeout: float) -> None:
    installed = [
        "scope-windows-x64.exe", "scope-cli-x64.exe", "LICENSE.txt",
        "README.md", "WINDOWS.md", "unins000.exe", "unins000.dat",
    ]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not path.exists() or not any((path / name).exists() for name in installed):
            return
        time.sleep(0.25)
    remaining = [name for name in installed if (path / name).exists()]
    raise AssertionError(f"Installed files remain: {remaining}")


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dw_size", wintypes.DWORD),
        ("cnt_usage", wintypes.DWORD),
        ("th32_process_id", wintypes.DWORD),
        ("th32_default_heap_id", ctypes.c_void_p),
        ("th32_module_id", wintypes.DWORD),
        ("cnt_threads", wintypes.DWORD),
        ("th32_parent_process_id", wintypes.DWORD),
        ("pc_pri_class_base", ctypes.c_long),
        ("dw_flags", wintypes.DWORD),
        ("sz_exe_file", ctypes.c_wchar * 260),
    ]


def _kernel32():
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(_ProcessEntry),
    )
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(_ProcessEntry),
    )
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
    )
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.QueryFullProcessImageNameW.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    )
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _window_process_ids() -> set[int]:
    user32 = ctypes.windll.user32
    user32.GetWindowThreadProcessId.argtypes = (
        wintypes.HWND, ctypes.POINTER(wintypes.DWORD),
    )
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    pids: set[int] = set()
    for handle, _title in _windows():
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(wintypes.HWND(handle), ctypes.byref(pid))
        if pid.value:
            pids.add(int(pid.value))
    return pids


def _process_parents() -> dict[int, int]:
    kernel32 = _kernel32()
    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snapshot or snapshot == wintypes.HANDLE(-1).value:
        raise OSError("Could not enumerate running processes")
    try:
        entry = _ProcessEntry()
        entry.dw_size = ctypes.sizeof(entry)
        parents: dict[int, int] = {}
        if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                parents[int(entry.th32_process_id)] = int(
                    entry.th32_parent_process_id
                )
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
        return parents
    finally:
        kernel32.CloseHandle(snapshot)


def _process_cleanup_ids(window_pids: set[int], install_dir: Path) -> set[int]:
    # The window belongs to the extracted one-file child process. Include
    # only its bootloader parent when that parent is the installed GUI. Do
    # not walk descendants broadly. Collector subprocesses can be siblings
    # under a shared parent and are not part of the installed GUI tree.
    parents = _process_parents()
    cleanup = set(window_pids)
    installed_exe = str(install_dir / "scope-windows-x64.exe").casefold()
    for pid in window_pids:
        parent = parents.get(pid)
        image = _process_image_path(parent) if parent else None
        if (
            parent
            and image is not None
            and image.casefold() == installed_exe
        ):
            cleanup.add(parent)
    return cleanup


def _process_exited(pid: int) -> bool:
    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return ctypes.get_last_error() == 87
    try:
        status = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(status)):
            return False
        return status.value != 259
    finally:
        kernel32.CloseHandle(handle)


def _process_image_path(pid: int) -> str | None:
    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(
            handle, 0, buffer, ctypes.byref(size)
        ):
            return buffer.value
        return None
    finally:
        kernel32.CloseHandle(handle)


def _wait_for_processes_exit(pids: set[int], timeout: float) -> list[int]:
    deadline = time.monotonic() + timeout
    while True:
        alive = sorted(pid for pid in pids if not _process_exited(pid))
        if not alive or time.monotonic() >= deadline:
            return alive
        time.sleep(0.25)


def _stop_processes(pids: set[int], install_dir: Path) -> None:
    targets = set(pids)
    installed_exe = str(install_dir / "scope-windows-x64.exe").casefold()
    for pid in _process_parents():
        image = _process_image_path(pid)
        if image is not None and image.casefold() == installed_exe:
            targets.add(pid)
    if not targets:
        raise AssertionError("Installed GUI process was not found for cleanup")
    alive = _wait_for_processes_exit(targets, timeout=15)
    if alive:
        for pid in alive:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True, timeout=15, check=False,
            )
        # Re-check only the two process kinds that can hold the installed
        # executable. Child collector processes are not GUI blockers.
        gui_exe = str(install_dir / "scope-windows-x64.exe").casefold()
        meipath_exe = "scope-windows-x64.exe"
        remaining = []
        for pid in alive:
            image = _process_image_path(pid)
            if image is None:
                remaining.append(pid)
            elif image.casefold() == gui_exe or image.casefold().endswith(
                "\\" + meipath_exe
            ) and "\\_mei" in image.casefold():
                remaining.append(pid)
        alive = _wait_for_processes_exit(set(remaining), timeout=15) if remaining else []
    if alive:
        raise AssertionError(f"Installed SCOPE processes remained: {alive}")


def main() -> None:
    installer = str(Path(sys.argv[1]).resolve())
    install_dir = Path(tempfile.mkdtemp(prefix="SCOPE Installation "))
    start_menu = (
        Path(os.environ["APPDATA"])
        / "Microsoft/Windows/Start Menu/Programs/SCOPE/SCOPE.lnk"
    )
    desktop = Path(os.environ["USERPROFILE"]) / "Desktop/SCOPE.lnk"
    cleanup_pids: set[int] = set()
    try:
        installed = subprocess.run(
            [
                installer,
                "/VERYSILENT",
                "/SUPPRESSMSGBOXES",
                "/NORESTART",
                "/SP-",
                "/CURRENTUSER",
                f"/DIR={install_dir}",
                "/TASKS=desktopicon",
            ],
            timeout=120,
            check=False,
        )
        assert installed.returncode == 0
        assert (install_dir / "scope-windows-x64.exe").is_file()
        assert (install_dir / "scope-cli-x64.exe").is_file()
        assert start_menu.is_file()
        assert desktop.is_file()

        os.startfile(str(start_menu))  # type: ignore[attr-defined]
        deadline = time.monotonic() + 60
        running = None
        while time.monotonic() < deadline:
            windows = [title for _window, title in _windows()]
            if any(title.startswith(WINDOW_PREFIX) for title in windows):
                running = True
                break
            time.sleep(0.25)
        assert running, "Installer shortcut did not launch SCOPE"
        cleanup_pids = _process_cleanup_ids(
            _window_process_ids(), install_dir
        )
        _close_window()
        deadline = time.monotonic() + 30
        while _windows() and time.monotonic() < deadline:
            time.sleep(0.25)
        assert not _windows(), "SCOPE window remained open before uninstall"
        _stop_processes(cleanup_pids, install_dir)

        uninstaller = install_dir / "unins000.exe"
        assert uninstaller.is_file()
        removed = subprocess.run(
            [str(uninstaller), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
            timeout=120,
            check=False,
        )
        assert removed.returncode == 0
        _wait_for_install_removal(install_dir, timeout=30)
        _wait_for_absence(start_menu, timeout=15)
        _wait_for_absence(desktop, timeout=15)
        print("Per-user install, Start Menu and desktop shortcuts, launch and uninstall passed")
    finally:
        _close_window()
        if cleanup_pids:
            try:
                _stop_processes(cleanup_pids, install_dir)
            except Exception:
                pass
        if start_menu.exists():
            start_menu.unlink()
        if desktop.exists():
            desktop.unlink()


if __name__ == "__main__":
    main()
