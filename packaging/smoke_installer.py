"""Install, launch through the Start Menu shortcut, and uninstall SCOPE."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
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


def _stop_installed_processes(path: Path) -> None:
    script = (
        "Get-CimInstance Win32_Process | "
        "Where-Object { $_.ExecutablePath -eq "
        "(Join-Path $env:SCOPE_INSTALL_DIR 'scope-windows-x64.exe') } | "
        "Select-Object -ExpandProperty ProcessId"
    )
    env = {**os.environ, "SCOPE_INSTALL_DIR": str(path)}
    result = subprocess.run(
        [
            "powershell.exe", "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "RemoteSigned", "-Command", script,
        ],
        capture_output=True, text=True, timeout=30, check=False, env=env,
    )
    if result.returncode != 0 or not result.stdout.strip():
        raise AssertionError("Installed GUI process was not found for cleanup")
    for line in result.stdout.splitlines():
        if line.strip().isdigit():
            subprocess.run(
                ["taskkill", "/PID", line.strip(), "/T", "/F"],
                capture_output=True, timeout=15, check=False,
            )


def main() -> None:
    installer = str(Path(sys.argv[1]).resolve())
    install_dir = Path(tempfile.mkdtemp(prefix="SCOPE Installation "))
    start_menu = (
        Path(os.environ["APPDATA"])
        / "Microsoft/Windows/Start Menu/Programs/SCOPE/SCOPE.lnk"
    )
    desktop = Path(os.environ["USERPROFILE"]) / "Desktop/SCOPE.lnk"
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
        _close_window()
        deadline = time.monotonic() + 30
        while _windows() and time.monotonic() < deadline:
            time.sleep(0.25)
        assert not _windows(), "SCOPE window remained open before uninstall"
        _stop_installed_processes(install_dir)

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
        if start_menu.exists():
            start_menu.unlink()
        if desktop.exists():
            desktop.unlink()


if __name__ == "__main__":
    main()
