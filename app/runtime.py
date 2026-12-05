"""Separate packaged resources from per-user state."""
import ctypes
import os
from pathlib import Path
import sys

PACKAGED = getattr(sys, "frozen", False)
ASSETS = Path(__file__).resolve().parent
STATE = Path(os.environ["LOCALAPPDATA"]) / "ClaudeSafeLauncher"
SYSTEM = Path(os.environ["SystemRoot"]) / "System32"
PROGRAM = Path(sys.executable)
WORKER = PROGRAM if PROGRAM.name.casefold() == "guardworker.exe" else PROGRAM.parent / "support" / "GuardWorker.exe"
MAINTENANCE = (WORKER.parent.parent / "_internal" if PACKAGED else ASSETS.parent / ".build" / "native") / "LauncherMaintenance.exe"


def tool(name, *args):
    executable = [WORKER, "--tool", name] if PACKAGED else [sys.executable, "-ISB", ASSETS / f"{name}.py"]
    return [str(arg) for arg in (*executable, *args)]


def run_system_tools_safely():
    if PACKAGED:
        # PyInstaller otherwise adds its runtime directory to the DLL search of system children.
        ctypes.windll.kernel32.SetDllDirectoryW(None)
