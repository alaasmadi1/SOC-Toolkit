"""Launcher for SOC Toolkit."""
import os
import sys

os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    try:
        import tkinter  # noqa: F401
    except ImportError:
        print("Tkinter is not installed.\n"
              "  Windows/macOS: reinstall Python from python.org and keep 'tcl/tk and IDLE' ticked.\n"
              "  Debian/Ubuntu: sudo apt install python3-tk\n"
              "  Fedora: sudo dnf install python3-tkinter")
        sys.exit(1)
    if sys.platform.startswith("win"):
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    from app import main as app_main
    app_main()


if __name__ == "__main__":
    main()
