"""Quick-start runner for the Safety Hub web app.

Usage:
    python run.py

Self-bootstrapping: if Flask isn't importable in the current Python
(e.g. `python` resolves to a bare venv that doesn't have our deps),
this script will fall back to the project's local .venv, or create
one if it doesn't exist, so `python run.py` "just works".
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
VENV_DIR = PROJECT_ROOT / ".venv"
VENV_PY = VENV_DIR / "Scripts" / "python.exe"
REQUIREMENTS = PROJECT_ROOT / "requirements.txt"


def _has_flask() -> bool:
    try:
        import flask  # noqa: F401
        return True
    except ImportError:
        return False


def _venv_has_flask() -> bool:
    if not VENV_PY.exists():
        return False
    try:
        subprocess.run(
            [str(VENV_PY), "-c", "import flask, pytest"],
            check=True,
            capture_output=True,
        )
        return True
    except subprocess.CalledProcessError:
        return False


def _create_venv_with_flask() -> None:
    """Create .venv and install requirements using a Python that has pip."""
    # Find a Python that has pip available
    candidates = [sys.executable]
    winget_py = Path(r"C:\Users\proart\AppData\Local\Programs\Python\Python312\python.exe")
    if winget_py.exists():
        candidates.append(str(winget_py))

    for py in candidates:
        try:
            r = subprocess.run(
                [py, "-m", "pip", "--version"],
                capture_output=True, text=True, timeout=10,
            )
            if r.returncode == 0:
                print(f"[bootstrap] using Python with pip: {py}")
                break
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    else:
        print(
            "[bootstrap] Could not find any Python with pip available.\n"
            "           Please install Python 3.10+ from python.org and rerun.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[bootstrap] creating venv at {VENV_DIR} ...")
    subprocess.run([py, "-m", "venv", str(VENV_DIR)], check=True)
    print("[bootstrap] installing requirements ...")
    subprocess.run(
        [str(VENV_PY), "-m", "pip", "install", "-r", str(REQUIREMENTS)],
        check=True,
    )
    print("[bootstrap] done.\n")


def _ensure_flask() -> None:
    """Make sure Flask is available, bootstrapping the venv if needed."""
    if _has_flask():
        return  # current interpreter is fine

    # Try the local venv
    if not VENV_PY.exists():
        print("[bootstrap] Flask not found; bootstrapping local venv ...")
        _create_venv_with_flask()

    if not _venv_has_flask():
        # Venv exists but Flask is missing; (re)install
        print("[bootstrap] venv present but Flask missing; reinstalling ...")
        subprocess.run(
            [str(VENV_PY), "-m", "pip", "install", "-r", str(REQUIREMENTS)],
            check=True,
        )

    # Re-exec ourselves under the venv python
    print(f"[bootstrap] re-launching under {VENV_PY}")
    os.execv(str(VENV_PY), [str(VENV_PY), str(Path(__file__).resolve()), *sys.argv[1:]])


def main() -> None:
    _ensure_flask()

    # Import after the bootstrap dance, so we know Flask is present.
    from app import create_app  # noqa: E402

    host = os.environ.get("SAFETY_HUB_HOST", "127.0.0.1")
    port = int(os.environ.get("SAFETY_HUB_PORT", "5000"))
    debug = os.environ.get("SAFETY_HUB_DEBUG", "0") == "1"

    app = create_app()
    print(f"\n  🛡️  Safety Hub running at http://{host}:{port}\n")
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    main()
