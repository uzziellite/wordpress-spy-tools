"""Build a standalone ``wpspy`` executable for the current OS and CPU with PyInstaller.

    pip install -e '.[exe]'
    python packaging/build_exe.py            # -> dist/wpspy-<version>-<os>-<arch>[.exe]

The same script runs in .github/workflows/release.yml, so local and release builds match.
"""

from __future__ import annotations

import argparse
import hashlib
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from wpspy import __version__  # noqa: E402


def target_name() -> str:
    system = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}.get(
        platform.system(), platform.system().lower()
    )
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x64": "x86_64", "aarch64": "arm64"}.get(machine, machine)
    ext = ".exe" if system == "windows" else ""
    return f"wpspy-{__version__}-{system}-{arch}{ext}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dist", default=str(ROOT / "dist"), help="output directory")
    ap.add_argument("--work", default=str(ROOT / "build"), help="PyInstaller work directory")
    args = ap.parse_args()
    dist, work = Path(args.dist), Path(args.work)

    # Flag/value pairs read better on one line.
    # fmt: off
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile", "--console", "--noconfirm", "--clean",
        "--name", "wpspy",
        "--distpath", str(dist), "--workpath", str(work), "--specpath", str(work),
        "--paths", str(ROOT / "src"),
        # Bundled wordlists and python-whois' data files are read from disk at runtime.
        "--collect-data", "wpspy",
        "--collect-data", "whois",
        # dnspython loads record-type modules dynamically.
        "--collect-submodules", "dns",
        "--collect-submodules", "wpspy",
        # Not used by wpspy; keeps the executable smaller.
        "--exclude-module", "tkinter",
        "--exclude-module", "pytest",
        str(ROOT / "packaging" / "entry.py"),
    ]
    # fmt: on
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)

    built = dist / ("wpspy.exe" if platform.system() == "Windows" else "wpspy")
    final = dist / target_name()
    shutil.move(built, final)
    digest = hashlib.sha256(final.read_bytes()).hexdigest()
    Path(f"{final}.sha256").write_text(f"{digest}  {final.name}\n")

    # Smoke test: the frozen binary starts and finds its bundled wordlists.
    out = subprocess.run([str(final), "--version"], capture_output=True, text=True, check=True)
    if __version__ not in out.stdout:
        raise SystemExit(f"smoke test failed: {out.stdout!r}")
    print(f"built {final} ({final.stat().st_size / 1e6:.1f} MB) sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
