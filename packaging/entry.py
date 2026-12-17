"""PyInstaller entry point: an absolute import, since a frozen script has no package context."""

import sys

from wpspy.cli import main

if __name__ == "__main__":
    sys.exit(main())
