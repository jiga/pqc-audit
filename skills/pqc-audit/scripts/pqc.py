#!/usr/bin/env python3
"""pqc-audit entry point. Usage: python3 scripts/pqc.py <command> [target] [options]  (see --help)

Stdlib-only, Python 3.9+. Runs from any working directory.
"""
import os
import sys

if sys.version_info < (3, 9):
    sys.exit("pqc-audit needs Python 3.9 or newer")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pqcaudit.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
