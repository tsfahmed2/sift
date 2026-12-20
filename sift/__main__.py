"""Allow running Sift via ``python -m sift``."""
from __future__ import annotations

import sys

from zscaler_analyzer.cli import main

if __name__ == "__main__":
    sys.exit(main())
