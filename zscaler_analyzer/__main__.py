"""Allow running the package as `python3 -m zscaler_analyzer` or as a direct frozen entrypoint."""

import sys

if __package__:
    from .cli import main
else:
    from zscaler_analyzer.cli import main

sys.exit(main())
