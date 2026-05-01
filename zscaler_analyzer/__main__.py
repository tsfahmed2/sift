"""Allow running the package as: python3 -m zscaler_analyzer"""

import sys
from .cli import main

sys.exit(main())
