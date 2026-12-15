"""Ponto de entrada para ``python3 -m cyber_predict``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
