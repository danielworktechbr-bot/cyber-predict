"""Compatibilidade: ``python3 -m dexx_predict`` roda o Cyber Predict."""

import sys

from cyber_predict.cli import main

if __name__ == "__main__":
    sys.exit(main())
