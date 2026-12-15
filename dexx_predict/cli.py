"""Compatibilidade: reexporta ``cyber_predict.cli`` (nome antigo)."""

from cyber_predict.cli import *  # noqa: F401,F403
from cyber_predict import cli as _impl
import sys as _sys
_sys.modules[__name__] = _impl
