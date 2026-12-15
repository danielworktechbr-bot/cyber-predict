"""Compatibilidade: reexporta ``cyber_predict.engine`` (nome antigo)."""

from cyber_predict.engine import *  # noqa: F401,F403
from cyber_predict import engine as _impl
import sys as _sys
_sys.modules[__name__] = _impl
