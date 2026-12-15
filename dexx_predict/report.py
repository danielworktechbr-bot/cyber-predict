"""Compatibilidade: reexporta ``cyber_predict.report`` (nome antigo)."""

from cyber_predict.report import *  # noqa: F401,F403
from cyber_predict import report as _impl
import sys as _sys
_sys.modules[__name__] = _impl
