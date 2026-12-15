"""Compatibilidade: reexporta ``cyber_predict.collectors`` (nome antigo)."""

from cyber_predict.collectors import *  # noqa: F401,F403
from cyber_predict import collectors as _impl
import sys as _sys
_sys.modules[__name__] = _impl
