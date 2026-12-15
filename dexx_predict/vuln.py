"""Compatibilidade: reexporta ``cyber_predict.vuln`` (nome antigo)."""

from cyber_predict.vuln import *  # noqa: F401,F403
from cyber_predict import vuln as _impl
import sys as _sys
_sys.modules[__name__] = _impl
