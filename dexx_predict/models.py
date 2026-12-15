"""Compatibilidade: reexporta ``cyber_predict.models`` (nome antigo)."""

from cyber_predict.models import *  # noqa: F401,F403
from cyber_predict import models as _impl
import sys as _sys
_sys.modules[__name__] = _impl
