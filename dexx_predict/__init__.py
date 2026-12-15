"""Compatibilidade: o projeto foi renomeado para Cyber Predict.

Este pacote antigo apenas reexporta ``cyber_predict`` para não quebrar
scripts existentes. Código novo deve importar ``cyber_predict``.
"""

from cyber_predict import __version__  # noqa: F401
