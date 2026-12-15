"""Tipos de dados do Cyber Predict."""

from dataclasses import dataclass, field

@dataclass
class Finding:
    rule_id: str
    title: str
    weight: int
    category: str
    mitre: str
    nist: str
    action: str
    horizon_days: int

@dataclass
class Assessment:
    score: int
    level: str
    confidence: str
    coverage: float
    findings: list = field(default_factory=list)
    plan: dict = field(default_factory=dict)
