"""Priorização preditiva de vulnerabilidades — explicável, sem caixa-preta.

Combina os três sinais que o mercado usa, cada um respondendo uma pergunta:
- CISA KEV: já foi explorada de verdade? (registro, não previsão)
- FIRST EPSS: probabilidade de exploração nos próximos 30 dias (previsão)
- CVSS: se explorada, quão grave é? (severidade, não probabilidade)
E cruza com o contexto da empresa: exposição à internet e criticidade do ativo.
EPSS/KEV sozinhos não sabem se o ativo existe nem se é alcançável — por isso
o contexto entra na conta, com cada componente visível no resultado.
"""
import math
from dataclasses import dataclass, field

# Pesos do score de prioridade (0-100). Versionados: mudar peso = mudar modelo.
PRIORITY_MODEL_VERSION = "1.0.0"
W_KEV = 35        # exploração confirmada pesa mais que qualquer previsão
W_EPSS = 30       # previsão de exploração em 30 dias
W_EXPOSURE = 15   # alcançável pela internet
W_CRITICALITY = 10  # importância do ativo para o negócio (1-5)
W_CVSS = 10       # severidade técnica (0-10)

SLA_DAYS = {"P0": 3, "P1": 7, "P2": 30, "P3": 90}


@dataclass
class VulnItem:
    cve: str
    asset: str = ""
    epss: float | None = None          # 0..1, probabilidade em 30 dias
    epss_percentile: float | None = None  # 0..1
    kev: bool = False
    kev_ransomware: bool = False
    cvss: float | None = None          # 0..10
    exposed: bool = False              # alcançável pela internet
    criticality: int = 3               # 1..5
    patch_available: bool = True


@dataclass
class Prioritized:
    cve: str
    asset: str
    tier: str
    sla_days: int
    score: float
    breakdown: dict = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    action: str = ""


def _epss_component(item: VulnItem) -> float:
    # Probabilidade manda (70%), percentil desempata (30%): percentil alto com
    # probabilidade baixa não pode fingir urgência — a mediana do EPSS é <1%.
    prob = None
    if item.epss is not None:
        prob = min(1.0, max(0.0, item.epss) / 0.10)  # 10% já é risco alto
    pct = None
    if item.epss_percentile is not None:
        pct = max(0.0, min(1.0, item.epss_percentile))
    if prob is not None and pct is not None:
        return W_EPSS * (0.7 * prob + 0.3 * pct)
    if prob is not None:
        return W_EPSS * prob
    if pct is not None:
        return W_EPSS * pct
    return 0.0


def _tier(item: VulnItem) -> str:
    epss = item.epss or 0.0
    if item.kev and item.exposed:
        return "P0"
    if item.kev or (item.exposed and epss >= 0.10) or epss >= 0.50:
        return "P1"
    if (item.exposed and epss >= 0.01) or epss >= 0.10 or (
        item.exposed and (item.cvss or 0) >= 9.0
    ):
        return "P2"
    return "P3"


def prioritize_one(item: VulnItem) -> Prioritized:
    if isinstance(item.criticality, bool) or not (1 <= item.criticality <= 5):
        raise ValueError(f"criticality fora de 1..5: {item.cve}")
    for nome, valor, teto in (
        ("epss", item.epss, 1.0),
        ("epss_percentile", item.epss_percentile, 1.0),
        ("cvss", item.cvss, 10.0),
    ):
        if valor is None:
            continue
        if isinstance(valor, bool) or not math.isfinite(valor) or not (0.0 <= valor <= teto):
            raise ValueError(f"{nome} fora de 0..{teto:g}: {item.cve}")

    breakdown = {
        "kev": W_KEV if item.kev else 0.0,
        "epss": round(_epss_component(item), 2),
        "exposicao": W_EXPOSURE if item.exposed else 0.0,
        "criticidade": round(W_CRITICALITY * item.criticality / 5, 2),
        "cvss": round(W_CVSS * (item.cvss or 0) / 10, 2),
    }
    score = round(min(100.0, sum(breakdown.values())), 2)
    tier = _tier(item)

    reasons = []
    if item.kev:
        reasons.append("CISA KEV: exploração confirmada no mundo real")
        if item.kev_ransomware:
            reasons.append("KEV associada a campanhas de ransomware")
    if item.epss is not None:
        reasons.append(
            f"EPSS {item.epss:.1%}: probabilidade estimada de exploração em 30 dias"
        )
    if item.exposed:
        reasons.append("Ativo alcançável pela internet")
    if item.cvss is not None:
        reasons.append(f"CVSS {item.cvss:.1f}: severidade se explorada")
    if not reasons:
        reasons.append("Sem sinal forte de exploração; manter no ciclo normal")

    if tier in ("P0", "P1"):
        action = (
            "Patch imediato; se não houver patch, retirar exposição / mitigar e "
            "verificar sinais de comprometimento"
            if not item.patch_available
            else "Patch agora e verificar sinais de comprometimento"
        )
    elif tier == "P2":
        action = "Patch na janela deste mês, antes dos itens P3"
    else:
        action = "Patch no ciclo normal de manutenção"

    return Prioritized(
        cve=item.cve, asset=item.asset, tier=tier, sla_days=SLA_DAYS[tier],
        score=score, breakdown=breakdown, reasons=reasons, action=action,
    )


def prioritize(items: list[VulnItem]) -> list[Prioritized]:
    """Ordena por tier (P0 primeiro) e, dentro do tier, pelo score."""
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    return sorted(
        (prioritize_one(i) for i in items),
        key=lambda p: (order[p.tier], -p.score, p.cve),
    )
