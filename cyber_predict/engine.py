"""Motor de risco por sinais — explicável, versionado e sem caixa-preta.

Cada sinal confirmado soma o peso da sua regra; categorias têm teto para um
único tema não dominar o score. Sinal ausente ou desconhecido não é presumido:
ele reduz a confiança declarada, nunca inventa risco nem segurança.
"""

from .models import Assessment, Finding
from .rules import RULES

CATEGORY_CAP = 40
MAX_SIGNALS = 200


def assess(signals: dict) -> Assessment:
    """Avalia sinais booleanos da empresa e devolve score, nível e plano.

    Levanta ``ValueError`` se a entrada não for um objeto JSON ou se um sinal
    conhecido vier com tipo diferente de booleano — entrada é tratada como
    não confiável.
    """
    if not isinstance(signals, dict):
        raise ValueError("sinais devem ser um objeto JSON (chave: true/false)")
    if len(signals) > MAX_SIGNALS:
        raise ValueError(f"sinais demais: máximo de {MAX_SIGNALS} por avaliação")

    known = []
    for key, value in signals.items():
        if key not in RULES:
            continue  # desconhecido: ignorado, não conta para a cobertura
        if not isinstance(value, bool):
            raise ValueError(
                f"sinal '{key}' deve ser true ou false, não {type(value).__name__}"
            )
        known.append(key)

    coverage = len(known) / len(RULES) if RULES else 0.0
    findings: list[Finding] = []
    by_category: dict[str, int] = {}
    for key in known:
        if signals[key] is True:
            title, weight, category, mitre, nist, action, horizon = RULES[key]
            findings.append(
                Finding(key, title, weight, category, mitre, nist, action, horizon)
            )
            by_category[category] = by_category.get(category, 0) + weight

    score = min(100, sum(min(v, CATEGORY_CAP) for v in by_category.values()))
    if score >= 75:
        level = "CRÍTICO"
    elif score >= 50:
        level = "ALTO"
    elif score >= 25:
        level = "MODERADO"
    else:
        level = "BAIXO"
    confidence = "alta" if coverage >= 0.8 else "média" if coverage >= 0.5 else "baixa"

    findings.sort(key=lambda f: (-f.weight, f.horizon_days, f.rule_id))
    plan: dict[int, list[str]] = {30: [], 60: [], 90: []}
    for finding in findings:
        plan[finding.horizon_days].append(finding.action)

    return Assessment(score, level, confidence, round(coverage, 2), findings, plan)
