"""Relatórios do Cyber Predict em JSON e Markdown (PT-BR)."""

import json
from dataclasses import asdict

from . import __version__
from .rules import RULESET_VERSION


def to_json(assessment) -> str:
    """Serializa a avaliação com metadados de versão do motor e das regras."""
    payload = {
        "ferramenta": "Cyber Predict",
        "versao": __version__,
        "versao_regras": RULESET_VERSION,
        "avaliacao": asdict(assessment),
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def to_markdown(assessment) -> str:
    """Relatório executivo legível, com a conta do score aberta."""
    a = assessment
    lines = [
        f"# Cyber Predict — Risco {a.score}/100 ({a.level})",
        "",
        f"Confiança: **{a.confidence}** · Cobertura de sinais: "
        f"{int(a.coverage * 100)}% · Regras v{RULESET_VERSION}",
        "",
        "## Achados priorizados",
        "",
    ]
    if a.findings:
        for i, f in enumerate(a.findings, 1):
            lines.append(
                f"{i}. **{f.title}** (+{f.weight}) — MITRE {f.mitre} · NIST {f.nist}"
            )
            lines.append(f"   Ação ({f.horizon_days} dias): {f.action}")
    else:
        lines.append("Nenhum sinal de risco confirmado nos dados informados.")
        if a.confidence == "baixa":
            lines.append(
                "Atenção: a cobertura de sinais é baixa — ausência de achado "
                "não significa ausência de risco."
            )
    lines += ["", "## Plano de ação 30/60/90 dias", ""]
    for days in (30, 60, 90):
        lines.append(f"### {days} dias")
        lines += [f"- {item}" for item in a.plan[days]] or ["- Nada neste horizonte."]
        lines.append("")
    lines.append(
        "_Estimativa explicável a partir de sinais observáveis. Não é garantia, "
        "não prevê um ataque específico e não substitui avaliação profissional "
        "de segurança._"
    )
    return "\n".join(lines)
