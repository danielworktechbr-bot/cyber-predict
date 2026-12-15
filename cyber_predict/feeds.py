"""Importação de inventário e feeds locais (cache opt-in, sem rede por padrão).

Formatos aceitos:
- Inventário: JSON (lista de objetos) ou CSV com colunas
  cve,asset,epss,epss_percentile,kev,cvss,exposed,criticality,patch_available
- CISA KEV: JSON oficial do catálogo ({"vulnerabilities": [{"cveID": ...}]})
- EPSS: CSV diário da FIRST (cve,epss,percentile); linhas de comentário '#'
  no topo do arquivo oficial são ignoradas.

Arquivos são tratados como entrada não confiável: tamanho e número de linhas
têm teto, números precisam ser finitos e booleanos textuais são validados.
Nada é baixado automaticamente — o operador baixa os feeds e aponta o cache.
"""

import csv
import json
import math
import os
import re

from .vuln import VulnItem

MAX_FILE_BYTES = 64 * 1024 * 1024  # feeds oficiais cabem com folga
MAX_ROWS = 500_000
_TRUE = {"1", "true", "sim", "yes", "y", "s"}
_FALSE = {"0", "false", "não", "nao", "no", "n"}
_CVE_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]{2,63}$")


def _check_size(path: str) -> None:
    if os.path.getsize(path) > MAX_FILE_BYTES:
        raise ValueError(f"arquivo grande demais (máximo {MAX_FILE_BYTES // 1048576} MiB): {path}")


def _bool(value, default=False, field="campo"):
    if isinstance(value, bool):
        return value
    if value is None or value == "":
        return default
    normalized = str(value).strip().lower()
    if normalized in _TRUE:
        return True
    if normalized in _FALSE:
        return False
    raise ValueError(f"{field}: valor booleano inválido: {value!r}")


def _float(value, field="campo"):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field}: número inválido: {value!r}")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{field}: número não finito: {value!r}")
    return number


def _cve(value) -> str:
    cve = str(value or "").strip().upper()
    if not _CVE_RE.match(cve):
        raise ValueError(f"identificador de CVE inválido: {value!r}")
    return cve


def _item_from_row(row: dict) -> VulnItem:
    if not isinstance(row, dict):
        raise ValueError("cada item do inventário deve ser um objeto")
    criticality = row.get("criticality")
    if criticality in (None, ""):
        criticality = 3
    elif isinstance(criticality, bool):
        raise ValueError("criticality deve ser um inteiro de 1 a 5")
    return VulnItem(
        cve=_cve(row.get("cve")),
        asset=str(row.get("asset", "") or "")[:200],
        epss=_float(row.get("epss"), "epss"),
        epss_percentile=_float(
            row.get("epss_percentile", row.get("percentile")), "epss_percentile"
        ),
        kev=_bool(row.get("kev"), field="kev"),
        kev_ransomware=_bool(row.get("kev_ransomware"), field="kev_ransomware"),
        cvss=_float(row.get("cvss"), "cvss"),
        exposed=_bool(row.get("exposed"), field="exposed"),
        criticality=int(criticality),
        patch_available=_bool(
            row.get("patch_available"), default=True, field="patch_available"
        ),
    )


def load_inventory(path: str) -> list[VulnItem]:
    """Carrega o inventário de vulnerabilidades da empresa (JSON ou CSV)."""
    _check_size(path)
    if path.lower().endswith(".csv"):
        with open(path, encoding="utf-8-sig", newline="") as fh:
            rows = [r for r in csv.DictReader(fh) if r.get("cve")]
    else:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data = data.get("vulnerabilities") or data.get("items") or []
        if not isinstance(data, list):
            raise ValueError("inventário JSON deve ser uma lista de itens")
        rows = data
    if len(rows) > MAX_ROWS:
        raise ValueError(f"inventário grande demais (máximo {MAX_ROWS} itens)")
    return [_item_from_row(row) for row in rows]


def load_kev(path: str) -> dict[str, dict]:
    """Retorna {CVE: {"ransomware": bool, "due_date": str}} do catálogo CISA."""
    _check_size(path)
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    entries = data.get("vulnerabilities", []) if isinstance(data, dict) else []
    if len(entries) > MAX_ROWS:
        raise ValueError("catálogo KEV grande demais")
    out = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        try:
            cve = _cve(entry.get("cveID"))
        except ValueError:
            continue
        out[cve] = {
            "ransomware": str(entry.get("knownRansomwareCampaignUse", ""))
            .strip()
            .lower()
            == "known",
            "due_date": str(entry.get("dueDate", ""))[:32],
        }
    return out


def load_epss(path: str) -> dict[str, tuple[float, float | None]]:
    """Retorna {CVE: (epss, percentile)} do CSV diário da FIRST."""
    _check_size(path)
    out = {}
    with open(path, encoding="utf-8-sig", newline="") as fh:
        rows = [line for line in fh if not line.startswith("#")]
    if len(rows) > MAX_ROWS + 1:
        raise ValueError("arquivo EPSS grande demais")
    for row in csv.DictReader(rows):
        try:
            cve = _cve(row.get("cve"))
        except ValueError:
            continue
        epss = _float(row.get("epss"), "epss")
        if epss is None or not (0.0 <= epss <= 1.0):
            raise ValueError(f"epss fora de 0..1 para {cve}")
        out[cve] = (epss, _float(row.get("percentile"), "percentile"))
    return out


def enrich(items: list[VulnItem], kev: dict | None = None,
           epss: dict | None = None) -> list[VulnItem]:
    """Cruza o inventário com os feeds locais. Feed não apaga dado informado."""
    for item in items:
        if kev and item.cve in kev:
            item.kev = True
            item.kev_ransomware = item.kev_ransomware or kev[item.cve]["ransomware"]
        if epss and item.cve in epss:
            score, percentile = epss[item.cve]
            if item.epss is None:
                item.epss = score
            if item.epss_percentile is None:
                item.epss_percentile = percentile
    return items
