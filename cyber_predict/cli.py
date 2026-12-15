"""Interface de linha de comando do Cyber Predict (PT-BR).

Comandos:
- ``avaliar``    risco da empresa a partir de sinais (JSON ou --demo)
- ``priorizar``  ordem de correção de CVEs (KEV + EPSS + CVSS + contexto)
- ``superficie`` superfície HTTPS de domínio próprio ou autorizado

Os nomes antigos em inglês (assess/prioritize/scan) seguem como apelidos.
"""

import argparse
import json
import sys
from dataclasses import asdict

from . import __version__
from .collectors import scan_domain
from .engine import assess
from .feeds import enrich, load_epss, load_inventory, load_kev
from .report import to_json, to_markdown
from .vuln import prioritize

# Empresa fictícia da demonstração: risco alto, conta do score aberta.
DEMO = {
    "mfa_absent": True,
    "kev_exposed": True,
    "backup_untested": True,
    "admin_port_open": True,
    "no_phishing_training": True,
    "patch_delayed": False,
}

_COMMANDS = ("avaliar", "priorizar", "superficie", "assess", "prioritize", "scan")


def _fail(message: str) -> int:
    print(f"Erro: {message}", file=sys.stderr)
    return 2


def _load_json_file(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _avaliar(args) -> int:
    if args.demo:
        signals = DEMO
    elif args.file:
        try:
            signals = _load_json_file(args.file)
        except OSError as err:
            return _fail(f"não consegui ler '{args.file}': {err.strerror or err}")
        except json.JSONDecodeError as err:
            return _fail(f"'{args.file}' não é JSON válido (linha {err.lineno})")
    else:
        return _fail("informe um arquivo JSON de sinais ou use --demo")
    try:
        result = assess(signals)
    except ValueError as err:
        return _fail(str(err))
    if args.format == "json":
        print(to_json(result))
    elif args.format == "markdown":
        print(to_markdown(result))
    else:
        print(
            f"Cyber Predict — Risco: {result.score}/100 ({result.level})  "
            f"Confiança: {result.confidence}"
        )
        for f in result.findings:
            print(
                f"- [+{f.weight}] {f.title} | MITRE {f.mitre} | NIST {f.nist} | "
                f"{f.horizon_days} dias: {f.action}"
            )
        if not result.findings:
            print("- Nenhum sinal de risco confirmado nos dados informados.")
    return 0


def _superficie(args) -> int:
    try:
        result = scan_domain(
            args.domain, authorized=args.authorized, allow_private=args.allow_private
        )
    except (PermissionError, ValueError) as err:
        return _fail(f"recusado: {err}")
    except OSError as err:
        return _fail(f"falha de rede ao verificar {args.domain}: {err}")
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(
            f"{result['domain']} · HTTP {result['http_status']} · "
            f"{result['tls_protocol']} · certificado: "
            f"{result['tls_days_remaining']} dias restantes"
        )
        for finding in result["findings"]:
            print(f"- {finding['title']} | NIST {finding['nist']} | {finding['mitre']}")
        if not result["findings"]:
            print("- Nenhum achado de cabeçalho/TLS nesta verificação.")
    return 0


def _priorizar(args) -> int:
    try:
        items = load_inventory(args.inventory)
        enrich(
            items,
            kev=load_kev(args.kev) if args.kev else None,
            epss=load_epss(args.epss) if args.epss else None,
        )
        ranked = prioritize(items)
    except OSError as err:
        return _fail(f"não consegui ler o arquivo: {err.strerror or err}")
    except (ValueError, json.JSONDecodeError) as err:
        return _fail(str(err))
    if args.format == "json":
        print(json.dumps([asdict(p) for p in ranked], ensure_ascii=False, indent=2))
    else:
        for p in ranked:
            where = f" em {p.asset}" if p.asset else ""
            print(f"[{p.tier} · SLA {p.sla_days} dias · {p.score}/100] {p.cve}{where}")
            for reason in p.reasons:
                print(f"    - {reason}")
            print(f"    Ação: {p.action}")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Compatibilidade: uso original sem subcomando continua funcionando.
    if not argv or (argv[0] not in _COMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv = ["avaliar", *argv]

    parser = argparse.ArgumentParser(
        prog="cyber-predict",
        description="Cyber Predict — análise preditiva de risco cibernético "
        "explicável para pequenas e médias empresas brasileiras.",
    )
    parser.add_argument(
        "--version", action="version", version=f"Cyber Predict {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    pa = sub.add_parser(
        "avaliar", aliases=["assess"], help="risco da empresa por sinais (JSON)"
    )
    pa.add_argument("file", nargs="?", help="arquivo JSON com os sinais da empresa")
    pa.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="formato da saída (padrão: text)",
    )
    pa.add_argument(
        "--demo", action="store_true", help="roda a empresa fictícia de demonstração"
    )
    pa.set_defaults(func=_avaliar)

    ps = sub.add_parser(
        "superficie",
        aliases=["scan"],
        help="superfície HTTPS de domínio próprio ou autorizado",
    )
    ps.add_argument("domain", help="domínio a verificar (ex.: suaempresa.com.br)")
    ps.add_argument(
        "--authorized",
        action="store_true",
        help="confirmo que o domínio é meu ou tenho autorização escrita",
    )
    ps.add_argument(
        "--allow-private",
        action="store_true",
        help="laboratório próprio com IP privado (não use em terceiros)",
    )
    ps.add_argument("--format", choices=["text", "json"], default="text")
    ps.set_defaults(func=_superficie)

    pp = sub.add_parser(
        "priorizar",
        aliases=["prioritize"],
        help="priorizar CVEs por KEV + EPSS + CVSS + exposição",
    )
    pp.add_argument("inventory", help="inventário de vulnerabilidades (JSON ou CSV)")
    pp.add_argument("--kev", help="cache local do catálogo CISA KEV (JSON)")
    pp.add_argument("--epss", help="cache local do EPSS diário da FIRST (CSV)")
    pp.add_argument("--format", choices=["text", "json"], default="text")
    pp.set_defaults(func=_priorizar)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
