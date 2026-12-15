"""Coletor de superfície externa — somente domínio próprio ou autorizado.

Escopo deliberadamente estreito e defensivo: resolução DNS, certificado TLS
(validade e protocolo) e cabeçalhos de segurança HTTP. Não faz varredura de
portas, não testa credenciais e não explora vulnerabilidades.

Travas de segurança:
- só roda com ``authorized=True`` (na CLI, a flag ``--authorized``);
- recusa IP privado, loopback, link-local e reservado por padrão
  (``--allow-private`` existe apenas para laboratório próprio);
- conecta no IP já validado, com SNI e verificação de certificado para o
  domínio — sem segunda resolução DNS entre validar e conectar
  (proteção contra DNS rebinding);
- não segue redirecionamentos: um 3xx é reportado, nunca perseguido para
  outro host;
- lê no máximo 64 KiB de cabeçalhos e descarta o corpo da resposta.
"""

import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone

from . import __version__

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
)
_MAX_HEADER_BYTES = 64 * 1024

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS ausente", "PR.DS"),
    "content-security-policy": ("CSP ausente", "PR.DS"),
    "x-content-type-options": ("X-Content-Type-Options ausente", "PR.DS"),
    "x-frame-options": (
        "Proteção anti-clickjacking ausente (X-Frame-Options/CSP frame-ancestors)",
        "PR.DS",
    ),
    "referrer-policy": ("Referrer-Policy ausente", "PR.DS"),
}


def validate_domain(domain: str) -> str:
    """Normaliza e valida um domínio; recusa IP literal e nomes internos."""
    if not isinstance(domain, str):
        raise ValueError("domínio deve ser texto")
    candidate = domain.strip().lower().rstrip(".")
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ValueError(f"domínio inválido: {domain!r}") from None
    if candidate in {"localhost"} or candidate.endswith((".local", ".internal")):
        raise ValueError(f"domínio interno recusado: {domain!r}")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise ValueError("informe um domínio, não um endereço IP")
    if not _DOMAIN_RE.match(candidate):
        raise ValueError(f"domínio inválido: {domain!r}")
    return candidate


def _clean(value: str, limit: int = 120) -> str:
    """Remove caracteres de controle de texto vindo da rede antes de exibir."""
    cleaned = "".join(ch for ch in str(value) if ch.isprintable()).strip()
    return cleaned[:limit]


def analyze_headers(headers: dict) -> list[dict]:
    """Função pura (testável sem rede): cabeçalhos HTTP -> achados."""
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    findings = []
    csp = lowered.get("content-security-policy", "")
    for header, (title, nist) in SECURITY_HEADERS.items():
        if header == "x-frame-options" and "frame-ancestors" in csp:
            continue
        if header not in lowered:
            findings.append(
                {
                    "title": title,
                    "header": header,
                    "nist": nist,
                    "mitre": "T1190 Exploit Public-Facing Application",
                }
            )
    if "server" in lowered:
        findings.append(
            {
                "title": "Versão/tecnologia exposta no cabeçalho Server: "
                + _clean(lowered["server"]),
                "header": "server",
                "nist": "PR.PS",
                "mitre": "T1592 Gather Victim Host Information",
            }
        )
    return findings


def tls_days_remaining(not_after: str, now: datetime | None = None) -> int:
    """Dias até o certificado expirar (formato do módulo ``ssl``)."""
    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )
    now = now or datetime.now(timezone.utc)
    return (expiry - now).days


def _resolve(domain: str, allow_private: bool) -> list[str]:
    infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ValueError(f"{domain} não resolveu para nenhum endereço")
    if not allow_private:
        for ip in ips:
            if not ipaddress.ip_address(ip).is_global:
                raise ValueError(
                    f"{domain} resolve para IP não público ({ip}); "
                    "use --allow-private apenas em laboratório próprio"
                )
    return ips


def _fetch_headers(domain: str, ip: str, timeout: float):
    """Uma requisição HTTPS ao IP validado; devolve status, cabeçalhos e TLS."""
    context = ssl.create_default_context()
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, 443))
        with context.wrap_socket(raw, server_hostname=domain) as tls:
            certificate = tls.getpeercert()
            protocol = tls.version()
            request = (
                f"GET / HTTP/1.1\r\nHost: {domain}\r\n"
                f"User-Agent: Cyber-Predict/{__version__} "
                "(verificação autorizada de superfície)\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n"
            )
            tls.sendall(request.encode("ascii"))
            chunks = []
            received = 0
            while received < _MAX_HEADER_BYTES:
                chunk = tls.recv(min(8192, _MAX_HEADER_BYTES - received))
                if not chunk:
                    break
                chunks.append(chunk)
                received += len(chunk)
                if b"\r\n\r\n" in b"".join(chunks):
                    break
    finally:
        raw.close()

    head = b"".join(chunks).split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
    lines = head.split("\r\n")
    match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0]) if lines else None
    if not match:
        raise ValueError("resposta HTTPS inválida do servidor")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip()] = value.strip()
    return int(match.group(1)), headers, certificate, protocol


def scan_domain(
    domain: str,
    authorized: bool = False,
    allow_private: bool = False,
    timeout: float = 8.0,
) -> dict:
    """Verifica a superfície HTTPS de um domínio próprio ou autorizado."""
    if not authorized:
        raise PermissionError(
            "verificação exige autorização: confirme que o domínio é seu ou "
            "que você tem autorização escrita (--authorized)"
        )
    if not (0 < timeout <= 30):
        raise ValueError("timeout deve estar entre 0 e 30 segundos")
    domain = validate_domain(domain)
    ips = _resolve(domain, allow_private)
    status, headers, certificate, protocol = _fetch_headers(domain, ips[0], timeout)
    days = tls_days_remaining(certificate["notAfter"])

    findings = analyze_headers(headers)
    if 300 <= status < 400:
        findings.append(
            {
                "title": f"Redirecionamento HTTP {status} não seguido "
                "(verifique o destino manualmente)",
                "header": "location",
                "nist": "PR.DS",
                "mitre": "—",
            }
        )
    if days < 0:
        findings.append(
            {
                "title": f"Certificado TLS expirado há {-days} dias",
                "header": "tls",
                "nist": "PR.DS",
                "mitre": "—",
            }
        )
    elif days < 30:
        findings.append(
            {
                "title": f"Certificado TLS expira em {days} dias",
                "header": "tls",
                "nist": "PR.DS",
                "mitre": "—",
            }
        )
    if protocol in ("TLSv1", "TLSv1.1"):
        findings.append(
            {
                "title": f"Protocolo TLS antigo negociado: {protocol}",
                "header": "tls",
                "nist": "PR.DS",
                "mitre": "T1600 Weaken Encryption",
            }
        )

    return {
        "ferramenta": "Cyber Predict",
        "domain": domain,
        "authorized": True,
        "ips": ips,
        "http_status": status,
        "tls_protocol": protocol,
        "tls_days_remaining": days,
        "findings": findings,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
