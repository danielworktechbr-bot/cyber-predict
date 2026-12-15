# Arquitetura — Cyber Predict

## Visão

Sistema modular, sem dependências externas (Python 3.10+ stdlib), para rodar em qualquer máquina e ser auditável linha a linha.

## Componentes

| Módulo | Responsabilidade |
|---|---|
| `cyber_predict/models.py` | Tipos: Finding, Assessment |
| `cyber_predict/vuln.py` | Priorização de CVEs: KEV + EPSS + CVSS + contexto, P0–P3 com SLA |
| `cyber_predict/collectors.py` | Superfície HTTPS autorizada: DNS, TLS, cabeçalhos |
| `cyber_predict/feeds.py` | Inventário CSV/JSON e caches locais KEV/EPSS |
| `cyber_predict/rules.py` | Catálogo de regras versionado: peso, MITRE, NIST, resposta |
| `cyber_predict/engine.py` | Motor: aplica regras, calcula score/confiança, ordena prioridades |
| `cyber_predict/report.py` | Renderiza JSON e Markdown |
| `cyber_predict/cli.py` | Interface de linha de comando |

## Fluxo de dados

1. Entrada: JSON com sinais booleanos da empresa (ou inventário de CVEs).
2. Validação: sinal conhecido com tipo errado é recusado; desconhecidos são ignorados e ausentes reduzem a confiança.
3. Regras: cada regra disparada gera um achado com peso, técnica MITRE, função NIST e ação.
4. Score: soma dos pesos 0–100, com teto de 40 por categoria para um tema não dominar.
5. Saída: score, nível, confiança, achados ordenados e plano 30/60/90 (texto, JSON ou Markdown).

## Decisões de design

- **Regras > ML opaco**: recrutador/empresa precisa auditar o porquê. ML entra depois, com dataset e métrica.
- **Pesos versionados** (`RULESET_VERSION`): mudança de peso é mudança de modelo, registrada.
- **Confiança separada do score**: poucos sinais = score possível, confiança baixa. Não fingir precisão.
- **Sem rede por padrão**: privacidade e reprodutibilidade. Feeds externos são cache local opt-in; a única rede é a verificação autorizada de superfície.

## Segurança do próprio projeto

- Nenhum dado da empresa é enviado para fora; tudo roda local.
- Entrada tratada como não confiável: validação de tipos, faixas, números
  finitos e limites de tamanho/linhas.
- Sem execução de comandos a partir da entrada.
- Coletor com trava de autorização, recusa de IP não público, conexão no IP
  validado (anti-DNS-rebinding) e sem seguir redirecionamentos.
- Pacote `dexx_predict` mantido só como compatibilidade do nome antigo.
