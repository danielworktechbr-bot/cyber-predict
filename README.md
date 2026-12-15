# Cyber Predict

**Análise preditiva de risco cibernético, explicável e em português — para pequenas e médias empresas brasileiras.**

> Antes chamado DEXX Predict. O nome mudou; o motor, as regras versionadas e a compatibilidade com os comandos antigos continuam.

O Cyber Predict não é um scanner e não promete prever o futuro. Ele transforma sinais observáveis — MFA ausente, CVE já explorada e exposta, backup nunca testado, porta administrativa aberta — em uma decisão clara:

- **o que corrigir primeiro**, com a conta do score aberta;
- **por quê**, com a técnica provável do MITRE ATT&CK;
- **com qual respaldo**, mapeado ao NIST CSF 2.0;
- **em que prazo**, com plano de ação de 30/60/90 dias.

Tudo roda **localmente**, sem dependências externas (Python 3.10+, só biblioteca padrão) e sem enviar dado da empresa para lugar nenhum.

## Por que existe

Empresa pequena raramente cai por falta de antivírus. Cai por credencial vazada, sistema exposto sem correção e backup que nunca foi restaurado. Ferramentas de mercado entregam listas de vulnerabilidades; poucas traduzem sinal em decisão para quem não tem equipe de segurança. É esse espaço que o Cyber Predict ocupa: **decisão preditiva simples, em português, com norma sustentando cada recomendação** — incluindo o contexto brasileiro de LGPD quando há dado pessoal em risco.

## Os três motores

| Comando | Pergunta que responde | Base |
|---|---|---|
| `avaliar` | Qual é o risco da empresa hoje e o que fazer primeiro? | 13 sinais, pesos versionados, teto por categoria, MITRE + NIST, plano 30/60/90 |
| `priorizar` | Qual CVE corrigir antes, e em quantos dias? | CISA KEV (exploração confirmada) + FIRST EPSS (probabilidade em 30 dias) + CVSS + exposição + criticidade → faixas P0–P3 com SLA de 3/7/30/90 dias |
| `superficie` | O que o site da empresa expõe para a internet? | DNS, certificado TLS e cabeçalhos de segurança — **somente domínio próprio ou autorizado** |

## Uso rápido

Sem instalar nada (a partir da raiz do projeto):

```bash
# Demonstração: empresa fictícia, risco 72/100 (ALTO), conta aberta
python3 -m cyber_predict --demo

# Risco da empresa a partir dos sinais (JSON) — relatório em Markdown
python3 -m cyber_predict avaliar examples/empresa-exemplo.json --format markdown

# Priorização de CVEs do inventário
python3 -m cyber_predict priorizar examples/inventario-exemplo.json

# Com os feeds oficiais baixados localmente (cache opt-in, sem rede automática)
python3 -m cyber_predict priorizar inventario.csv --kev kev.json --epss epss.csv

# Superfície HTTPS — somente domínio seu ou com autorização escrita
python3 -m cyber_predict superficie suaempresa.com.br --authorized
```

Instalando como pacote (`pip install .`), o comando vira `cyber-predict` (o apelido antigo `dexx-predict` continua funcionando).

### Exemplo de saída

```
Cyber Predict — Risco: 72/100 (ALTO)  Confiança: baixa
- [+18] CVE explorada (CISA KEV) exposta | MITRE T1190 Exploit Public-Facing Application | NIST ID.RA / PR.PS | 30 dias: Patch imediato ou retirar exposição
- [+18] MFA ausente em contas críticas | MITRE T1078 Valid Accounts | NIST PR.AA | 30 dias: Ativar MFA em e-mail, VPN e contas administrativas
- [+14] Porta administrativa aberta à internet | MITRE T1133 External Remote Services | NIST PR.AC | 30 dias: Fechar porta; acesso só via VPN com MFA
- [+14] Backup nunca testado | MITRE T1490 Inhibit System Recovery | NIST RC.RP | 30 dias: Teste de restauração documentado
- [+8] Sem treinamento anti-phishing | MITRE T1566 Phishing | NIST PR.AT | 90 dias: Treinamento curto + simulação ética
```

## Como o score é calculado

```
Sinais da empresa (JSON true/false)
        ↓
Regras versionadas (peso + categoria, teto de 40 por categoria)
        ↓
Risco 0–100 · nível (BAIXO/MODERADO/ALTO/CRÍTICO) · confiança pela cobertura
        ↓
Técnica MITRE ATT&CK provável + resposta NIST CSF 2.0
        ↓
Plano 30/60/90 dias + relatório texto/JSON/Markdown
```

Sinal desconhecido ou não respondido **não é presumido**: ele reduz a confiança declarada. Pouco dado = confiança baixa dita em voz alta, nunca precisão fingida. Detalhes em [docs/modelo-de-risco.md](docs/modelo-de-risco.md) e [docs/arquitetura-preditiva.md](docs/arquitetura-preditiva.md).

## Princípios

- **Explicável antes de inteligente** — todo ponto do score tem motivo, peso e fonte. Sem caixa-preta.
- **Honesto** — probabilidade é estimativa a partir de sinais, não garantia nem previsão de um ataque específico.
- **Sem coleta** — roda local; nenhum dado sai da máquina. Feeds externos são cache local que o operador baixa e aponta.
- **Norma como linguagem** — NIST CSF 2.0 e MITRE ATT&CK sustentam cada recomendação, não opinião solta.
- **Uso legal e autorizado** — avalie apenas ambientes próprios ou com autorização escrita. O coletor de superfície exige `--authorized`, recusa IP privado por padrão, não segue redirecionamentos e não faz varredura de portas nem testa credenciais.

## Segurança e limites

Leia [SECURITY.md](SECURITY.md) antes de usar o comando `superficie`. Em resumo: o Cyber Predict é uma ferramenta **defensiva de priorização**. Ele não substitui teste de invasão, scanner de vulnerabilidades nem auditoria profissional, e os pesos das regras são heurística documentada e versionada — calibrável com dados reais, não verdade estatística.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Os testes cobrem o motor de risco, a priorização de CVEs, a importação de inventário/feeds e as recusas do coletor (sem autorização, domínio inválido, IP privado, entrada malformada).

## Estrutura

```
cyber_predict/
  engine.py      motor de risco por sinais
  rules.py       catálogo de regras versionado (peso, MITRE, NIST, ação)
  vuln.py        priorização preditiva de CVEs (KEV + EPSS + CVSS + contexto)
  collectors.py  superfície HTTPS autorizada (DNS/TLS/cabeçalhos)
  feeds.py       inventário CSV/JSON e caches locais KEV/EPSS
  report.py      relatórios JSON e Markdown
  cli.py         interface de linha de comando em PT-BR
dexx_predict/    compatibilidade com o nome antigo (reexporta cyber_predict)
docs/            arquitetura, modelo de risco e decisões
examples/        empresa e inventário fictícios para demonstração
tests/           suíte de testes (unittest, sem dependências)
```

## Roadmap

- [x] Motor de risco por sinais + score explicável + plano 30/60/90
- [x] Mapeamento NIST CSF 2.0 / MITRE ATT&CK
- [x] Priorização preditiva de CVE (KEV + EPSS + CVSS + exposição), P0–P3 com SLA
- [x] Coletor autorizado de superfície externa (DNS/TLS/cabeçalhos)
- [x] Importação de inventário CSV/JSON e feeds locais CISA KEV / FIRST EPSS
- [ ] Coletor de e-mail (SPF/DKIM/DMARC) e postura de nuvem
- [ ] Histórico de score e tendência ao longo do tempo
- [ ] Painel web + API sobre o mesmo motor
- [ ] Estudo de caso real autorizado, com relatório executivo

## Contribuindo

Veja [CONTRIBUTING.md](CONTRIBUTING.md). Regra nova precisa de sinal observável, peso justificado, MITRE, NIST, ação prática e teste.

## Licença

MIT — veja [LICENSE](LICENSE). Projeto de estudo e portfólio; não substitui avaliação profissional de segurança.
