# Arquitetura preditiva — como um engenheiro sênior estruturaria

## O problema certo

Empresa não precisa de mais uma lista de 4.000 CVEs. Precisa responder:
**o que um atacante provavelmente explora aqui, nos próximos 30 dias, e o que
corrigimos primeiro?** É isso que o mercado de análise preditiva vende — e é
montado com sinais públicos, não com mágica.

## Os sinais do mercado (e o que cada um realmente diz)

| Sinal | Pergunta que responde | Natureza |
|---|---|---|
| **CISA KEV** | Já foi explorada de verdade? | Registro confirmado, com prazo de correção |
| **FIRST EPSS** | Qual a probabilidade de exploração em 30 dias? | Modelo de ML, score diário por CVE |
| **NIST LEV** (CSWP 41, 2025) | Provavelmente já foi explorada antes? | Métrica proposta, construída sobre o EPSS |
| **CVSS** | Se explorada, quão grave é? | Severidade — **não** é probabilidade |
| **Contexto da empresa** | Está exposta? O ativo importa? | Só a empresa sabe; nenhum feed sabe |

Erro clássico de júnior: ordenar patch por CVSS. CVSS 9.8 interno e sem
exploração conhecida pode esperar; CVE média no KEV, exposta, é hoje.
Erro clássico de marketing: chamar score de "previsão de ataque". EPSS é
probabilidade populacional — não sabe se o software existe na sua empresa
nem se é alcançável. Por isso o Cyber Predict cruza feed + contexto e mostra
cada componente da conta.

## Camadas do sistema

```
┌─ Coletores (autorizados) ──────────────────────────────┐
│  domínio: DNS · TLS (validade/protocolo) · headers     │
│  inventário: JSON/CSV de ativos e CVEs da empresa      │
│  feeds locais: cache CISA KEV + EPSS diário (opt-in)   │
├─ Normalização ─────────────────────────────────────────┤
│  tudo vira sinal tipado e validado; entrada é hostil   │
├─ Motor preditivo explicável ───────────────────────────┤
│  regras versionadas (sinais da empresa)                │
│  priorização KEV+EPSS+CVSS+exposição+criticidade       │
│  tiers P0–P3 com SLA 3/7/30/90 dias                    │
├─ Tradução para decisão ────────────────────────────────┤
│  MITRE ATT&CK (técnica provável) · NIST CSF 2.0        │
│  LGPD quando há dado pessoal em risco                  │
│  plano 30/60/90 + relatório executivo                  │
└─ Saídas ───────────────────────────────────────────────┘
   CLI hoje · API/dashboard depois, sobre o mesmo motor
```

## Decisões de arquitetura (o que recrutador sênior procura)

1. **Explicável antes de inteligente.** Todo ponto do score tem motivo, peso
   e fonte. ML opaco sem dataset nem métrica é teatro; entra depois, medido.
2. **Pesos e regras versionados** (`RULESET_VERSION`,
   `PRIORITY_MODEL_VERSION`). Mudar o modelo é mudança registrada, não chute.
3. **Confiança separada do score.** Pouco sinal = confiança baixa declarada,
   nunca precisão fingida.
4. **Sem rede por padrão.** Feeds são cache local opt-in; dado da empresa não
   sai da máquina. Privacidade é feature para PME brasileira (LGPD).
5. **Coletor com trava de autorização.** `scan` exige `--authorized`, recusa
   IP privado por padrão (anti-SSRF) e não faz port scan nem testa credencial.
   Ferramenta defensiva não pode nascer abusável.
6. **Stdlib apenas.** Roda em qualquer Python 3.10+, auditável linha a linha,
   zero dependência para auditar. Complexidade só quando paga o custo.
7. **Testes que rodam** (`python3 -m unittest discover -s tests`), incluindo
   os casos de recusa: sem autorização, domínio inválido, faixa fora do limite.

## O que falta para virar produto de empresa (roadmap honesto)

- [x] Motor de risco por sinais + plano 30/60/90
- [x] Priorização de CVE: KEV + EPSS + CVSS + exposição + criticidade
- [x] Coletor autorizado de superfície (DNS/TLS/headers)
- [x] Importação de inventário CSV/JSON e feeds locais KEV/EPSS
- [ ] Coletor de e-mail (SPF/DKIM/DMARC) e de nuvem (postura)
- [ ] Histórico: score ao longo do tempo, tendência e regressão
- [ ] API REST + dashboard sobre o mesmo motor
- [ ] Case real autorizado, com relatório executivo publicado

## Posicionamento

Para a empresa: decisão de patch e de risco em linguagem de negócio, com
norma (NIST/LGPD) sustentando cada recomendação.
Para recrutamento: prova de arquitetura, modelagem de risco, testes e
honestidade técnica — projeto de nível sênior, sem fingir cargo sênior.
