# Changelog — Cyber Predict

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/);
versionamento semântico. Mudança de peso de regra ou de modelo de
priorização é mudança de modelo e entra aqui com o motivo.

## [0.2.0] — 2026-12-15

### Mudado
- **Projeto renomeado de DEXX Predict para Cyber Predict.** Pacote novo
  `cyber_predict`, comando `cyber-predict` e subcomandos em português
  (`avaliar`, `priorizar`, `superficie`). O pacote `dexx_predict`, o comando
  `dexx-predict` e os subcomandos em inglês continuam funcionando como
  compatibilidade.
- README, SECURITY e CONTRIBUTING reescritos em PT-BR profissional, com
  limites honestos, política de uso autorizado e guia de contribuição.
- Relatório JSON agora traz ferramenta, versão e versão das regras;
  relatório Markdown declara cobertura e o aviso de confiança baixa.

### Segurança
- Coletor de superfície conecta no IP já validado (sem segunda resolução
  DNS), não segue redirecionamentos, limita a leitura de cabeçalhos a
  64 KiB, recusa IP literal/domínio interno e sanitiza texto vindo da rede.
- Entradas validadas como não confiáveis: sinal com tipo errado é recusado,
  números não finitos (NaN/infinito) são recusados, arquivos de
  inventário/feeds têm teto de tamanho e de linhas.

### Adicionado
- `--version` na CLI e mensagens de erro em português com código de saída 2.
- Testes de validação de entrada, compatibilidade com o nome antigo e
  recusas do coletor.

## [0.1.0] — 2026-12-15

### Adicionado
- Motor de risco por sinais com score explicável, teto por categoria,
  confiança por cobertura e plano 30/60/90 (regras v1.0.0).
- Priorização preditiva de CVEs: CISA KEV + FIRST EPSS + CVSS + exposição +
  criticidade, faixas P0–P3 com SLA de 3/7/30/90 dias (modelo v1.0.0).
- Coletor autorizado de superfície externa (DNS/TLS/cabeçalhos), com trava
  `--authorized` e recusa de IP privado por padrão.
- Importação de inventário CSV/JSON e caches locais KEV/EPSS.
- CLI com relatórios em texto, JSON e Markdown; 15 testes.
