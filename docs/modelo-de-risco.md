# Modelo de risco

## Sinais avaliados (v1)

Identidade: MFA ausente, senha reutilizada, conta admin compartilhada.
Exposição: serviço público sem patch, CVE no CISA KEV, porta administrativa aberta.
Recuperação: backup não testado, backup só local, sem plano de resposta.
Pessoas: sem treinamento phishing, clique recente em phishing.
Governança: sem inventário de ativos, sem responsável por segurança.

## Score

Cada regra tem peso 4–18. Score = min(100, soma dos pesos disparados), com teto 40 por categoria.
Níveis: 0–24 BAIXO, 25–49 MODERADO, 50–74 ALTO, 75–100 CRÍTICO.

## Confiança

Baseada na cobertura de sinais respondidos: alta ≥80%, média ≥50%, baixa <50%.

## Limites honestos

- Não mede probabilidade estatística real de ataque; ordena risco relativo por sinais conhecidos.
- Não substitui pentest, scanner ou auditoria.
- Pesos são heurística documentada, calibrável com dados reais futuros.
