# Contribuindo com o Cyber Predict

Obrigado pelo interesse. O projeto é pequeno de propósito: biblioteca padrão
do Python, sem dependências, auditável linha a linha. Contribuições que
mantenham essa simplicidade são as mais bem-vindas.

## Antes de começar

- Rode os testes: `python3 -m unittest discover -s tests -v`
- Textos voltados ao usuário em **português brasileiro**; nomes de sinais e
  campos de arquivo seguem o formato já existente.
- Nenhuma dependência externa nova sem discussão prévia — zero dependência é
  uma decisão de arquitetura, não um acidente.

## Regras novas de risco

Uma regra nova em `cyber_predict/rules.py` precisa trazer:

1. **Sinal observável** — algo que a empresa consegue responder com
   `true`/`false` sem achismo;
2. **Peso justificado** — por que esse valor, comparado às regras existentes;
3. **Técnica do MITRE ATT&CK** provável associada;
4. **Função do NIST CSF 2.0** que sustenta a resposta;
5. **Ação prática** com horizonte de 30, 60 ou 90 dias;
6. **Teste** cobrindo o disparo da regra.

Mudar peso de regra existente é mudar o modelo: incremente
`RULESET_VERSION` e registre o motivo no `CHANGELOG.md`. O mesmo vale para
os pesos de priorização de CVE (`PRIORITY_MODEL_VERSION` em `vuln.py`).

## Segurança

- O coletor de superfície (`collectors.py`) é defensivo por desenho: não
  adicione varredura de portas, teste de credenciais, exploração ou qualquer
  coleta além de DNS/TLS/cabeçalhos de domínio autorizado.
- Entrada (JSON, CSV, cabeçalhos da rede) é tratada como não confiável:
  valide tipo, faixa e tamanho; nunca execute comando a partir da entrada.
- Falha de segurança no próprio projeto: siga o [SECURITY.md](SECURITY.md),
  não abra issue pública com detalhe explorável.

## Fluxo

1. Abra uma issue descrevendo o problema ou a proposta antes de código grande.
2. Faça a mudança mínima, com teste.
3. Rode a suíte completa e a demonstração (`python3 -m cyber_predict --demo`).
4. Atualize README/docs/CHANGELOG quando o comportamento visível mudar.
