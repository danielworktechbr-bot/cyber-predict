# Política de segurança — Cyber Predict

## Uso autorizado

O Cyber Predict é uma ferramenta **defensiva de priorização de risco**. Use-a
apenas em ambientes próprios ou com **autorização escrita** do responsável.

O comando `superficie` faz uma única verificação HTTPS (DNS, certificado TLS e
cabeçalhos de segurança) e, por desenho:

- exige a confirmação explícita `--authorized`;
- recusa domínios que resolvem para IP privado, loopback, link-local ou
  reservado (`--allow-private` existe só para laboratório próprio);
- conecta no IP já validado, com verificação de certificado — sem segunda
  resolução DNS entre validar e conectar (proteção contra DNS rebinding);
- não segue redirecionamentos para outro host;
- não faz varredura de portas, não testa credenciais, não explora
  vulnerabilidades e descarta o corpo da resposta.

Usar a ferramenta contra terceiros sem autorização pode violar a legislação
brasileira (incl. o Marco Civil da Internet e o Código Penal) e os termos dos
provedores envolvidos. A responsabilidade pelo uso é do operador.

## Dados

- Tudo roda localmente. Nenhum dado da empresa é enviado para fora.
- Feeds externos (CISA KEV, FIRST EPSS) são arquivos locais que o operador
  baixa das fontes oficiais e aponta via `--kev` / `--epss`. O Cyber Predict
  não baixa nada automaticamente.
- Inventários e relatórios podem conter informação sensível da empresa:
  trate-os como documento interno, não os versione em repositório público e
  não os compartilhe sem necessidade (LGPD).

## Versões suportadas

| Versão | Suporte |
|---|---|
| 0.2.x | ✅ correções de segurança |
| < 0.2 | ❌ atualize (o pacote foi renomeado para `cyber_predict`) |

## Reportar uma vulnerabilidade

Se você encontrar uma falha de segurança no próprio Cyber Predict (por
exemplo, uma forma de contornar as travas do coletor), **não abra issue
pública com o detalhe explorável**. Use o canal privado de relato de
vulnerabilidades do GitHub (*Security → Report a vulnerability*) no
repositório do projeto, quando publicado. Inclua versão, comando usado e um
exemplo mínimo de reprodução. Relatos de uso indevido contra terceiros não
são vulnerabilidades do projeto.

## Limites honestos

O score é uma estimativa explicável a partir de sinais observáveis e pesos
versionados — não é probabilidade estatística de ataque, não prevê um ataque
específico e não substitui teste de invasão, scanner de vulnerabilidades ou
auditoria profissional.
