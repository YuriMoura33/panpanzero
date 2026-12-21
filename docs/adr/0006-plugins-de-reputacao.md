# ADR 0006: Plugins de reputação, com modo público e modo pessoal

- **Status:** aceito
- **Data:** 2026-12-19
- **Responsáveis:** @YuriMoura33
- **Proposta:** [análise de malware e de indicadores](../propostas/analise-de-malware.md)

## Contexto

A análise de indicadores consulta serviços de reputação sob demanda (um IP, domínio, URL ou hash por vez). Quase todos os planos gratuitos desses serviços valem só para uso pessoal ou não comercial e proíbem repassar os dados a terceiros. Um site público que consulta com a chave do projeto pode violar esses termos.

## Decisão

1. Cada serviço vira um plugin em `backend/src/panpanzero/reputacao/`, com um manifesto que declara: tipos de indicador aceitos, se exige chave e **`uso_publico`** (os termos permitem mostrar o resultado a qualquer visitante?).
2. O site público consulta só plugins com `uso_publico=True`. Os demais aparecem como "disponível só no modo pessoal".
3. O modo pessoal (só o dono da instalação, com login e as próprias chaves) entra junto com o login do MVP. Detalhado na [ADR 0010](0010-modo-pessoal.md).
4. Arquivos nunca são enviados: o navegador calcula o SHA-256 e só o hash é consultado. Nenhum plugin envia amostras a sandboxes.
5. O indicador não é gravado. O resultado de cada fonte fica num cache em memória por 1 hora, para não repetir consultas a serviços gratuitos. Falhas não entram no cache.
6. CVEs encontrados num IP são cruzados com o catálogo CISA KEV já coletado.
7. Chaves ficam em variáveis de ambiente do servidor, nunca no repositório, como define a ADR 0004.

## Consequências

- A primeira versão usa só o Shodan InternetDB (IPs, sem chave). Hashes, URLs e domínios aparecem como "não verificado" até o abuse.ch autorizar o uso.
- Um novo serviço entra por PR com o manifesto, a verificação dos termos no [catálogo de fontes](../fontes/README.md) e testes que não acessam a internet.
- A interpretação das respostas (por exemplo, quais tags do Shodan indicam risco) é do projeto e fica explícita no código.
