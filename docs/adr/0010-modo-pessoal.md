# ADR 0010: Modo pessoal com VirusTotal e AbuseIPDB

- **Status:** aceito
- **Data:** 2026-12-21
- **Responsáveis:** @YuriMoura33
- **Relacionadas:** [ADR 0006](0006-plugins-de-reputacao.md), [ADR 0008](0008-contas-por-convite.md)

## Contexto

O VirusTotal e o AbuseIPDB são as fontes de reputação mais úteis para quem investiga um indicador, mas os planos gratuitos dos dois são só para uso pessoal e não comercial, e os termos proíbem republicar os dados. A ADR 0006 deixou essas fontes para um "modo pessoal", com login. As contas por convite (ADR 0008) agora existem.

## Decisão

1. **Só o dono usa.** O modo pessoal é a rota `GET /v1/conta/analise/indicador`, que exige a conta dona da instalação, com 2FA ativo. Membros e visitantes recebem 403 ou 401 e continuam usando a rota pública.
2. **A chave é do dono.** `PANPAN_VIRUSTOTAL_CHAVE` e `PANPAN_ABUSEIPDB_CHAVE` ficam só no `.env` do servidor. Sem a variável (ou com ela vazia), a fonte aparece como "chave não configurada". A chave nunca aparece em resposta, log, banco ou repositório.
3. **O resultado não é compartilhado.** A página mostra um aviso de modo pessoal; quem abrir o mesmo link sem ser o dono vê só as fontes públicas. As respostas levam `cache-control: no-store`.
4. **Só consulta, nunca envia.** Arquivos continuam com o hash calculado no navegador. O VirusTotal recebe só o identificador (hash, IP, domínio ou a URL em base64): sem upload e sem pedido de nova varredura. Indicador desconhecido aparece como "sem registro".
5. **Respeitar a cota.** Um limite em memória para antes da cota oficial: VirusTotal 4 por minuto e 500 por dia, AbuseIPDB 1.000 por dia. O cache de 1 hora da ADR 0006 vale também aqui. Respostas 429 viram uma mensagem clara.
6. **Interpretação explícita.** Os limiares de "malicioso" e "suspeito" são do Pan-Pan Zero, documentados no [catálogo de fontes](../fontes/README.md) e no código.

## Consequências

- O dono tem uma consulta completa (hash, URL, domínio e IP) sem depender da autorização do abuse.ch.
- O site público continua dentro dos termos: nenhum resultado dessas fontes chega a outra pessoa.
- O limite local zera quando a API reinicia; a cota real continua protegida pela própria fonte (429).
- Uma instalação com vários donos não está prevista: hoje há um dono por instalação.
