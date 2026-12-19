# ADR 0004: Fontes entram por manifesto, com licença verificada

- **Status:** aceito
- **Data:** 2026-12-19
- **Responsáveis:** @YuriMoura33

## Contexto

O valor do Pan-Pan Zero vem de combinar muitas fontes abertas. Cada fonte tem termos próprios: algumas são domínio público (CC0), outras exigem aviso de atribuição, proíbem obras derivadas, proíbem redistribuir os dados ou exigem chave de API. Um projeto aberto e reutilizável não pode depender de suposições sobre licença, porque quem hospeda uma cópia herda o risco.

## Decisão

1. Uma fonte só ganha coletor depois que seus termos forem lidos na página oficial e registrados no [catálogo de fontes](../fontes/README.md), com link para cada afirmação.
2. Cada coletor declara um **manifesto** no código com: licença, link dos termos, texto de atribuição, classificação Admiralty, intervalo de coleta, data da verificação e se os dados podem ser **reexportados** pela nossa API ou em STIX.
3. A API pública e as exportações respeitam o campo `redistribuivel`: dados de fontes que não permitem redistribuição aparecem na interface, com atribuição, mas não saem em massa pela API.
4. Chaves de API ficam em variáveis de ambiente, nunca no repositório.

## Alternativas consideradas

| Alternativa | Prós | Contras |
|---|---|---|
| Documentar licenças só no README | Simples | O código não consegue impedir uma reexportação proibida |
| Coletar tudo e resolver licença depois | Mais rápido no início | Risco jurídico e de bloqueio pelas fontes; quebra a confiança da comunidade |
| **Manifesto no código + catálogo verificado** | A regra é aplicada pelo próprio sistema e revisada em PR | Exige trabalho antes de cada fonte nova |

## Consequências

- Adicionar uma fonte fica um pouco mais lento, mas cada PR de fonte nova traz a verificação junto e é fácil de revisar.
- Fontes com termos restritivos (abuse.ch, Ransomware.live) ficam pendentes até haver autorização por escrito.
- Os termos mudam: o catálogo registra a data da verificação, e a revisão das fontes entra na rotina de manutenção.
