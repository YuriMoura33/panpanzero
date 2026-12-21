# ADR 0007: Priorização SSVC com a tabela oficial da CISA

- **Status:** aceito
- **Data:** 2026-12-21
- **Responsáveis:** @YuriMoura33

## Contexto

O KEV diz *o que* está sendo explorado, mas não *em que ordem* corrigir. O SSVC (Stakeholder-Specific Vulnerability Categorization) da CISA responde isso com quatro decisões: **Act**, **Attend**, **Track\*** e **Track**. A decisão depende de quatro pontos:

1. **Exploitation** (none, poc, active);
2. **Automatable** (yes, no);
3. **Technical Impact** (partial, total);
4. **Mission & Well-being** (low, medium, high), que depende de quem usa o produto afetado.

A CISA publica os três primeiros pontos no Vulnrichment (CC0). O quarto só a própria organização sabe.

## Decisão

1. A tabela de decisão (tabela 9, 36 linhas) e a de missão e bem-estar (tabela 8) são copiadas do guia oficial da CISA (novembro de 2022), sem adaptação. Um teste garante as 36 combinações e confere linhas do guia.
2. Os três primeiros pontos vêm do Vulnrichment, coletados só para as CVEs do KEV.
3. **Exploração em CVEs do KEV vale "active".** A inclusão no KEV exige evidência confiável de exploração, que é exatamente a definição de "active" no guia. A análise do Vulnrichment pode ser anterior à inclusão (vimos casos com "none"); o valor publicado pela CISA continua visível na interface e no CSV (`exploracao_cisa`).
4. **Missão e bem-estar é escolhida por quem consulta** (baixo, médio ou alto), na visão executiva e na técnica. O padrão é **médio**, um meio-termo que não alarma nem minimiza. A escolha fica na URL, sem conta nem cookie.
5. CVEs sem análise da CISA aparecem como "Sem análise da CISA", nunca com uma decisão inventada.
6. A visão executiva ganha um cartão "decisão SSVC Act" (falhas novas em 7 dias) e a distribuição de decisões em 30 dias; a técnica ganha a coluna, o filtro por decisão e as colunas no CSV.

## Consequências

- A prioridade muda conforme o perfil; por isso os links entre as visões levam o perfil junto.
- Se a CISA publicar uma nova versão da árvore, a tabela é atualizada por PR, com a fonte citada.
- O perfil por produto (por exemplo, "meu firewall é essencial, meu CMS não") fica para quando houver login e inventário.
