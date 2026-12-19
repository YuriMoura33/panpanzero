# ADR 0002: Licença AGPL-3.0

- **Status:** aceito
- **Data:** 2026-12-19
- **Responsáveis:** @YuriMoura33

## Contexto

O Pan-Pan Zero é uma aplicação web. Com licenças permissivas, qualquer pessoa poderia hospedar uma versão modificada e fechada como serviço, sem devolver as melhorias à comunidade.

## Decisão

O código é licenciado sob a **GNU Affero General Public License v3.0** (texto oficial da FSF em `LICENSE`). As contribuições são aceitas sob a mesma licença, com assinatura DCO em cada commit, sem CLA.

## Alternativas consideradas

| Alternativa | Prós | Contras |
|---|---|---|
| Apache-2.0 | Permissiva, cláusula de patentes, adoção corporativa fácil | Permite forks fechados oferecidos como serviço |
| MIT | Simples e muito conhecida | Mesmo problema, sem cláusula de patentes |
| AGPL-3.0 (escolhida) | Quem oferece versão modificada como serviço precisa publicar o código | Algumas empresas evitam AGPL |

## Consequências

- Dependências precisam ter licença compatível com AGPL-3.0. A CI deve verificar isso no futuro.
- Os dados das fontes **não** são cobertos por esta licença: cada fonte mantém seus próprios termos, registrados no manifesto do coletor.
