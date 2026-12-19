# Governança

## Papéis

| Papel | Quem | Responsabilidades |
|---|---|---|
| **Mantenedor responsável** | Yuri Moura (`@YuriMoura33`) | Visão do projeto, revisão e merge de PRs, releases, segurança, encarregado de dados (LGPD) |
| **Revisores** | A definir | Revisar PRs das áreas que conhecem. Adicionados pelo mantenedor, registrados no `CODEOWNERS` |
| **Contribuidores** | Qualquer pessoa | Issues, discussões e Pull Requests |

## Como as decisões são tomadas

- **Mudanças do dia a dia** (correções, novas fontes, novos painéis): PR com aprovação de um responsável listado no `CODEOWNERS`.
- **Decisões de arquitetura ou de metodologia:** registradas como **ADR** em `docs/adr/`, propostas via PR e abertas a comentários por pelo menos 7 dias antes do merge, exceto em correções urgentes de segurança.
- **Em caso de impasse**, decide o mantenedor responsável, explicando o motivo no PR ou no ADR.

## Regras do repositório

- A branch `main` é protegida: nada entra sem Pull Request, CI verde e aprovação de um responsável do `CODEOWNERS`.
- Ninguém, nem o mantenedor, faz push direto na `main`.
- Releases seguem versionamento semântico (`MAJOR.MINOR.PATCH`) e são geradas a partir dos Conventional Commits.

## Como virar revisor

Contribuições consistentes e de qualidade numa área (backend, frontend, uma família de fontes, metodologia) levam a um convite do mantenedor. O novo revisor é adicionado ao `CODEOWNERS` por PR.

## Mudanças nesta governança

Mudanças neste arquivo seguem o processo de ADR.
