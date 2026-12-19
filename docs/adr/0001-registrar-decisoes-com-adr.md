# ADR 0001: Registrar decisões de arquitetura com ADRs

- **Status:** aceito
- **Data:** 2026-12-19
- **Responsáveis:** @YuriMoura33

## Contexto

O projeto é comunitário e deve durar. Quem chegar depois precisa entender não só *o que* foi decidido, mas *por quê*, para poder propor mudanças de forma racional.

## Decisão

Toda decisão de arquitetura, de metodologia de priorização ou de governança é registrada como um ADR em `docs/adr/`, numerado em sequência, a partir do modelo `0000-modelo.md`, e entra por Pull Request como qualquer código. Um ADR aceito não é editado: se a decisão mudar, um novo ADR o substitui.

## Consequências

- O histórico de decisões fica versionado junto com o código.
- Mudanças relevantes ganham um espaço de discussão antes do merge (ver `GOVERNANCE.md`).
