# Pan-Pan Zero

> **Aja antes do Mayday.** Plataforma aberta e comunitária de inteligência de ameaças cibernéticas (CTI) para apoiar decisões, com uma visão executiva e uma visão técnica sobre os mesmos dados.

Na aviação e na navegação, *Mayday* é o pedido de socorro. *Pan-Pan* é o sinal de **urgência**: existe uma ameaça séria, mas ainda há tempo de agir. O Pan-Pan Zero existe para dar esse aviso antes do incidente.

**Status:** Fase 0 (fundação). Ainda não há dados nem painéis funcionando.

## Princípios

- **100% open source** (AGPL-3.0), inclusive a metodologia de priorização, versionada como código.
- **Cada número tem fonte, confiança e data de coleta.** Nada de score opaco.
- **Duas visões:** `/exec` para quem decide e `/tech` para quem executa.
- **Tradecraft de CTI:** confiabilidade da fonte (Admiralty), TLP 2.0, priorização SSVC.
- **Interoperável:** exportação em STIX 2.1, CSV e JSON.
- **Portável:** só contêineres e padrões abertos. Roda na Oracle Cloud Free Tier, mas não depende dela.
- **Privacidade desde o projeto:** coletamos o mínimo de dados pessoais (LGPD).

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `backend/` | API em Python (FastAPI) e coletores |
| `frontend/` | Interface web (SvelteKit) |
| `deploy/` | Docker Compose e, no futuro, infraestrutura como código |
| `docs/` | Proposta, decisões de arquitetura (ADRs) e guias de operação |

## Rodando localmente

Requisitos: Docker com Compose v2.

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/compose.yaml up --build
```

- API: http://localhost:8000/health
- Interface: http://localhost:3000

As contas são criadas por convite. Para criar o primeiro dono e convidar pessoas, veja [`docs/operacao/contas.md`](docs/operacao/contas.md).

Desenvolvimento sem Docker: veja [`backend/README.md`](backend/README.md) e [`frontend/README.md`](frontend/README.md).

## Contribuindo

Contribuições são muito bem-vindas. Leia o [CONTRIBUTING.md](CONTRIBUTING.md) e a [GOVERNANCE.md](GOVERNANCE.md). Toda mudança entra por Pull Request revisado pelo mantenedor. Para relatar uma vulnerabilidade, siga o [SECURITY.md](SECURITY.md) e **não abra issue pública**.

## Licença

[GNU AGPL-3.0](LICENSE). Quem rodar uma versão modificada como serviço precisa disponibilizar o código-fonte aos usuários.

---

### English (short)

Pan-Pan Zero is an open-source, community-driven cyber threat intelligence platform for decision support, with executive and technical views. Licensed under AGPL-3.0. Contributions are welcome: see `CONTRIBUTING.md`.
