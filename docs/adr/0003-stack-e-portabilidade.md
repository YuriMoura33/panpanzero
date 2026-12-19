# ADR 0003: Stack Python + SvelteKit, em contêineres portáveis

- **Status:** aceito
- **Data:** 2026-12-19
- **Responsáveis:** @YuriMoura33

## Contexto

- A maior parte do ecossistema de CTI (bibliotecas STIX/TAXII, MISP, clientes de feeds) é em Python.
- A hospedagem inicial será a Oracle Cloud Always Free, cuja VM ARM tem **2 OCPU e 12 GB de RAM** no total (documentação oficial lida em 2026-12-19).
- O mantenedor quer poder trocar de nuvem no futuro sem reescrever o projeto.

## Decisão

- **Backend e coletores:** Python 3.12, FastAPI, gerenciado com `uv`; lint e formatação com Ruff; testes com pytest.
- **Frontend:** SvelteKit (TypeScript), servido por Node em contêiner.
- **Dados:** PostgreSQL.
- **Empacotamento:** Docker Compose como único contrato de execução; imagens **multi-arquitetura (amd64 + arm64)**.
- **Proxy e TLS:** Caddy (quando houver domínio).
- Nenhum serviço proprietário de nuvem é obrigatório. E-mail é enviado por SMTP padrão; o provedor (Amazon SES ou OCI Email Delivery) é só configuração.

## Alternativas consideradas

| Alternativa | Por que não |
|---|---|
| TypeScript ponta a ponta | Menos bibliotecas maduras de CTI |
| Next.js no frontend | Mais pesado; SvelteKit cabe melhor nos 12 GB da VM gratuita |
| Serviços gerenciados da nuvem (banco, filas) | Prendem o projeto a um provedor |

## Consequências

- Cada contêiner terá limite de memória explícito para caber na VM gratuita.
- A CI precisa gerar e testar imagens para arm64.
- Trocar de nuvem = provisionar uma VM com Docker e restaurar o backup do PostgreSQL.
