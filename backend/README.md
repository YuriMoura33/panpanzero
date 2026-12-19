# Pan-Pan Zero — backend

API em FastAPI, banco de dados e coletores das fontes de inteligência.

## Requisitos

- Python 3.12
- [uv](https://docs.astral.sh/uv/)

## Rodando localmente (sem Docker)

Sem configuração, o backend usa um SQLite local (`panpanzero-dev.db`), suficiente para desenvolver.

```bash
uv sync
uv run alembic upgrade head          # cria ou atualiza as tabelas
uv run panpanzero-coletar cisa-kev   # coleta o catálogo CISA KEV
uv run uvicorn panpanzero.main:app --reload
```

- Saúde: http://localhost:8000/health
- Documentação interativa: http://localhost:8000/docs
- Fontes e última coleta: http://localhost:8000/v1/fontes
- Vulnerabilidades exploradas: http://localhost:8000/v1/vulnerabilidades/exploradas

No Docker Compose, a API aplica as migrações ao subir e o serviço `coletor` roda as coletas no intervalo de cada fonte.

## Fontes de dados

Cada fonte é um módulo em `src/panpanzero/fontes/` com um **manifesto** (licença, atribuição, Admiralty, intervalo de coleta). Nenhuma fonte entra sem os termos verificados no [catálogo de fontes](../docs/fontes/README.md). Veja a [ADR 0004](../docs/adr/0004-politica-de-fontes.md).

## Banco de dados

Mudou `src/panpanzero/modelos.py`? Crie a migração correspondente:

```bash
uv run alembic revision --autogenerate -m "descreve a mudança"
```

Revise o arquivo gerado em `migrations/versions/` antes de commitar. Os testes falham se modelos e migrações estiverem diferentes.

## Qualidade

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

Os testes usam um SQLite temporário. Para rodar contra PostgreSQL, como a CI faz, defina `PANPAN_TEST_DATABASE_URL`.

## Configuração

Variáveis de ambiente com prefixo `PANPAN_` (veja `src/panpanzero/config.py`). Segredos nunca vão no código nem no repositório.
