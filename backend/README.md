# Pan-Pan Zero — backend

API em FastAPI e, nas próximas fases, os coletores das fontes de inteligência.

## Requisitos

- Python 3.12
- [uv](https://docs.astral.sh/uv/)

## Rodando

```bash
uv sync
uv run uvicorn panpanzero.main:app --reload
```

- Saúde: http://localhost:8000/health
- Documentação interativa: http://localhost:8000/docs

## Qualidade

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

## Configuração

Variáveis de ambiente com prefixo `PANPAN_` (veja `src/panpanzero/config.py`). Segredos nunca vão no código nem no repositório.
