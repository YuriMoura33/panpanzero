from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from panpanzero.coleta import executar
from panpanzero.db import obter_sessao
from panpanzero.fontes.cisa_kev import CisaKev
from panpanzero.main import create_app
from tests.conftest import servindo_json


@pytest.fixture
def api(fabrica: sessionmaker[Session]) -> Iterator[TestClient]:
    app = create_app()

    def sessao_de_teste() -> Iterator[Session]:
        with fabrica() as sessao:
            yield sessao

    app.dependency_overrides[obter_sessao] = sessao_de_teste
    with TestClient(app) as cliente:
        yield cliente


@pytest.fixture
def com_kev(fabrica: sessionmaker[Session], catalogo_kev: dict[str, Any]) -> None:
    with servindo_json(catalogo_kev) as cliente:
        executar(fabrica, CisaKev(), cliente)


def test_fontes_mostram_licenca_e_ainda_sem_coleta(api: TestClient) -> None:
    resposta = api.get("/v1/fontes")
    assert resposta.status_code == 200
    kev = next(f for f in resposta.json() if f["id"] == "cisa-kev")
    assert kev["licenca"] == "CC0 1.0"
    assert kev["admiralty"] == "A1"
    assert kev["redistribuivel"] is True
    assert kev["intervalo_coleta_segundos"] == 6 * 3600
    assert kev["ultima_coleta"] is None


@pytest.mark.usefixtures("com_kev")
def test_fontes_mostram_ultima_coleta(api: TestClient) -> None:
    kev = next(f for f in api.get("/v1/fontes").json() if f["id"] == "cisa-kev")
    assert kev["ultima_coleta_com_sucesso"]["status"] == "sucesso"
    assert kev["ultima_coleta_com_sucesso"]["itens_lidos"] == 3


@pytest.mark.usefixtures("com_kev")
def test_lista_exploradas_mais_recentes_primeiro(api: TestClient) -> None:
    corpo = api.get("/v1/vulnerabilidades/exploradas").json()
    assert corpo["total"] == 3
    assert [v["cve_id"] for v in corpo["itens"]] == [
        "CVE-2026-146888",
        "CVE-2026-53362",
        "CVE-2026-20316",
    ]
    assert corpo["atribuicao"]["licenca"] == "CC0 1.0"


@pytest.mark.usefixtures("com_kev")
def test_filtros_de_exploradas(api: TestClient) -> None:
    ransomware = api.get("/v1/vulnerabilidades/exploradas", params={"ransomware": "true"}).json()
    assert [v["cve_id"] for v in ransomware["itens"]] == ["CVE-2026-20316"]

    linux = api.get("/v1/vulnerabilidades/exploradas", params={"fornecedor": " linux "}).json()
    assert [v["cve_id"] for v in linux["itens"]] == ["CVE-2026-53362"]

    recentes = api.get("/v1/vulnerabilidades/exploradas", params={"desde": "2026-08-01"}).json()
    assert recentes["total"] == 2

    pagina = api.get("/v1/vulnerabilidades/exploradas", params={"limite": 1, "deslocamento": 1})
    assert pagina.json()["total"] == 3
    assert [v["cve_id"] for v in pagina.json()["itens"]] == ["CVE-2026-53362"]


def test_limite_fora_da_faixa_e_recusado(api: TestClient) -> None:
    assert api.get("/v1/vulnerabilidades/exploradas", params={"limite": 0}).status_code == 422
    assert api.get("/v1/vulnerabilidades/exploradas", params={"limite": 201}).status_code == 422
