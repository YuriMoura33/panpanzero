import csv
import io
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from panpanzero.db import obter_sessao
from panpanzero.main import create_app
from panpanzero.modelos import VulnerabilidadeExplorada
from panpanzero.painel import SEMANAS_TENDENCIA, resumo

HOJE = date(2026, 12, 18)  # sexta-feira
AGORA = datetime(2026, 12, 18, 12, tzinfo=UTC)


def _vuln(
    cve: str,
    dias_atras: int,
    fornecedor: str = "Acme",
    produto: str = "Roteador",
    ransomware: bool | None = False,
    presente: bool = True,
    nome: str = "Falha de teste",
) -> VulnerabilidadeExplorada:
    inclusao = HOJE - timedelta(days=dias_atras)
    return VulnerabilidadeExplorada(
        cve_id=cve,
        fornecedor=fornecedor,
        produto=produto,
        nome=nome,
        descricao="descrição",
        acao_requerida="Aplique a correção do fabricante.",
        data_inclusao=inclusao,
        prazo=inclusao + timedelta(days=21),
        uso_ransomware_conhecido=ransomware,
        triagem_forense=None,
        presente_no_catalogo=presente,
        versao_catalogo="teste",
        primeira_coleta_em=AGORA,
        atualizado_em=AGORA,
    )


def _gravar(fabrica: sessionmaker[Session], *vulns: VulnerabilidadeExplorada) -> None:
    with fabrica() as sessao:
        sessao.add_all(vulns)
        sessao.commit()


def test_numeros_e_tendencia(fabrica: sessionmaker[Session]) -> None:
    _gravar(
        fabrica,
        _vuln("CVE-2026-0001", 0, ransomware=True),
        _vuln("CVE-2026-0002", 6),
        _vuln("CVE-2026-0003", 7),  # semana anterior
        _vuln("CVE-2026-0004", 20, fornecedor="Outra"),
        _vuln("CVE-2026-0005", 40),  # fora dos 30 dias
        _vuln("CVE-2026-0006", 1, presente=False),  # retirada: não conta
        _vuln("CVE-2026-0007", 400),  # fora da tendência
    )
    with fabrica() as sessao:
        r = resumo(sessao, HOJE)

    assert r.total_catalogo == 6
    assert (r.ultimos_7, r.anteriores_7, r.ultimos_30, r.ransomware_30) == (2, 1, 4, 1)
    assert len(r.semanas) == SEMANAS_TENDENCIA
    assert r.semanas[-1].inicio == date(2026, 12, 14)  # segunda-feira da semana de referência
    assert all(s.inicio.weekday() == 0 for s in r.semanas)
    assert sum(s.total for s in r.semanas) == 5
    assert r.semanas[-1].ransomware == 1
    assert [(f.fornecedor, f.total) for f in r.fornecedores_30] == [("Acme", 3), ("Outra", 1)]


def test_cartao_de_ransomware_e_de_fornecedor(fabrica: sessionmaker[Session]) -> None:
    _gravar(
        fabrica,
        _vuln("CVE-2026-0010", 1, fornecedor="Fortinet", produto="FortiOS", ransomware=True),
        _vuln("CVE-2026-0011", 2, fornecedor="Fortinet", produto="FortiWeb"),
        _vuln("CVE-2026-0012", 3, fornecedor="Microsoft", produto="Windows"),
    )
    with fabrica() as sessao:
        cartoes = resumo(sessao, HOJE).cartoes

    assert [c.nivel for c in cartoes] == ["mayday", "panpan"]
    assert cartoes[0].evidencias == ["CVE-2026-0010"]
    assert "Fortinet FortiOS" in cartoes[0].o_que_mudou
    assert cartoes[0].filtro == {"desde": "2026-12-12", "ransomware": "true"}
    assert cartoes[1].titulo.startswith("Fortinet: 2 falhas")
    assert cartoes[1].filtro["fornecedor"] == "Fortinet"


def test_semana_acima_do_normal(fabrica: sessionmaker[Session]) -> None:
    fornecedores = ["A", "B", "C", "D", "E"]
    _gravar(
        fabrica, *(_vuln(f"CVE-2026-10{i}", i, fornecedor=f) for i, f in enumerate(fornecedores))
    )
    with fabrica() as sessao:
        cartoes = resumo(sessao, HOJE).cartoes
    assert [c.titulo for c in cartoes] == ["Semana acima do normal"]
    assert "é 0,2." in cartoes[0].o_que_mudou  # 5 em 26 semanas, com vírgula decimal


def test_semana_normal_gera_cartao_de_rotina(fabrica: sessionmaker[Session]) -> None:
    _gravar(fabrica, _vuln("CVE-2026-0020", 2))
    with fabrica() as sessao:
        cartoes = resumo(sessao, HOJE).cartoes
    assert [c.nivel for c in cartoes] == ["rotina"]
    assert cartoes[0].evidencias == ["CVE-2026-0020"]


def test_catalogo_vazio_nao_quebra(fabrica: sessionmaker[Session]) -> None:
    with fabrica() as sessao:
        r = resumo(sessao, HOJE)
    assert r.total_catalogo == 0
    assert r.media_semanal == 0
    assert r.atualizado_em is None
    assert r.cartoes[0].nivel == "rotina"


# ------------------------------------------------------------------ API


@pytest.fixture
def api(fabrica: sessionmaker[Session]) -> Iterator[TestClient]:
    _gravar(
        fabrica,
        _vuln("CVE-2026-0030", 1, fornecedor="Cisco", produto="IOS XE", ransomware=True),
        _vuln("CVE-2026-0031", 5, fornecedor="Ivanti", produto="Connect Secure"),
        _vuln("CVE-2026-0032", 50, fornecedor="Cisco", produto="ASA", nome="=HYPERLINK(1)"),
    )
    app = create_app()

    def sessao_de_teste() -> Iterator[Session]:
        with fabrica() as s:
            yield s

    app.dependency_overrides[obter_sessao] = sessao_de_teste
    with TestClient(app) as cliente:
        yield cliente


def test_api_resumo(api: TestClient) -> None:
    corpo = api.get("/v1/painel/resumo", params={"referencia": HOJE.isoformat()}).json()
    assert corpo["ultimos_7"] == 2
    assert corpo["cartoes"][0]["nivel"] == "mayday"


@pytest.mark.parametrize(
    ("busca", "esperado"),
    [("ivanti", ["CVE-2026-0031"]), ("ios xe", ["CVE-2026-0030"]), ("0032", ["CVE-2026-0032"]),
     ("%", [])],
)  # fmt: skip
def test_api_busca(api: TestClient, busca: str, esperado: list[str]) -> None:
    corpo = api.get("/v1/vulnerabilidades/exploradas", params={"busca": busca}).json()
    assert [i["cve_id"] for i in corpo["itens"]] == esperado


def test_api_filtro_por_periodo(api: TestClient) -> None:
    params = {"desde": "2026-10-01", "ate": "2026-12-15"}
    corpo = api.get("/v1/vulnerabilidades/exploradas", params=params).json()
    assert [i["cve_id"] for i in corpo["itens"]] == ["CVE-2026-0031", "CVE-2026-0032"]


def test_api_exporta_csv_sem_injecao_de_formula(api: TestClient) -> None:
    resposta = api.get("/v1/vulnerabilidades/exploradas.csv", params={"fornecedor": "cisco"})
    assert resposta.status_code == 200
    assert resposta.headers["content-type"].startswith("text/csv")
    assert "attachment" in resposta.headers["content-disposition"]
    linhas = list(csv.DictReader(io.StringIO(resposta.text)))
    assert [linha["cve_id"] for linha in linhas] == ["CVE-2026-0030", "CVE-2026-0032"]
    assert linhas[1]["nome"] == "'=HYPERLINK(1)"


def test_nome_do_produto_nao_repete_o_fabricante() -> None:
    from panpanzero.painel import _produto

    assert _produto(_vuln("CVE-2026-0900", 1, fornecedor="ADOdb", produto="ADOdb")) == "ADOdb"
    assert _produto(_vuln("CVE-2026-0901", 1, fornecedor="Fortinet", produto="FortiOS")) == (
        "Fortinet FortiOS"
    )
