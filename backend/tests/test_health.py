from fastapi.testclient import TestClient

from panpanzero import __version__
from panpanzero.main import create_app


def test_health_responde_ok() -> None:
    client = TestClient(create_app())

    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"] == __version__


def test_documentacao_openapi_disponivel() -> None:
    client = TestClient(create_app())

    response = client.get("/openapi.json")

    assert response.status_code == 200
    assert response.json()["info"]["title"] == "Pan-Pan Zero API"
