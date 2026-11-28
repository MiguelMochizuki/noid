"""Configuração de deploy por variáveis de ambiente."""

import uvicorn
from fastapi.testclient import TestClient

from noid import cli
from noid.api import create_app


def test_serve_reads_host_and_port_from_env(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setenv("NOID_DATABASE_URL", f"sqlite:///{tmp_path}/noid.db")
    monkeypatch.setenv("NOID_HOST", "0.0.0.0")
    monkeypatch.delenv("NOID_PORT", raising=False)
    monkeypatch.setenv("PORT", "9123")
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(kw))
    assert cli.main(["serve"]) == 0
    assert (seen["host"], seen["port"]) == ("0.0.0.0", 9123)


def test_empty_access_json_means_open_demo(engine, monkeypatch):
    monkeypatch.setenv("NOID_ACCESS_JSON", "")
    with TestClient(create_app(engine)) as client:
        assert client.get("/api/operations").status_code == 200


def test_operations_limit_default_comes_from_env(replayed, monkeypatch):
    monkeypatch.setenv("NOID_OPERATIONS_LIMIT", "1")
    with TestClient(create_app(replayed)) as client:
        assert len(client.get("/api/operations").json()["incidents"]) == 1
