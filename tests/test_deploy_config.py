"""Configuração de deploy por variáveis de ambiente."""

import pytest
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


def test_empty_access_json_refuses_to_start(engine, monkeypatch):
    # Um segredo esquecido não pode abrir as rotas de contenção sem autenticação.
    monkeypatch.setenv("NOID_ACCESS_JSON", "")
    with pytest.raises(ValueError):
        create_app(engine)


def test_operations_limit_default_comes_from_env(replayed, monkeypatch):
    monkeypatch.setenv("NOID_OPERATIONS_LIMIT", "1")
    with TestClient(create_app(replayed)) as client:
        assert len(client.get("/api/operations").json()["incidents"]) == 1


def test_demo_starts_open_with_the_dataset_seeded(monkeypatch, tmp_path):
    import threading

    from sqlalchemy import create_engine, func, select

    from noid.db import assets

    seen = {}
    # A demo grava no ambiente do processo; o monkeypatch restaura ao final.
    monkeypatch.setenv("NOID_AGENT", "0")
    monkeypatch.setenv("NOID_DATABASE_URL", "sqlite://")
    monkeypatch.setenv("NOID_ACCESS_JSON", '{"site": "x"}')      # ignorada pela demo
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)  # sem replay no teste
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(kw))
    db = tmp_path / "demo.db"
    assert cli.main(["demo", "--db", str(db), "--port", "9124"]) == 0
    assert (seen["host"], seen["port"]) == ("127.0.0.1", 9124)
    assert "NOID_ACCESS_JSON" not in __import__("os").environ
    with create_engine(f"sqlite:///{db}").connect() as conn:
        assert conn.scalar(select(func.count()).select_from(assets)) == 55
