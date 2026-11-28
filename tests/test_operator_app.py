import re

import pytest
from fastapi.testclient import TestClient

from noid.api import create_app


@pytest.fixture()
def client(replayed, monkeypatch):
    monkeypatch.delenv("NOID_ACCESS_JSON", raising=False)
    with TestClient(create_app(replayed)) as test_client:
        yield test_client


def test_operator_app_serves_shell_and_every_referenced_asset(client):
    page = client.get("/app")
    assert page.status_code == 200
    assert "text/html" in page.headers["content-type"]
    assets = re.findall(r'(?:href|src)="(/app/assets/[^"]+)"', page.text)
    assert assets
    for path in assets:
        assert client.get(path).status_code == 200, path


def test_operator_app_views_are_packaged(client):
    for name in ("app", "api", "home", "tasks", "agents", "logs", "incident", "agents-data", "icons", "brand"):
        assert client.get(f"/app/assets/{name}.js").status_code == 200, name
    font = client.get("/app/assets/fonts/manrope-latin.woff2")
    assert font.status_code == 200 and font.content[:4] == b"wOF2"


def test_operator_app_assets_are_revalidated(client):
    assert client.get("/app").headers["cache-control"] == "no-cache"
    assert client.get("/app/assets/app.js").headers["cache-control"] == "no-cache"
