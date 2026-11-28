"""Browser observation and JSON API access through isolated SQLite fixtures."""

from fastapi.testclient import TestClient

from test_secured_worker import ACCESS, ALERT, auth, secured_app


def test_panel_session_is_scoped_to_browser_routes(secured_app):
    operator_token = ACCESS["operator"]["operator-01"]
    with TestClient(secured_app(), base_url="https://testserver") as client:
        sign_in = client.get("/")
        assert sign_in.status_code == 200
        assert "text/html" in sign_in.headers["content-type"]
        assert "Acesso ao Noid" in sign_in.text
        assert sign_in.headers["referrer-policy"] == "same-origin"

        denied = client.post(
            "/panel/login", data={"token": operator_token},
            headers={"Origin": "http://other.test"}, follow_redirects=False,
        )
        assert denied.status_code == 403
        assert "noid_panel_session" not in client.cookies

        wrong_role = client.post(
            "/panel/login", data={"token": ACCESS["dhcp"]["dhcp-01"]},
            headers={"Origin": str(client.base_url)}, follow_redirects=False,
        )
        assert wrong_role.status_code == 403
        assert "text/html" in wrong_role.headers["content-type"]
        assert "noid_panel_session" not in client.cookies

        signed_in = client.post(
            "/panel/login", data={"token": operator_token},
            headers={"Origin": str(client.base_url)}, follow_redirects=False,
        )
        assert signed_in.status_code == 303
        assert signed_in.headers["location"] == "/"
        session_cookie = signed_in.headers["set-cookie"].lower()
        assert session_cookie.startswith("noid_panel_session=")
        assert "httponly" in session_cookie
        assert "samesite=strict" in session_cookie
        assert "; secure" in session_cookie
        assert "Acesso ao Noid" not in client.get("/").text

        assert client.get("/api/incidents").status_code == 401
        assert client.get("/api/incidents", headers=auth("dhcp")).status_code == 403
        assert client.get("/api/incidents", headers=auth("operator")).status_code == 200

        denied_logout = client.post(
            "/panel/logout", headers={"Origin": "http://other.test"},
            follow_redirects=False,
        )
        assert denied_logout.status_code == 403
        assert "noid_panel_session" in client.cookies

        signed_out = client.post(
            "/panel/logout", headers={"Origin": str(client.base_url)},
            follow_redirects=False,
        )
        assert signed_out.status_code == 303
        assert "Acesso ao Noid" in client.get("/").text


def test_paused_panel_shows_queued_alert_without_approval_controls(
    replayed, secured_app, monkeypatch,
):
    monkeypatch.setenv("NOID_CONNECTOR", "sim")
    monkeypatch.delenv("NOID_PAUSE_CONTAINMENT", raising=False)
    # Leaving the lifespan stopped gives a deterministic window before the worker runs.
    with_bearer = auth("operator")
    client = TestClient(secured_app())
    try:
        unpaused = client.get("/", headers=with_bearer)
        assert unpaused.status_code == 200
        assert "/approve" in unpaused.text

        alert = client.post(
            "/api/events/suricata", json=ALERT, headers=auth("suricata"),
        )
        assert alert.status_code == 201, alert.text
        event_id = alert.json()["event_id"]
        assert client.get(
            f"/api/events/{event_id}", headers=with_bearer,
        ).json()["status"] == "pending"
    finally:
        client.close()

    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "1")
    client = TestClient(secured_app())
    try:
        paused = client.get("/", headers=with_bearer)
        assert paused.status_code == 200
        assert "Contenção pausada." in paused.text
        assert "/approve" not in paused.text
        assert "Eventos pendentes de ingestão" in paused.text
        assert (f"<td>#{event_id}</td><td>{ALERT['segment']}</td>"
                f"<td>{ALERT['src_ip']}</td>") in paused.text
    finally:
        client.close()


def test_panel_http_login_is_limited_to_loopback(secured_app):
    token = ACCESS["operator"]["operator-01"]
    with TestClient(secured_app(), base_url="http://noid.example",
                    client=("192.0.2.20", 12345)) as client:
        page = client.get("/")
        assert page.status_code == 403 and "/panel/login" not in page.text
        response = client.post("/panel/login", data={"token": token},
                               headers={"Origin": str(client.base_url)})
        assert response.status_code == 403
        assert "Use HTTPS" in response.text
        assert "set-cookie" not in response.headers

    with TestClient(secured_app(), base_url="http://127.0.0.1",
                    client=("127.0.0.1", 12345)) as client:
        response = client.post("/panel/login", data={"token": token},
                               headers={"Origin": str(client.base_url)},
                               follow_redirects=False)
        assert response.status_code == 303
        assert "; secure" not in response.headers["set-cookie"].lower()


def test_panel_uses_authenticated_operator_for_incident_forms(replayed, secured_app, monkeypatch):
    monkeypatch.setenv("NOID_CONNECTOR", "sim")
    monkeypatch.setenv("NOID_PAUSE_CONTAINMENT", "0")
    with TestClient(secured_app(), base_url="https://testserver") as client:
        response = client.post(
            "/panel/login", data={"token": ACCESS["operator"]["operator-01"]},
            headers={"Origin": str(client.base_url)}, follow_redirects=False,
        )
        assert response.status_code == 303
        panel = client.get("/")
        assert "Operador: operator-01" in panel.text
        assert "name='operator'" not in panel.text
        incidents = client.get("/api/incidents", headers=auth("operator")).json()
        target = next(i for i in incidents if i["asset_id"] == 1 and not i["needs_review"])
        path = f"/incidents/{target['id']}"
        for action, status in (("approve", "contained"), ("revert", "open")):
            response = client.post(f"{path}/{action}", headers={"Origin": str(client.base_url)},
                                   follow_redirects=False)
            assert response.status_code == 303
            detail = client.get(f"/api{path}", headers=auth("operator")).json()
            assert detail["incident"]["status"] == status
