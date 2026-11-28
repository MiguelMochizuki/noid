"""End-to-end coverage for offline readiness reports."""

from html import escape
from html.parser import HTMLParser

from fastapi.testclient import TestClient

from noid.api import create_app

from test_noid_e2e import OfflineDossier


def default_sample(form):
    class Options(HTMLParser):
        def __init__(self):
            super().__init__()
            self.values = []
            self.selected = None
            self.in_sample_select = False

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "select":
                self.in_sample_select = attrs.get("name") == "incident_id"
            if tag == "option" and self.in_sample_select and "disabled" not in attrs:
                self.values.append(attrs["value"])
                if "selected" in attrs:
                    self.selected = attrs["value"]

        def handle_endtag(self, tag):
            if tag == "select":
                self.in_sample_select = False

    options = Options()
    options.feed(form)
    options.close()
    return options.selected if options.selected is not None else options.values[0]


def parse_download(response):
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["content-disposition"] == (
        'attachment; filename="noid-prontidao.html"'
    )
    document = OfflineDossier()
    document.feed(response.text)
    document.close()
    for anchor in document.links:
        assert document.ids[anchor] == 1, f"Missing or ambiguous target: #{anchor}"
    return document


def test_readiness_with_no_participant_evidence(engine):
    with TestClient(create_app(engine)) as client:
        panel = client.get("/")
        assert panel.status_code == 200
        assert "/readiness" in panel.text
        form = client.get("/readiness")
        assert form.status_code == 200
        assert "project" in form.text
        assert default_sample(form.text) == ""
        assert client.post("/readiness", data={"scope": "Site"}).status_code == 422
        assert client.post("/readiness", data={"project": "   "}).status_code == 422

        response = client.post("/readiness", data={"project": "Horta", "incident_id": ""})

    document = parse_download(response)
    assert "Horta" in response.text
    assert "autoavaliação" in response.text.lower()
    assert "lacunas" in response.text.lower()
    assert "pendente" in response.text.lower()
    assert "ISO/IEC 27001" in response.text
    assert "obs-1" not in document.ids
    assert "suricata-eve" not in response.text


def test_readiness_embeds_verified_simulator_evidence(replayed):
    project = '<img src="/readiness">'
    scope = "<script>alert(1)</script>"
    fields = {"project": project, "scope": scope, "incident_id": "1"}
    with TestClient(create_app(replayed)) as client:
        assert "Incidente #1 ·" not in client.get("/readiness").text
        assert client.post("/readiness", data=fields).status_code == 409
        assert client.post("/incidents/1/approve", data={"operator": "ana"}).status_code == 200
        assert "Incidente #1 ·" not in client.get("/readiness").text
        assert client.post("/readiness", data=fields).status_code == 409
        assert client.post("/incidents/1/revert", data={"operator": "ana"}).status_code == 200
        form = client.get("/readiness")
        selected_sample = default_sample(form.text)
        assert selected_sample == "1"

        response = client.post("/readiness", data={
            **fields, "incident_id": selected_sample,
        })
        without_sample = client.post("/readiness", data={**fields, "incident_id": ""})

    document = parse_download(response)
    assert escape(project) in response.text
    assert escape(scope) in response.text
    assert "simulad" in response.text.lower()
    assert "lacunas" in response.text.lower()
    assert "suricata-eve" in response.text
    assert "A.5.26" in response.text
    assert "<td>verified</td>" in response.text
    assert "<td>reverted</td>" in response.text
    assert {"obs-1", "timeline", "acao-1", "acao-2"} <= set(document.links)
    assert any(anchor.startswith("log-") for anchor in document.links)
    assert "obs-1" not in parse_download(without_sample).ids
