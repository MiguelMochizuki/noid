"""Validation of the standalone pilot evidence document."""

from html import escape

from noid.pilot_report import render_pilot_report

from test_noid_e2e import OfflineDossier


def test_pilot_report_links_controls_to_offline_records():
    sample = '<img src="https://example.invalid">'
    rendered = render_pilot_report(
        {
            "observations": [{
                "id": 7, "source": "suricata-eve", "source_event_id": sample,
                "observed_at": "2026-01-01T12:00:00Z",
                "received_at": "2026-01-01T12:00:01Z",
            }],
            "assessment": {"asset_id": 25, "identity_status": "resolved"},
            "gaps": [{"control": "A.5.25", "detail": "Revisão humana pendente."}],
        },
        {
            "approvals": [{"id": 1, "operator": "Ana"}],
            "actions": [{
                "id": 1, "status": "verified", "connector_rule_id": "sim-1",
                "connector_observation": {"status": "recorded", "rules": [{"id": "sim-1"}]},
            }],
            "action_events": [{"id": 10, "action_id": 1, "event": "reverted"}],
            "audit": [{"id": 13, "event": "approved", "actor": "Ana"}],
            "traffic_effect": {"status": "pending", "reason": "Efeito sem comprovação."},
        },
        incident_id=3, site=sample, segment="iot-cam", environment="Simulação",
    )

    title = "Dossiê de evidências do piloto"
    assert title in rendered
    assert all(code in rendered for code in ("A.8.16", "A.5.25", "A.5.26", "A.8.15", "A.5.28"))
    assert escape(sample) in rendered
    assert "suricata-eve" in rendered
    assert "2026-01-01T12:00:01Z" in rendered
    assert "verified" in rendered
    assert "Efeito sem comprovação." in rendered
    assert "validar acesso, retenção e preservação" in rendered

    document = OfflineDossier()
    document.feed(rendered)
    document.close()
    assert {"observacoes", "avaliacao", "resposta", "trilha", "indice"} <= set(document.links)
    assert all(document.ids[target] == 1 for target in document.links)


def test_pilot_report_marks_missing_records():
    rendered = render_pilot_report(
        {"observations": [], "assessment": {}, "gaps": []},
        {
            "approvals": [], "actions": [], "action_events": [], "audit": [],
            "traffic_effect": {"status": "pending", "reason": "Efeito sem comprovação."},
        },
        incident_id=8, site="lab", segment="iot-cam", environment="Simulação",
    )
    assert "nenhum registro disponível nesta exportação" in rendered
    assert "0 registro(s)" in rendered
