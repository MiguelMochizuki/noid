"""Project persisted monitoring and assessment records into pilot evidence."""

from datetime import datetime, timezone


def _timestamp(value):
    if not isinstance(value, datetime):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def collection_evidence(payload: dict) -> dict:
    incident = payload["incident"]
    asset = payload["asset"] or {}
    subject = incident.get("subject_key") or ""
    if asset.get("id") is not None and asset["id"] == incident.get("asset_id"):
        identity = "resolved"
    elif subject.startswith("ambiguous:"):
        identity = "ambiguous"
    else:
        identity = "unknown"
    historical_match = identity == "resolved"
    if historical_match and incident.get("needs_review"):
        identity = "pending_review"

    fields = ("id", "source", "source_event_id", "site", "segment", "src_ip", "signature")
    observations = [
        {
            **{field: row.get(field) for field in fields},
            "observed_at": _timestamp(row.get("observed_at")),
            "received_at": _timestamp(row.get("received_at")),
        }
        for row in payload["evidence"]
    ]
    gaps = [
        {
            "control": "A.8.16",
            "detail": "Confirmar a origem do sensor, a cobertura e as interrupções da coleta no segmento.",
        },
        {
            "control": "A.5.25",
            "detail": "Registrar a decisão do operador e sua autoria quando houver avaliação humana.",
        },
    ]
    if not observations:
        gaps.append({"control": "A.8.16", "detail": "Nenhum alerta vinculado ao incidente."})
    required = ("source", "source_event_id", "observed_at", "received_at", "site", "segment")
    for observation in observations:
        missing = [field for field in required if not observation[field]]
        if missing:
            gaps.append({
                "control": "A.8.16",
                "detail": f"Alerta #{observation['id']} sem origem completa: {', '.join(missing)}.",
            })
    if identity != "resolved":
        gaps.append({"control": "A.5.25", "detail": "Identidade do ativo precisa de confirmação."})
    if not incident.get("reason") and not incident.get("review_reason"):
        gaps.append({"control": "A.5.25", "detail": "Motivo da avaliação ausente no registro."})
    return {
        "observations": observations,
        "assessment": {
            "incident_id": incident.get("id"),
            "asset_id": incident.get("asset_id"),
            "asset_name": asset.get("name") if historical_match else None,
            "identity_status": identity,
            "needs_review": incident.get("needs_review"),
            "review_reason": incident.get("review_reason"),
            "reason": incident.get("reason"),
            "rule_version": incident.get("rule_version"),
            "triage_status": incident.get("triage_status"),
            "opened_at": _timestamp(incident.get("opened_at")),
        },
        "gaps": gaps,
    }
