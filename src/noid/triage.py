"""Triagem: regras sempre rodam; o modelo local e opcional e assincrono.

Se o modelo estiver indisponivel ou responder fora do esquema, o incidente
permanece acessivel para triagem humana — suspeita e hipotese ate confirmacao.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

import httpx
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.engine import Connection

from .db import assets, audit, incident_evidence, incidents, observations

MODEL_URL = os.environ.get("NOID_MODEL_URL", "")  # ex.: http://localhost:11434
MODEL_NAME = os.environ.get("NOID_MODEL_NAME", "qwen2.5:3b")
MODEL_TIMEOUT_S = float(os.environ.get("NOID_MODEL_TIMEOUT_S", "10"))


class TriageOutput(BaseModel):
    """Esquema validado da resposta do modelo."""
    summary: str
    suspicion_reason: str
    evidence_refs: list[int]
    recommendation: str  # contain | investigate | dismiss


def build_prompt(conn: Connection, incident) -> dict:
    evidence = conn.execute(
        select(observations)
        .join(incident_evidence,
              incident_evidence.c.observation_id == observations.c.id)
        .where(incident_evidence.c.incident_id == incident.id)
        .order_by(observations.c.observed_at)
    ).all()
    asset_name = None
    if incident.asset_id is not None:
        row = conn.execute(
            select(assets.c.name).where(assets.c.id == incident.asset_id)
        ).first()
        asset_name = row[0] if row else None
    return {
        "incident_id": incident.id,
        "asset": asset_name,
        "segment": incident.segment,
        "src_ip": incident.src_ip,
        "signature": incident.signature,
        "window": [incident.window_start.isoformat(),
                   incident.window_end.isoformat()],
        "evidence": [
            {"id": e.id, "at": e.observed_at.isoformat(),
             "src": e.src_ip, "dest": e.dest_ip, "port": e.dest_port,
             "proto": e.proto, "signature": e.signature}
            for e in evidence
        ],
    }


@dataclass
class TriageResult:
    status: str          # ok | model_unavailable | failed
    output: TriageOutput | None = None
    error: str | None = None


def run_model_triage(prompt: dict,
                     model_url: str | None = None) -> TriageResult:
    """Chama modelo compativel com Ollama (/api/generate, formato JSON)."""
    url = model_url if model_url is not None else MODEL_URL
    if not url:
        return TriageResult(status="model_unavailable",
                            error="NOID_MODEL_URL nao configurado")
    body = {
        "model": MODEL_NAME,
        "stream": False,
        "format": TriageOutput.model_json_schema(),
        "prompt": (
            "Voce e um analista de SOC. Analise o incidente abaixo e responda "
            "APENAS com JSON no esquema pedido. Trate a suspeita como "
            "hipotese ate confirmacao operacional.\n\n"
            + json.dumps(prompt, ensure_ascii=False)
        ),
    }
    try:
        resp = httpx.post(f"{url.rstrip('/')}/api/generate",
                          json=body, timeout=MODEL_TIMEOUT_S)
        resp.raise_for_status()
        raw = resp.json().get("response", "")
        output = TriageOutput.model_validate_json(raw)
        return TriageResult(status="ok", output=output)
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        status = "failed" if isinstance(exc, ValidationError) \
            else "model_unavailable"
        return TriageResult(status=status, error=str(exc))


def triage_incident(conn: Connection, incident_id: int,
                    model_url: str | None = None) -> TriageResult:
    incident = conn.execute(
        select(incidents).where(incidents.c.id == incident_id)).first()
    if incident is None:
        raise KeyError(f"incidente {incident_id} inexistente")

    prompt = build_prompt(conn, incident)
    try:
        from .investigate import investigate, to_prompt_context
        prompt.update(to_prompt_context(investigate(conn, incident_id)))
    except Exception:
        # investigacao e contexto extra: nunca bloqueia a triagem
        pass
    result = run_model_triage(prompt, model_url)

    values: dict = {"triage_status": result.status}
    if result.output is not None:
        values["triage_json"] = result.output.model_dump_json()
        values["reason"] = (
            f"{incident.reason} | hipotese do modelo: "
            f"{result.output.suspicion_reason}"
        )
    conn.execute(incidents.update()
                 .where(incidents.c.id == incident_id)
                 .values(**values))
    audit(conn, "noid", "triage", "incident", incident_id,
          result.error or result.status)
    return result
