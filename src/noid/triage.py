"""Triagem: regras sempre rodam; o modelo local e opcional e assincrono.

Sem `NOID_MODEL_URL`, a triagem responde por regras (status `rules_only`), a
partir da investigação read-only. Se o modelo configurado estiver indisponivel
ou responder fora do esquema, o incidente permanece acessivel para triagem
humana — suspeita e hipotese ate confirmacao.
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
    """Monta o contexto do incidente que vai para a triagem.

    Args:
        conn: Conexão aberta.
        incident: Linha de `incidents`.

    Returns:
        Incidente, ativo, janela e evidências em ordem cronológica.
    """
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


def rules_triage(prompt: dict, inv=None) -> "TriageResult":
    """Triagem determinística quando não há modelo configurado.

    Usa a investigação read-only: mesma recomendação e justificativa, sem
    chamada externa. Assim a triagem funciona em qualquer instalação.

    Args:
        prompt: Contexto de `build_prompt`.
        inv: Investigação do incidente; sem ela, a recomendação é `investigate`.

    Returns:
        Resultado com status `rules_only` e saída no mesmo esquema do modelo.
    """
    alvo = prompt.get("asset") or prompt.get("src_ip")
    evidence = [e["id"] for e in prompt.get("evidence", [])]
    recommendation = getattr(inv, "recommendation", None) or "investigate"
    if recommendation not in ("contain", "investigate", "dismiss"):
        recommendation = "investigate"
    output = TriageOutput(
        summary=(f"{prompt.get('signature')} em {alvo} ({prompt.get('segment')}): "
                 f"{len(evidence)} evidencia(s) na janela."),
        suspicion_reason=getattr(inv, "justification", "") or "triagem por regras, sem modelo",
        evidence_refs=evidence,
        recommendation=recommendation,
    )
    return TriageResult(status="rules_only", output=output)


@dataclass
class TriageResult:
    """Desfecho de uma triagem: status, saída validada ou erro."""

    status: str          # ok | model_unavailable | failed
    output: TriageOutput | None = None
    error: str | None = None


def run_model_triage(prompt: dict,
                     model_url: str | None = None) -> TriageResult:
    """Chama um modelo compatível com Ollama (`/api/generate`, formato JSON).

    Args:
        prompt: Contexto de `build_prompt`, com a investigação.
        model_url: Base do Ollama; None usa `NOID_MODEL_URL`.

    Returns:
        `ok` com a saída validada, `model_unavailable` se o modelo não respondeu
        ou `failed` se a resposta saiu do esquema.
    """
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
    """Tria o incidente e grava o resultado nele e na auditoria.

    Com modelo configurado, pede a triagem ao modelo; sem modelo, responde
    por regras. O incidente segue aberto em qualquer desfecho.

    Args:
        conn: Conexão dentro de uma transação.
        incident_id: Incidente a triar.
        model_url: Base do modelo; None usa `NOID_MODEL_URL` e "" força regras.

    Returns:
        O desfecho da triagem.

    Raises:
        KeyError: Se o incidente não existe.
    """
    incident = conn.execute(
        select(incidents).where(incidents.c.id == incident_id)).first()
    if incident is None:
        raise KeyError(f"incidente {incident_id} inexistente")

    prompt = build_prompt(conn, incident)
    inv = None
    try:
        from .investigate import investigate, to_prompt_context
        inv = investigate(conn, incident_id)
        prompt.update(to_prompt_context(inv))
    except Exception:
        # investigacao e contexto extra: nunca bloqueia a triagem
        pass
    url = model_url if model_url is not None else MODEL_URL
    result = run_model_triage(prompt, url) if url else rules_triage(prompt, inv)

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
