"""Investigacao agêntica: o Noid monta o proprio dossie antes do modelo.

Em vez de mandar ao LLM apenas os eventos do incidente, o agente executa
um loop de ferramentas read-only sobre o banco — identidade temporal,
historico do ativo, contexto de pares, incidentes relacionados e acoes
anteriores — e produz um dossie estruturado com achados e um plano de
contencao justificado. O modelo local recebe esse dossie como contexto;
sem modelo, o dossie sozinho ja da ao operador uma visao investigada.

Nenhuma ferramenta aqui escreve: toda acao continua exigindo aprovacao
humana (RFC).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from .correlate import resolve_asset
from .db import (
    actions,
    approvals,
    assets,
    bindings,
    incident_evidence,
    incidents,
    observations,
    utcnow,
)

MARGIN = timedelta(hours=2)
MAX_PEER_OBS = 50


@dataclass
class Investigation:
    incident_id: int
    facts: dict = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)
    recommendation: str = "investigate"  # contain | investigate | dismiss
    justification: str = ""
    evidence_refs: list[int] = field(default_factory=list)


def _rows(conn, stmt) -> list[dict]:
    return [dict(r._mapping) for r in conn.execute(stmt)]


def _tool_incident_profile(conn, inc) -> dict:
    out = {
        "id": inc.id, "signature": inc.signature,
        "signature_id": inc.signature_id, "priority": inc.priority,
        "status": inc.status, "needs_review": inc.needs_review,
        "review_reason": inc.review_reason, "reason": inc.reason,
        "window": [inc.window_start.isoformat(), inc.window_end.isoformat()],
        "evidence_count": conn.execute(
            select(func.count()).select_from(incident_evidence).where(
                incident_evidence.c.incident_id == inc.id)).scalar_one(),
    }
    if inc.asset_id is not None:
        a = conn.execute(select(assets).where(
            assets.c.id == inc.asset_id)).first()
        if a is not None:
            out["asset"] = {
                "name": a.name, "type": a.asset_type,
                "criticality": a.criticality, "protected": a.protected,
                "hostname": a.hostname,
            }
    return out


def _tool_identity_history(conn, inc) -> dict:
    """Todos os bindings do IP+segmento que tocam a janela do incidente."""
    lo = inc.window_start - MARGIN
    hi = inc.window_end + MARGIN
    rows = _rows(conn, select(bindings, assets.c.name)
                 .join(assets, bindings.c.asset_id == assets.c.id)
                 .where(bindings.c.ip == inc.src_ip,
                        bindings.c.segment == inc.segment,
                        bindings.c.valid_from <= hi,
                        (bindings.c.valid_to.is_(None)) |
                        (bindings.c.valid_to > lo))
                 .order_by(bindings.c.valid_from))
    out = {"bindings": [
        {"asset": r["name"], "valid_from": r["valid_from"].isoformat(),
         "valid_to": r["valid_to"].isoformat() if r["valid_to"] else None,
         "source": r["source"], "confidence": r["confidence"]}
        for r in rows]}
    names = {r["name"] for r in rows}
    out["distinct_assets"] = sorted(names)
    if len(names) > 1:
        out["conflict"] = ("IP+segmento resolveu para mais de um ativo "
                           "na janela — identidade nao e estavel")
    return out


def _tool_asset_history(conn, inc) -> dict:
    if inc.asset_id is None:
        return {"asset_id": None}
    rows = _rows(conn, select(
        incidents.c.id, incidents.c.signature, incidents.c.priority,
        incidents.c.status, incidents.c.opened_at)
        .where(incidents.c.asset_id == inc.asset_id,
               incidents.c.id != inc.id)
        .order_by(incidents.c.opened_at.desc()).limit(10))
    return {"prior_incidents": rows,
            "prior_count": len(rows)}


def _tool_peer_context(conn, inc) -> dict:
    """Observacoes do mesmo ativo no IP e segmento da janela ±2h."""
    lo = inc.window_start - MARGIN
    hi = inc.window_end + MARGIN
    query = (
        select(
            observations.c.id, observations.c.observed_at,
            observations.c.dest_ip, observations.c.dest_port,
            observations.c.proto, observations.c.signature,
            observations.c.signature_id, observations.c.severity,
        )
        .where(
            observations.c.src_ip == inc.src_ip,
            observations.c.segment == inc.segment,
            observations.c.observed_at >= lo,
            observations.c.observed_at <= hi,
        )
    )
    if inc.asset_id is None:
        # Without a resolved asset, only the incident's own evidence is attributable.
        query = query.where(observations.c.id.in_(
            select(incident_evidence.c.observation_id)
            .where(incident_evidence.c.incident_id == inc.id)
        ))
    rows = _rows(conn, query.order_by(observations.c.observed_at.desc())
                 .limit(MAX_PEER_OBS))
    if inc.asset_id is not None:
        rows = [
            row for row in rows
            if resolve_asset(conn, inc.src_ip, inc.segment, row["observed_at"]).asset_id
            == inc.asset_id
        ]
    sigs = {}
    dests = {}
    for r in rows:
        sigs[r["signature_id"]] = sigs.get(r["signature_id"], 0) + 1
        if r["dest_ip"]:
            dests[r["dest_ip"]] = dests.get(r["dest_ip"], 0) + 1
    top_dests = sorted(dests.items(), key=lambda kv: -kv[1])[:5]
    return {
        "same_actor_observations": len(rows),
        "distinct_signatures": sigs,
        "top_destinations": [{"ip": ip, "flows": n}
                             for ip, n in top_dests],
        "sample": [{"id": r["id"], "at": r["observed_at"].isoformat(),
                    "dest": f'{r["dest_ip"]}:{r["dest_port"]}',
                    "signature": r["signature"]} for r in rows[:10]],
        "evidence_refs": [r["id"] for r in rows[:10]],
    }


def _tool_segment_context(conn, inc) -> dict:
    rows = _rows(conn, select(
        incidents.c.id, incidents.c.src_ip, incidents.c.signature,
        incidents.c.priority, incidents.c.status, incidents.c.asset_id)
        .where(incidents.c.segment == inc.segment,
               incidents.c.id != inc.id,
               incidents.c.status.in_(["open", "contained"]))
        .order_by(incidents.c.opened_at.desc()).limit(10))
    return {"open_incidents_same_segment": rows}


def _tool_action_history(conn, inc) -> dict:
    rows = _rows(conn, select(
        actions.c.id, actions.c.kind, actions.c.status,
        actions.c.created_at, approvals.c.operator, approvals.c.ttl_seconds)
        .join(approvals, actions.c.approval_id == approvals.c.id,
              isouter=True)
        .where(actions.c.incident_id == inc.id)
        .order_by(actions.c.id))
    return {"actions": rows}


TOOLS = {
    "incident_profile": _tool_incident_profile,
    "identity_history": _tool_identity_history,
    "asset_history": _tool_asset_history,
    "peer_context": _tool_peer_context,
    "segment_context": _tool_segment_context,
    "action_history": _tool_action_history,
}


def investigate(conn: Connection, incident_id: int) -> Investigation:
    """Roda o loop de ferramentas e consolida o dossie do incidente."""
    inc = conn.execute(select(incidents).where(
        incidents.c.id == incident_id)).first()
    if inc is None:
        raise KeyError(f"incidente {incident_id} inexistente")

    inv = Investigation(incident_id=incident_id)
    inv.facts["profile"] = _tool_incident_profile(conn, inc)
    inv.facts["identity"] = _tool_identity_history(conn, inc)
    inv.facts["asset"] = _tool_asset_history(conn, inc)
    peer = _tool_peer_context(conn, inc)
    inv.facts["peers"] = peer
    inv.facts["segment"] = _tool_segment_context(conn, inc)
    inv.facts["actions"] = _tool_action_history(conn, inc)
    inv.evidence_refs = peer.get("evidence_refs", [])

    _derive_findings(inv, inc)
    return inv


def _derive_findings(inv: Investigation, inc) -> None:
    """Regras deterministicas sobre o dossie — a 'inteligencia' do agente."""
    f = inv.facts
    profile = f["profile"]

    if profile.get("needs_review"):
        inv.findings.append(
            f"identidade pendente: {profile.get('review_reason')}")
        inv.recommendation = "investigate"
        inv.justification = ("sem identidade estavel nao ha alvo seguro "
                             "para contencao — revisar vinculo IP->ativo")
        return

    asset = profile.get("asset") or {}
    if asset.get("protected"):
        inv.findings.append("ativo protegido: contencao exige aprovacao "
                            "de nivel superior ou tratamento manual")
        inv.recommendation = "investigate"
        inv.justification = "politica bloqueia contencao automatica"
        return

    identity = f["identity"]
    if identity.get("conflict"):
        inv.findings.append(identity["conflict"])
        inv.recommendation = "investigate"
        inv.justification = "identidade ambigua na janela — nao agir"
        return

    priors = f["asset"].get("prior_count", 0)
    if priors:
        inv.findings.append(
            f"ativo tem {priors} incidente(s) anterior(es) — padrao "
            f"recorrente, nao evento isolado")

    peers = f["peers"]
    if peers["same_actor_observations"] > peers["distinct_signatures"].__len__() * 3:
        inv.findings.append(
            f"ator gerou {peers['same_actor_observations']} observacoes "
            f"com {len(peers['distinct_signatures'])} assinaturas — "
            f"atividade intensa e diversificada")

    top = peers.get("top_destinations", [])
    if top:
        inv.findings.append(
            "destinos mais frequentes: " + ", ".join(
                f"{d['ip']}({d['flows']})" for d in top[:3]))

    seg = f["segment"].get("open_incidents_same_segment", [])
    if len(seg) > 1:
        inv.findings.append(
            f"{len(seg)} outros incidentes abertos no segmento — "
            f"possivel evento segment-wide")

    acts = f["actions"].get("actions", [])
    if any(a["status"] in ("applied", "verified") for a in acts):
        inv.findings.append("ja existe contencao ativa neste incidente")
        inv.recommendation = "investigate"
        inv.justification = "verificar estado atual antes de nova acao"
        return

    # heuristica final: prioridade alta + evidencia suficiente => propor contencao
    if profile["priority"] == "high" and profile["evidence_count"] >= 2:
        inv.recommendation = "contain"
        inv.justification = (
            f"prioridade alta com {profile['evidence_count']} evidencias "
            f"e identidade estavel; ativo "
            f"{'protegido' if asset.get('protected') else 'nao protegido'}")
    elif profile["priority"] == "low":
        inv.recommendation = "dismiss"
        inv.justification = "prioridade baixa — monitorar sem acao"
    else:
        inv.recommendation = "investigate"
        inv.justification = "evidencia insuficiente para contencao automatica"


def to_prompt_context(inv: Investigation) -> dict:
    """Recorte do dossie que entra no prompt do modelo."""
    return {
        "investigation": {
            "findings": inv.findings,
            "recommendation": inv.recommendation,
            "justification": inv.justification,
            "profile": inv.facts.get("profile"),
            "identity_conflict": inv.facts.get("identity", {}).get("conflict"),
            "peer_signatures": inv.facts.get("peers", {}).get(
                "distinct_signatures"),
            "top_destinations": inv.facts.get("peers", {}).get(
                "top_destinations"),
            "prior_incidents": inv.facts.get("asset", {}).get("prior_count"),
            "open_same_segment": len(inv.facts.get("segment", {}).get(
                "open_incidents_same_segment", [])),
        }
    }


def render_markdown(inv: Investigation) -> str:
    lines = [
        f"# Investigacao — incidente #{inv.incident_id}",
        "",
        f"**Recomendacao:** `{inv.recommendation}` — {inv.justification}",
        "",
        "## Achados",
    ]
    lines += [f"- {x}" for x in inv.findings] or ["- (nenhum)"]
    lines += ["", "## Perfil", "```json",
              json.dumps(inv.facts.get("profile"), indent=2,
                         default=str, ensure_ascii=False), "```"]
    return "\n".join(lines) + "\n"
