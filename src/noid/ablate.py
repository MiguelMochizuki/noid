"""Ablacao da IA: triagem com modelo vs. politica deterministica de regras.

Roda a triagem sobre os incidentes correlacionados duas vezes — uma com o
modelo local (NOID_MODEL_URL) e uma com a linha de base de regras — e
compara recomendacao, cobertura de evidencias citadas, latencia e
concordancia. A metrica de "tempo ate decisao justificada" depende do
operador e nao e medida aqui; o relatorio registra a latencia do modelo.

A linha de base e a politica deterministica que o painel ja aplica sem
o modelo: identidade ambigua ou ativo protegido nunca viram contencao
por regra; prioridade alta recomenda contencao; media e baixa vao para
investigacao humana.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.engine import Connection, Engine

from .correlate import correlate_pending
from .db import assets, incident_evidence, incidents, init_db, make_engine, session
from .ingest import load_dhcp, load_eve, load_inventory
from .triage import triage_incident

RECOMMENDATIONS = ("contain", "investigate", "dismiss")


def rules_recommendation(conn: Connection, incident) -> str:
    """Decisao deterministica sem modelo (linha de base da ablacao)."""
    if incident.needs_review:
        return "investigate"
    protected = False
    if incident.asset_id is not None:
        protected = bool(conn.execute(
            select(assets.c.protected)
            .where(assets.c.id == incident.asset_id)).scalar_one_or_none())
    if protected:
        return "investigate"
    return {"high": "contain", "medium": "investigate",
            "low": "dismiss"}.get(incident.priority, "investigate")


def evidence_ids(conn: Connection, incident_id: int) -> set[int]:
    return {
        row[0] for row in conn.execute(
            select(incident_evidence.c.observation_id)
            .where(incident_evidence.c.incident_id == incident_id))
    }


@dataclass
class IncidentComparison:
    incident_id: int
    priority: str
    needs_review: bool
    baseline: str
    model_status: str
    model_recommendation: str | None = None
    model_latency_ms: float | None = None
    evidence_cited: int = 0
    evidence_total: int = 0
    evidence_invalid: int = 0
    agree: bool | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def coverage(self) -> float | None:
        if self.model_recommendation is None or not self.evidence_total:
            return None
        return self.evidence_cited / self.evidence_total

    @property
    def precision(self) -> float | None:
        if self.model_recommendation is None:
            return None
        cited = self.evidence_cited + self.evidence_invalid
        if not cited:
            return None
        return self.evidence_cited / cited


def compare_incident(conn: Connection, incident_id: int,
                     model_url: str | None = None) -> IncidentComparison:
    """Compara a triagem do modelo com a política de regras para um incidente.

    Sem modelo configurado, a triagem responde por regras; isso não é contado
    como resposta do modelo (fica `model_unavailable`).

    Args:
        conn: Conexão dentro de uma transação.
        incident_id: Incidente a comparar.
        model_url: Base do modelo; None usa `NOID_MODEL_URL`.

    Returns:
        A comparação: recomendação de cada lado, concordância e evidências citadas.
    """
    inc = conn.execute(
        select(incidents).where(incidents.c.id == incident_id)).one()
    total = evidence_ids(conn, incident_id)
    cmp_ = IncidentComparison(
        incident_id=incident_id,
        priority=inc.priority,
        needs_review=bool(inc.needs_review),
        baseline=rules_recommendation(conn, inc),
        model_status="pending",
        evidence_total=len(total),
    )
    start = time.monotonic()
    result = triage_incident(conn, incident_id, model_url=model_url)
    cmp_.model_latency_ms = (time.monotonic() - start) * 1000
    cmp_.model_status = result.status
    if result.status == "rules_only":
        # Sem modelo a triagem responde por regras: nao ha modelo a comparar.
        cmp_.model_status = "model_unavailable"
        cmp_.notes.append("NOID_MODEL_URL nao configurado")
    elif result.output is not None:
        cmp_.model_recommendation = result.output.recommendation
        valid = set(result.output.evidence_refs) & total
        cmp_.evidence_cited = len(valid)
        cmp_.evidence_invalid = len(set(result.output.evidence_refs) - total)
        cmp_.agree = cmp_.model_recommendation == cmp_.baseline
    else:
        cmp_.notes.append(result.error or result.status)
    return cmp_


def run_ablation(conn: Connection, model_url: str | None = None,
                 only_reviewed: bool = False) -> list[IncidentComparison]:
    query = select(incidents.c.id).order_by(incidents.c.id)
    if only_reviewed:
        query = query.where(incidents.c.needs_review.is_(False))
    ids = [row[0] for row in conn.execute(query)]
    return [compare_incident(conn, i, model_url=model_url) for i in ids]


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def summarize(rows: list[IncidentComparison]) -> dict:
    ok = [r for r in rows if r.model_status == "ok"]
    answered = [r for r in rows if r.model_recommendation is not None]
    coverages = [r.coverage for r in answered if r.coverage is not None]
    precisions = [r.precision for r in answered if r.precision is not None]
    latencies = [r.model_latency_ms for r in ok
                 if r.model_latency_ms is not None]
    agreements = [r.agree for r in answered if r.agree is not None]
    return {
        "incidents": len(rows),
        "model_ok": len(ok),
        "model_unavailable": sum(1 for r in rows
                                 if r.model_status == "model_unavailable"),
        "model_failed": sum(1 for r in rows if r.model_status == "failed"),
        "recommendation_distribution": {
            rec: sum(1 for r in answered if r.model_recommendation == rec)
            for rec in RECOMMENDATIONS},
        "baseline_distribution": {
            rec: sum(1 for r in rows if r.baseline == rec)
            for rec in RECOMMENDATIONS},
        "agreement_rate": _mean([1.0 if a else 0.0 for a in agreements]),
        "mean_evidence_coverage": _mean(coverages),
        "mean_evidence_precision": _mean(precisions),
        "mean_model_latency_ms": _mean(latencies),
    }


def report_markdown(rows: list[IncidentComparison], summary: dict) -> str:
    lines = [
        "# Ablacao da IA — triagem com modelo vs. regras",
        "",
        f"- Incidentes avaliados: {summary['incidents']}",
        f"- Modelo respondeu: {summary['model_ok']} "
        f"(indisponivel: {summary['model_unavailable']}, "
        f"falhou: {summary['model_failed']})",
        f"- Concordancia modelo x regras: "
        f"{_pct(summary['agreement_rate'])}",
        f"- Cobertura media de evidencias citadas: "
        f"{_pct(summary['mean_evidence_coverage'])}",
        f"- Precisao media das referencias: "
        f"{_pct(summary['mean_evidence_precision'])}",
        f"- Latencia media do modelo: "
        f"{_ms(summary['mean_model_latency_ms'])}",
        "",
        "| Incidente | Prioridade | Revisao | Regras | Modelo | "
        "Cobertura | Latencia |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| #{r.incident_id} | {r.priority} | "
            f"{'sim' if r.needs_review else 'nao'} | {r.baseline} | "
            f"{r.model_recommendation or r.model_status} | "
            f"{_pct(r.coverage)} | {_ms(r.model_latency_ms)} |")
    lines += [
        "",
        "A latencia medida e a da chamada ao modelo. O tempo ate uma decisao",
        "justificada depende do operador e nao e medido aqui. Quando o modelo",
        "esta indisponivel, a triagem segue pelas regras — ver `triage_status`.",
    ]
    return "\n".join(lines) + "\n"


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value:.0%}"


def _ms(value: float | None) -> str:
    return "—" if value is None else f"{value:.0f} ms"


def load_fixtures(engine: Engine, fixtures_dir: str | Path) -> None:
    """Replica o replay num banco descartavel para a ablacao."""
    fixtures = Path(fixtures_dir)
    with session(engine) as conn:
        load_inventory(conn, fixtures / "inventory.json")
        load_dhcp(conn, fixtures / "dhcp-leases.jsonl")
        load_eve(conn, fixtures / "eve-replay.jsonl")
        correlate_pending(conn)


def ablation_engine(url: str = "sqlite://") -> Engine:
    """Banco isolado: sqlite em arquivo temporario ou NOID_DATABASE_URL."""
    import os
    import tempfile

    if url == "sqlite://":
        fd, path = tempfile.mkstemp(suffix=".db", prefix="noid-ablate-")
        os.close(fd)
        os.unlink(path)
        url = f"sqlite:///{path}"
    engine = make_engine(url)
    init_db(engine)
    return engine
