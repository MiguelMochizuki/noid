"""Ablacao: linha de base de regras vs. saida do modelo."""

import json

import pytest
from sqlalchemy import select

import noid.ablate as ablate
from noid.db import assets, incidents, session
from noid.triage import TriageOutput, TriageResult


def _incident(conn, **where):
    q = select(incidents)
    for col, val in where.items():
        q = q.where(getattr(incidents.c, col) == val)
    return conn.execute(q).first()


def test_rules_baseline_never_contains_review_or_protected(replayed):
    with session(replayed) as conn:
        rows = conn.execute(select(incidents)).all()
        assert rows
        for inc in rows:
            rec = ablate.rules_recommendation(conn, inc)
            if inc.needs_review:
                assert rec == "investigate"
        # ativo protegido (plc-01) nao pode virar contencao por regra
        protected_inc = conn.execute(
            select(incidents).join(
                assets, incidents.c.asset_id == assets.c.id)
            .where(assets.c.protected.is_(True))).first()
        assert protected_inc is not None
        assert ablate.rules_recommendation(conn, protected_inc) == "investigate"


def test_ablation_without_model_reports_unavailable(replayed):
    with session(replayed) as conn:
        rows = ablate.run_ablation(conn, model_url="")
        assert rows
        assert all(r.model_status == "model_unavailable" for r in rows)
        assert all(r.model_recommendation is None for r in rows)
        summary = ablate.summarize(rows)
        assert summary["model_ok"] == 0
        assert summary["incidents"] == len(rows)


def test_ablation_scores_model_output(replayed, monkeypatch):
    with session(replayed) as conn:
        target = conn.execute(
            select(incidents.c.id)
            .where(incidents.c.needs_review.is_(False))
            .order_by(incidents.c.id)).first()[0]
        total = ablate.evidence_ids(conn, target)
        assert total
        good_ref = sorted(total)[0]
        bad_ref = max(total) + 1000

        def fake_triage(conn_, incident_id, model_url=None):
            return TriageResult(
                status="ok",
                output=TriageOutput(
                    summary="s",
                    suspicion_reason="r",
                    evidence_refs=[good_ref, bad_ref],
                    recommendation="contain"))

        monkeypatch.setattr(ablate, "triage_incident", fake_triage)
        row = ablate.compare_incident(conn, target, model_url="http://x")
        assert row.model_status == "ok"
        assert row.evidence_cited == 1
        assert row.evidence_invalid == 1
        assert row.evidence_total == len(total)
        assert row.coverage == pytest.approx(1 / len(total))
        assert row.precision == pytest.approx(0.5)
        assert row.agree == (row.model_recommendation == row.baseline)


def test_report_markdown_renders(replayed):
    with session(replayed) as conn:
        rows = ablate.run_ablation(conn, model_url="")
        md = ablate.report_markdown(rows, ablate.summarize(rows))
        assert "# Ablacao da IA" in md
        assert "indisponivel: 8" in md
        assert f"#{rows[0].incident_id}" in md
