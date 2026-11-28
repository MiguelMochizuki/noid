"""Ciclo da acao: aprovacao, revalidacao de identidade, timeout com
consulta de estado, ativo protegido, uma acao por alvo, expiracao."""

import pytest
from sqlalchemy import func, select, update

from noid import actions as act
from noid.connector import SimConnector, set_knob
from noid.db import (
    action_events,
    actions,
    approvals,
    assets,
    bindings,
    connector_state,
    incidents,
    session,
    utcnow,
)


def _incident_id(conn, src_ip, segment="iot-cam"):
    return conn.execute(
        select(incidents.c.id).where(
            incidents.c.src_ip == src_ip,
            incidents.c.segment == segment)).scalar_one()


def _action_for_approval(conn, approval_id):
    return conn.execute(
        select(actions).where(actions.c.approval_id == approval_id)
    ).first()


def test_happy_path_approve_apply_verify_revert(replayed):
    with session(replayed) as conn:
        sim = SimConnector(conn)
        iid = _incident_id(conn, "10.20.30.41")

        approval_id = act.approve(conn, iid, "ana", 1800, "k-1")
        action = _action_for_approval(conn, approval_id)
        assert action.status == "pending"
        assert action.expires_at is not None

        out = act.execute_contain(conn, action.id, sim)
        assert out.ok and out.status == "verified"

        state = sim.query("10.20.30.41", "iot-cam")
        assert len(state) == 1 and state[0]["action"] == "contain"

        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.status == "contained"

        events = conn.execute(
            select(action_events.c.event)
            .where(action_events.c.action_id == action.id)).all()
        names = [e[0] for e in events]
        assert names == ["registered", "applied", "verified"]

        out = act.revert(conn, iid, "ana", sim)
        assert out.ok and out.status == "reverted"
        assert sim.query("10.20.30.41", "iot-cam") == []
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.status == "open"


def test_approval_is_idempotent(replayed):
    with session(replayed) as conn:
        iid = _incident_id(conn, "10.20.30.41")
        a1 = act.approve(conn, iid, "ana", 1800, "mesma-chave")
        a2 = act.approve(conn, iid, "ana", 1800, "mesma-chave")
        assert a1 == a2
        n = conn.execute(select(func.count()).select_from(actions)
                         .where(actions.c.approval_id == a1)).scalar()
        assert n == 1


def test_protected_asset_cannot_be_approved(replayed):
    with session(replayed) as conn:
        iid = _incident_id(conn, "172.16.0.10", "ot-line")
        with pytest.raises(act.PolicyError, match="protegido"):
            act.approve(conn, iid, "ana", 1800, "k-plc")


def test_incident_in_review_cannot_be_approved(replayed):
    with session(replayed) as conn:
        iid = _incident_id(conn, "10.20.30.55")  # identidade ambigua
        with pytest.raises(act.PolicyError, match="revisao"):
            act.approve(conn, iid, "ana", 1800, "k-amb")


def test_timeout_then_state_query_recovers_applied(replayed):
    """Timeout DEPOIS de escrever: a consulta de estado recupera a regra."""
    with session(replayed) as conn:
        sim = SimConnector(conn)
        set_knob(conn, "timeout_after_write", 1)
        iid = _incident_id(conn, "10.20.30.41")
        approval_id = act.approve(conn, iid, "ana", 1800, "k-tw")
        action = _action_for_approval(conn, approval_id)
        out = act.execute_contain(conn, action.id, sim)
        assert out.ok and out.status == "verified"
        assert len(sim.query("10.20.30.41", "iot-cam")) == 1


def test_timeout_then_retry_queries_state_first(replayed):
    """Timeout SEM escrever: fica pendente; retentativa consulta e reaplica."""
    with session(replayed) as conn:
        sim = SimConnector(conn)
        set_knob(conn, "timeout_next", 1)
        iid = _incident_id(conn, "10.20.30.41")
        approval_id = act.approve(conn, iid, "ana", 1800, "k-to")
        action = _action_for_approval(conn, approval_id)

        out = act.execute_contain(conn, action.id, sim)
        assert not out.ok and out.status == "pending"
        assert sim.query("10.20.30.41", "iot-cam") == []

        out = act.execute_contain(conn, action.id, sim)
        assert out.ok and out.status == "verified"
        assert len(sim.query("10.20.30.41", "iot-cam")) == 1


def test_repeated_timeouts_end_indeterminate(replayed):
    with session(replayed) as conn:
        sim = SimConnector(conn)
        set_knob(conn, "timeout_next", act.MAX_ATTEMPTS)
        iid = _incident_id(conn, "10.20.30.41")
        approval_id = act.approve(conn, iid, "ana", 1800, "k-ix")
        action = _action_for_approval(conn, approval_id)
        for _ in range(act.MAX_ATTEMPTS):
            out = act.execute_contain(conn, action.id, sim)
        assert out.status == "indeterminate"
        assert sim.query("10.20.30.41", "iot-cam") == []


def test_identity_change_blocks_execution(replayed):
    """Vinculo IP->ativo muda entre aprovacao e execucao -> bloqueia e
    manda o incidente para revisao (nao bloqueia o novo ocupante)."""
    with session(replayed) as conn:
        sim = SimConnector(conn)
        iid = _incident_id(conn, "10.20.30.41")
        approval_id = act.approve(conn, iid, "ana", 1800, "k-id")
        action = _action_for_approval(conn, approval_id)

        # IP realocado para cam-02 antes da execucao.
        cam01 = conn.execute(
            select(assets.c.id).where(assets.c.name == "cam-01")
        ).scalar_one()
        cam02 = conn.execute(
            select(assets.c.id).where(assets.c.name == "cam-02")
        ).scalar_one()
        now = utcnow()
        conn.execute(update(bindings)
                     .where(bindings.c.asset_id == cam01,
                            bindings.c.ip == "10.20.30.41")
                     .values(valid_to=now))
        conn.execute(bindings.insert().values(
            asset_id=cam02, segment="iot-cam", ip="10.20.30.41",
            valid_from=now, source="dhcp", confidence=60))

        out = act.execute_contain(conn, action.id, sim)
        assert not out.ok and out.status == "blocked"
        assert sim.query("10.20.30.41", "iot-cam") == []
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.needs_review is True


def test_one_action_per_target(replayed):
    """Duas aprovacoes no mesmo alvo: a segunda nao executa."""
    with session(replayed) as conn:
        sim = SimConnector(conn)
        iid = _incident_id(conn, "10.20.30.41")
        a1 = act.approve(conn, iid, "ana", 1800, "k-a")
        a2 = act.approve(conn, iid, "ana", 1800, "k-b")
        act1 = _action_for_approval(conn, a1)
        act2 = _action_for_approval(conn, a2)
        assert act.execute_contain(conn, act1.id, sim).ok
        out = act.execute_contain(conn, act2.id, sim)
        assert not out.ok and out.status == "blocked"
        assert len(sim.query("10.20.30.41", "iot-cam")) == 1


def test_expired_containment_auto_reverts_on_reconcile(replayed, monkeypatch):
    with session(replayed) as conn:
        sim = SimConnector(conn)
        iid = _incident_id(conn, "10.20.30.41")
        approval_id = act.approve(conn, iid, "ana", 60, "k-exp")
        action = _action_for_approval(conn, approval_id)
        assert act.execute_contain(conn, action.id, sim).ok

        from datetime import timedelta

        monkeypatch.setattr(act, "utcnow", lambda: action.expires_at + timedelta(seconds=1))
        report = act.reconcile(conn, sim)
        assert report["expired_reverted"] == 1
        assert sim.query("10.20.30.41", "iot-cam") == []
        inc = conn.execute(
            select(incidents).where(incidents.c.id == iid)).first()
        assert inc.status == "open"
        contain = conn.execute(
            select(actions).where(actions.c.id == action.id)).first()
        assert contain.status == "reverted"


def test_failed_removal_allows_another_reversal(replayed):
    with session(replayed) as conn:
        sim = SimConnector(conn)
        incident_id = _incident_id(conn, "10.20.30.41")
        approval_id = act.approve(conn, incident_id, "ana", 60, "revert-retry")
        action = _action_for_approval(conn, approval_id)
        assert act.execute_contain(conn, action.id, sim).ok

        set_knob(conn, "timeout_next", 1)
        assert act.revert(conn, incident_id, "ana", sim).status == "indeterminate"
        assert sim.query("10.20.30.41", "iot-cam")
        assert act.revert(conn, incident_id, "ana", sim).status == "reverted"
        assert not sim.query("10.20.30.41", "iot-cam")
