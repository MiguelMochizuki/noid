"""Ciclo da acao: aprovacao, revalidacao de identidade, timeout com
consulta de estado, ativo protegido, uma acao por alvo, expiracao."""

from datetime import timedelta

import pytest
from sqlalchemy import func, select, update

from noid import actions as act
from noid.connector import ConnectorError, SimConnector, set_knob
from noid.db import (
    action_events,
    actions,
    approvals,
    assets,
    audit_log,
    bindings,
    connector_state,
    incidents,
    session,
    utcnow,
)

from noid.nft_connector import NftConnector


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


def test_remove_timeout_with_rule_present_allows_another_reversal(replayed):
    ip, segment = "10.20.30.41", "iot-cam"
    with session(replayed) as conn:
        sim = SimConnector(conn)
        incident_id = _incident_id(conn, ip)
        approval_id = act.approve(conn, incident_id, "ana", 60, "revert-retry")
        action_id = _action_for_approval(conn, approval_id).id
        assert act.execute_contain(conn, action_id, sim).status == "verified"
        original_rule, = sim.query(ip, segment)

        set_knob(conn, "timeout_next", 1)
        first = act.revert(conn, incident_id, "ana", sim)
        assert not first.ok and first.status == "indeterminate"
        assert sim.query(ip, segment) == [original_rule]

    with session(replayed) as conn:
        sim = SimConnector(conn)
        assert conn.scalar(select(actions.c.status).where(actions.c.id == action_id)) == "verified"
        assert conn.scalar(
            select(incidents.c.status).where(incidents.c.id == incident_id)
        ) == "contained"

        second = act.revert(conn, incident_id, "ana", sim)
        assert second.ok and second.status == "reverted"
        assert second.action_id != first.action_id
        assert sim.query(ip, segment) == []

    with session(replayed) as conn:
        rows = conn.execute(
            select(actions.c.kind, actions.c.status, actions.c.reverts_action_id)
            .where(actions.c.incident_id == incident_id)
            .order_by(actions.c.id)
        ).all()
        assert rows == [
            ("contain", "reverted", None),
            ("revert", "indeterminate", action_id),
            ("revert", "reverted", action_id),
        ]
        assert conn.scalar(
            select(incidents.c.status).where(incidents.c.id == incident_id)
        ) == "open"


@pytest.mark.parametrize("recovery", ["operator", "identity_changed", "expired"])
def test_native_rule_survives_verify_rollback_and_can_be_removed(replayed, monkeypatch, recovery):
    ip, segment = "10.20.30.41", "iot-cam"
    native = NftConnector(segment, 8080)
    with session(replayed) as conn:
        incident_id = _incident_id(conn, ip)
        approval_id = act.approve(conn, incident_id, "ana", 1800, "native-recovery")
        action = _action_for_approval(conn, approval_id)

    elements = []
    commands = []
    fail_read = False

    def state():
        nonlocal fail_read
        if fail_read:
            fail_read = False
            raise ConnectorError("temporary failure reading firewall")
        return elements.copy()

    def run(*args):
        nonlocal fail_read
        commands.append(args[0])
        if args[0] == "create":
            elements.append({"ip": ip, "rule_id": f"nft-v4-{ip}-{action.id}"})
            fail_read = True
        else:
            assert args[0] == "delete"
            elements.clear()

    monkeypatch.setattr(native, "all_state", state)
    monkeypatch.setattr(native, "_run", run)
    with pytest.raises(ConnectorError, match="temporary failure"):
        with session(replayed) as conn:
            act.execute_contain(conn, action.id, native)
    assert elements

    with session(replayed) as conn:
        stored = _action_for_approval(conn, approval_id)
        assert stored.status == "pending" and stored.connector_rule_id is None
        if recovery == "operator":
            rid, _ = act.register_revert(conn, incident_id, "ana", native)
        else:
            if recovery == "identity_changed":
                conn.execute(update(bindings).where(bindings.c.ip == ip)
                             .values(valid_to=utcnow()))
            else:
                monkeypatch.setattr(act, "utcnow",
                                    lambda: action.expires_at + timedelta(seconds=1))
            act.reconcile(conn, native)
            assert _action_for_approval(conn, approval_id).status == "blocked"
    if recovery == "operator":
        assert act.resume_native_revert(replayed, rid, native).status == "reverted"
    assert elements == []
    assert commands == ["create", "delete"]


@pytest.mark.parametrize("trigger", ["operator", "expiry"])
def test_native_reversal_recovers_same_intent_after_delete(replayed, monkeypatch, trigger):
    class ProcessInterrupted(BaseException):
        pass

    ip, segment = "10.20.30.41", "iot-cam"
    native = NftConnector(segment, 8080)
    with session(replayed) as conn:
        incident_id = _incident_id(conn, ip)
        approval_id = act.approve(conn, incident_id, "ana", 1800, "delete-crash")
        contain = _action_for_approval(conn, approval_id)
        rule_id = f"nft-v4-{ip}-{contain.id}"
        act._set(conn, contain.id, status="verified", connector_rule_id=rule_id)
        conn.execute(update(incidents).where(incidents.c.id == incident_id)
                     .values(status="contained"))

    elements = [{"ip": ip, "rule_id": rule_id}]
    monkeypatch.setattr(native, "all_state", lambda: elements.copy())

    def delete(*command):
        assert command[0] == "delete"
        with session(replayed) as conn:
            reversal = conn.execute(act.open_native_reversals()).one()
            assert (reversal.status, reversal.attempts) == ("pending", 1)
            assert _action_for_approval(conn, approval_id).status == "reverting"
        elements[:] = [{"ip": ip, "rule_id": f"nft-v4-{ip}-999"}]
        raise ProcessInterrupted()

    monkeypatch.setattr(native, "_run", delete)
    with pytest.raises(ProcessInterrupted):
        if trigger == "expiry":
            monkeypatch.setattr(act, "utcnow", lambda: contain.expires_at + timedelta(seconds=1))
            act.reconcile_engine(replayed, lambda _: native)
        else:
            with session(replayed) as conn:
                rid, _ = act.register_revert(conn, incident_id, "ana", native)
            act.resume_native_revert(replayed, rid, native)

    with session(replayed) as conn:
        original = conn.execute(act.open_native_reversals()).one()
        assert conn.scalar(select(incidents.c.status).where(
            incidents.c.id == incident_id)) == "contained"
        duplicate, _ = act.register_revert(conn, incident_id, "bruno", native)
        assert duplicate == original.id
        assert conn.scalar(select(audit_log.c.actor).where(
            audit_log.c.event == "revert_retry_requested",
            audit_log.c.entity == "action",
            audit_log.c.entity_id == str(original.id),
        )) == "bruno"
        assert conn.scalar(select(audit_log.c.actor).where(
            audit_log.c.event == "revert_requested",
            audit_log.c.entity == "incident",
            audit_log.c.entity_id == str(incident_id),
        )) == ("noid:expiry" if trigger == "expiry" else "ana")

    report = act.reconcile_engine(replayed, lambda _: native)
    assert original.id not in report["still_pending"]
    assert report["expired_reverted"] == (1 if trigger == "expiry" else 0)
    assert act.reconcile_engine(replayed, lambda _: native)["expired_reverted"] == 0
    assert elements == [{"ip": ip, "rule_id": f"nft-v4-{ip}-999"}]
    with session(replayed) as conn:
        reversal = conn.execute(select(actions).where(actions.c.kind == "revert")).one()
        assert (reversal.id, reversal.status, reversal.attempts) == (original.id, "reverted", 1)
        assert _action_for_approval(conn, approval_id).status == "reverted"
        assert conn.scalar(select(incidents.c.status).where(incidents.c.id == incident_id)) == "open"


def test_native_reversal_at_attempt_limit_only_observes(replayed, monkeypatch):
    ip, segment = "10.20.30.41", "iot-cam"
    native = NftConnector(segment, 8080)
    with session(replayed) as conn:
        incident_id = _incident_id(conn, ip)
        approval_id = act.approve(conn, incident_id, "ana", 1800, "reversal-limit")
        contain = _action_for_approval(conn, approval_id)
        rule_id = f"nft-v4-{ip}-{contain.id}"
        act._set(conn, contain.id, status="verified", connector_rule_id=rule_id)
        rid, _ = act.register_revert(conn, incident_id, "ana", native)
    elements = [{"ip": ip, "rule_id": rule_id}]
    monkeypatch.setattr(native, "all_state", lambda: elements.copy())
    removes = []

    def fail_remove(rule):
        removes.append(rule)
        raise ConnectorError("firewall unavailable for removal")

    monkeypatch.setattr(native, "remove", fail_remove)
    for _ in range(act.MAX_ATTEMPTS + 1):
        outcome = act.resume_native_revert(replayed, rid, native)
        assert (outcome.action_id, outcome.status) == (rid, "indeterminate")
    assert removes == [rule_id] * act.MAX_ATTEMPTS
    with session(replayed) as conn:
        reversal = conn.execute(act.open_native_reversals()).one()
        assert (reversal.status, reversal.attempts) == ("indeterminate", act.MAX_ATTEMPTS)
        duplicate, _ = act.register_revert(conn, incident_id, "ana", native)
        assert duplicate == rid
        competing_approval = act.approve(conn, incident_id, "ana", 1800, "competing")
        competing = _action_for_approval(conn, competing_approval)
        assert act.execute_contain(conn, competing.id, native).status == "blocked"

    elements.clear()
    assert act.reconcile_engine(replayed, lambda _: native)["still_pending"] == []
    assert removes == [rule_id] * act.MAX_ATTEMPTS


def test_inbox_credits_an_expiry_reversal_to_the_system(replayed, monkeypatch):
    from fastapi.testclient import TestClient

    from noid.api import create_app

    with session(replayed) as conn:
        sim = SimConnector(conn)
        iid = _incident_id(conn, "10.20.30.41")
        action = _action_for_approval(conn, act.approve(conn, iid, "ana", 60, "k-exp-inbox"))
        assert act.execute_contain(conn, action.id, sim).ok
        monkeypatch.setattr(act, "utcnow", lambda: action.expires_at + timedelta(seconds=1))
        assert act.reconcile(conn, sim)["expired_reverted"] == 1
    with TestClient(create_app(replayed)) as client:
        row = next(r for r in client.get("/api/operations").json()["incidents"] if r["id"] == iid)
    assert (row["action_status"], row["action_actor"]) == ("reverted", "noid:expiry")
