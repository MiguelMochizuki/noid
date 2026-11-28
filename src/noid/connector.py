"""Conector simulado ("sim") — mantem o estado das regras no proprio banco.

O estado e consultavel (tabela connector_state, `noid simctl state`, painel).
Nao atua sobre trafego real: a comprovacao do efeito fica para o laboratorio.

Knobs de caos (tabela sim_control, `noid simctl chaos <k> <v>`):
  latency_ms            atrasa cada chamada ao conector
  timeout_next          proximas N chamadas levantam Timeout SEM aplicar
  timeout_after_write   proximas N chamadas aplicam e depois levantam Timeout
  fail_next             proximas N chamadas levantam ConnectorError
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime

from sqlalchemy import delete, select, update
from sqlalchemy.engine import Connection

from .db import connector_state, sim_control, utcnow


class ConnectorError(Exception):
    pass


class ConnectorTimeout(ConnectorError):
    """Chamada excedeu o prazo — o estado pode ou nao ter sido aplicado."""


class SimConnector:
    """Implementa apply/remove/query sobre a tabela connector_state."""

    def __init__(self, conn: Connection, timeout_s: float = 5.0):
        self.conn = conn
        self.timeout_s = timeout_s

    # -- knobs ------------------------------------------------------------
    def _knob(self, key: str) -> int:
        row = self.conn.execute(
            select(sim_control.c.value).where(sim_control.c.key == key)
        ).first()
        return int(row[0]) if row else 0

    def _consume(self, key: str) -> bool:
        n = self._knob(key)
        if n <= 0:
            return False
        self.conn.execute(
            update(sim_control).where(sim_control.c.key == key)
            .values(value=str(n - 1)))
        return True

    def _before_call(self, op: str) -> None:
        latency = self._knob("latency_ms")
        if latency:
            time.sleep(latency / 1000.0)
        if self._consume("fail_next"):
            raise ConnectorError(f"sim: falha injetada em {op}")
        if self._consume("timeout_next"):
            raise ConnectorTimeout(f"sim: timeout injetado em {op} "
                                   "(estado nao aplicado)")

    def _after_write(self, op: str) -> None:
        if self._consume("timeout_after_write"):
            raise ConnectorTimeout(f"sim: timeout injetado em {op} "
                                   "(estado ja aplicado)")

    # -- interface de conector ---------------------------------------------
    def apply(self, ip: str, segment: str, action: str, applied_by: str,
              valid_until: datetime | None, note: str = "") -> str:
        """Aplica restricao; retorna rule_id. Idempotente por ip+segment."""
        self._before_call("apply")
        existing = self.conn.execute(
            select(connector_state.c.rule_id).where(
                connector_state.c.ip == ip,
                connector_state.c.segment == segment,
                connector_state.c.action == action)
        ).first()
        if existing:
            rule_id = existing[0]
        else:
            rule_id = f"sim-{uuid.uuid4().hex[:12]}"
            self.conn.execute(connector_state.insert().values(
                rule_id=rule_id, segment=segment, ip=ip, action=action,
                applied_at=utcnow(), applied_by=applied_by,
                valid_until=valid_until, note=note))
        self._after_write("apply")
        return rule_id

    def remove(self, rule_id: str) -> None:
        self._before_call("remove")
        self.conn.execute(
            delete(connector_state)
            .where(connector_state.c.rule_id == rule_id))
        self._after_write("remove")

    def query(self, ip: str, segment: str) -> list[dict]:
        """Leitura do estado simulado — como consultar o controle real."""
        rows = self.conn.execute(
            select(connector_state).where(
                connector_state.c.ip == ip,
                connector_state.c.segment == segment)
        ).all()
        return [dict(r._mapping) for r in rows]

    def all_state(self) -> list[dict]:
        rows = self.conn.execute(select(connector_state)).all()
        return [dict(r._mapping) for r in rows]

    def reset(self) -> None:
        self.conn.execute(delete(connector_state))


def set_knob(conn: Connection, key: str, value: int | str) -> None:
    conn.execute(sim_control.delete().where(sim_control.c.key == key))
    conn.execute(sim_control.insert().values(key=key, value=str(value)))


def get_knobs(conn: Connection) -> dict[str, str]:
    rows = conn.execute(select(sim_control)).all()
    return {r.key: r.value for r in rows}


def connector_factory(*, authenticated: bool):
    """Select a connector once per service startup."""
    from os import getenv

    mode = getenv("NOID_CONNECTOR", "sim")
    if mode == "sim":
        return mode, SimConnector
    if mode != "nftables" or not authenticated:
        raise ValueError("nftables requires NOID_CONNECTOR=nftables and authenticated API")
    from .nft_connector import NftConnector

    native = NftConnector(getenv("NOID_NFT_SEGMENT", ""), int(getenv("NOID_NFT_PORT", "8080")))
    native.all_state()

    def factory(_conn):
        return native

    return mode, factory
