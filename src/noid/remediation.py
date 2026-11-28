"""Pre-authorized remediation for the simulated lab connector."""

from __future__ import annotations

from dataclasses import dataclass
from os import getenv

from sqlalchemy import select
from sqlalchemy.engine import Connection

from . import actions as act
from .connector import SimConnector
from .db import actions, assets, audit, incidents

ACTOR = "noid:auto-remediation"
TTL_SECONDS = 300


@dataclass(frozen=True)
class LabRemediationPolicy:
    device: str
    signature: str
    site: str = "lab"

    @classmethod
    def from_env(cls, site: str = "lab") -> LabRemediationPolicy | None:
        if act.containment_paused() or getenv("NOID_AUTO_REMEDIATE") != "1":
            return None
        return cls(
            site=site,
            device=getenv("NOID_AUTO_REMEDIATE_DEVICE", "").strip(),
            signature=getenv("NOID_AUTO_REMEDIATE_SIGNATURE", "").strip(),
        )

    def evaluate(self, conn: Connection, incident_id: int, observation, *, defer_execution=False) -> dict:
        incident = conn.execute(select(incidents).where(
            incidents.c.id == incident_id,
        )).one()

        def skip(reason: str) -> dict:
            audit(conn, ACTOR, "auto_remediation_skipped", "incident", incident_id, reason)
            return {"status": "skipped", "reason": reason}

        if not self.device or not self.signature:
            return skip("lab policy incomplete")
        if observation.site != self.site or observation.signature != self.signature:
            return skip("alert outside lab policy")
        if incident.needs_review or incident.asset_id is None:
            return skip("identity requires review")
        if (incident.src_ip, incident.segment) != (observation.src_ip, observation.segment):
            return skip("incident target differs from current alert")
        asset = conn.execute(select(assets).where(assets.c.id == incident.asset_id)).one()
        if asset.protected:
            conn.execute(incidents.update().where(
                incidents.c.id == incident_id,
            ).values(needs_review=True, review_reason="protected device"))
            return skip("protected device requires review")
        if asset.name != self.device:
            return skip("device outside lab policy")

        try:
            approval_id = act.approve(
                conn, incident_id, ACTOR, TTL_SECONDS,
                idempotency_key=f"auto-remediation-{incident_id}",
            )
        except act.PolicyError as exc:
            return skip(str(exc))

        action_id = conn.execute(select(actions.c.id).where(
            actions.c.approval_id == approval_id,
        )).scalar_one()
        if not defer_execution:
            act.execute_contain(conn, action_id, SimConnector(conn))
        status = conn.execute(select(actions.c.status).where(
            actions.c.id == action_id,
        )).scalar_one()
        audit(conn, ACTOR, "auto_remediation_evaluated", "incident", incident_id,
              f"action={action_id} status={status}")
        return {"status": status, "action_id": action_id}
