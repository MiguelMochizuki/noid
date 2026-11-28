"""HTTP ingestion for DHCP observations in the single-process lab."""

from __future__ import annotations

import json
from hashlib import sha256
from ipaddress import ip_address
from threading import Lock
from typing import Annotated

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy import select
from sqlalchemy.engine import Engine

from .db import audit, dhcp_receipts, session
from .ingest import insert_dhcp_observation

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Segment = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)]
Mac = Annotated[str, StringConstraints(pattern=r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")]


class DhcpObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset: Name | None = None
    mac: Mac | None = None
    hostname: Name | None = None
    segment: Segment
    ip: str = Field(max_length=45)
    valid_from: AwareDatetime
    valid_to: AwareDatetime | None = None
    valid_until: AwareDatetime | None = None

    @model_validator(mode="after")
    def validate_lease(self) -> DhcpObservation:
        if not self.asset and not self.mac:
            raise ValueError("DHCP observation requires an asset or MAC address")
        if self.valid_to and self.valid_until and self.valid_to != self.valid_until:
            raise ValueError("valid_to and valid_until must match when both are supplied")
        self.valid_to = self.valid_to or self.valid_until
        if self.valid_to and self.valid_to <= self.valid_from:
            raise ValueError("DHCP lease must end after it starts")
        self.ip = str(ip_address(self.ip))
        if self.mac:
            self.mac = self.mac.lower()
        return self


def register_dhcp_routes(app: FastAPI, engine: Engine, ingress_lock: Lock) -> None:
    @app.post(
        "/api/device-observations/dhcp", status_code=201,
        responses={200: {"description": "DHCP observation already ingested"}},
    )
    def ingest_dhcp(lease: DhcpObservation, request: Request):
        actor = getattr(request.state, "actor", None)
        data = lease.model_dump(mode="json", exclude={"valid_until"})
        receipt_id = None
        try:
            with ingress_lock, session(engine) as conn:
                if actor is not None:
                    key = sha256(json.dumps([actor, data], sort_keys=True).encode()).hexdigest()
                    receipt_id = conn.scalar(select(dhcp_receipts.c.id).where(
                        dhcp_receipts.c.key == key,
                    ))
                    if receipt_id is not None:
                        return JSONResponse({"status": "duplicate", "receipt_id": receipt_id},
                                            status_code=200)
                inserted = insert_dhcp_observation(
                    conn, data, from_feed=True,
                )
                if actor is not None:
                    receipt_id = conn.execute(dhcp_receipts.insert().values(
                        key=key,
                    )).inserted_primary_key[0]
                if inserted:
                    audit(conn, actor or "dhcp-feed", "dhcp_binding_ingested", "binding",
                          f"{lease.segment}:{lease.ip}", "DHCP lease observed")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if receipt_id is not None:
            return JSONResponse({"status": "ingested" if inserted else "duplicate",
                                 "receipt_id": receipt_id},
                                status_code=201 if inserted else 200)
        if not inserted:
            return JSONResponse({"status": "duplicate"}, status_code=200)
        return {"status": "ingested"}
