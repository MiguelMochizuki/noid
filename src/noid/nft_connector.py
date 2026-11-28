"""Local IPv4 nftables adapter for a dedicated inbound lab service."""

from __future__ import annotations

import json
import re
import subprocess
from datetime import datetime, timedelta
from ipaddress import IPv4Address

from .connector import ConnectorError, ConnectorTimeout
from .db import utcnow

TABLE = "noid_lab"
SET = "blocked_v4"
CHAIN = "ingress"
OWNER = re.compile(r"noid:action-([1-9][0-9]{0,18})")
RULE_ID = re.compile(r"nft-v4-([0-9.]+)-([1-9][0-9]{0,18})")


class NftConnector:
    """Manage only owned members of a pre-provisioned IPv4 timeout set."""

    def __init__(self, segment: str, port: int):
        if not segment or len(segment) > 60 or not 1 <= port <= 65535:
            raise ValueError("nftables requires a segment and a valid TCP port")
        self.segment = segment
        self.port = port

    @staticmethod
    def _run(*args: str) -> str:
        try:
            result = subprocess.run(
                ["nft", *args], check=True, capture_output=True, text=True, timeout=2,
            )
        except subprocess.TimeoutExpired as exc:
            raise ConnectorTimeout("nftables operation timed out") from exc
        except subprocess.CalledProcessError as exc:
            raise ConnectorError(f"nftables rejected operation: {exc.stderr.strip()[:250]}") from exc
        except OSError as exc:
            raise ConnectorError("Could not start local nftables") from exc
        return result.stdout

    def _target(self, ip: str, segment: str) -> str:
        if segment != self.segment:
            raise ConnectorError("Target is outside the configured nftables segment")
        try:
            address = IPv4Address(ip)
        except ValueError as exc:
            raise ConnectorError("nftables connector requires an IPv4 address") from exc
        if address.is_unspecified or address.is_multicast or address.is_reserved:
            raise ConnectorError("nftables connector requires a unicast target")
        return str(address)

    def all_state(self) -> list[dict]:
        try:
            objects = json.loads(self._run("-j", "list", "table", "inet", TABLE))["nftables"]
            chain, = [row["chain"] for row in objects if "chain" in row]
            rule, = [row["rule"] for row in objects if "rule" in row]
            blocked, = [row["set"] for row in objects if row.get("set", {}).get("name") == SET]
            required_rule = [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                           "right": f"@{SET}"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                           "right": self.port}},
                {"reject": {"type": "tcp reset"}},
            ]
            if (
                (chain["name"], chain["type"], chain["hook"], chain["policy"])
                != (CHAIN, "filter", "input", "accept")
                or rule["chain"] != CHAIN
                or rule["expr"] != required_rule
                or blocked["type"] != "ipv4_addr"
                or blocked["flags"] != ["timeout"]
            ):
                raise ValueError("unexpected nftables configuration")

            rows = []
            now = utcnow()
            for item in blocked.get("elem", []):
                entry = item["elem"]
                owner = OWNER.fullmatch(entry["comment"])
                if owner is None:
                    raise ValueError("unmanaged element in dedicated nftables set")
                ip = self._target(entry["val"], self.segment)
                remaining = entry["expires"]
                if not isinstance(remaining, (float, int)) or remaining < 0:
                    raise ValueError("invalid nftables expiration")
                rows.append({
                    "rule_id": f"nft-v4-{ip}-{owner[1]}",
                    "ip": ip, "segment": self.segment, "action": "contain",
                    "applied_by": owner[0], "valid_until": now + timedelta(seconds=remaining),
                })
            return rows
        except (KeyError, OverflowError, TypeError, ValueError) as exc:
            raise ConnectorError("Unexpected state in dedicated Noid nftables table") from exc

    def query(self, ip: str, segment: str) -> list[dict]:
        target = self._target(ip, segment)
        return [row for row in self.all_state() if row["ip"] == target]

    def owned_rule_id(self, ip: str, segment: str, action_id: int) -> str | None:
        try:
            target = self._target(ip, segment)
        except ConnectorError:
            # An out-of-scope target could never have been installed here.
            return None
        rule_id = f"nft-v4-{target}-{action_id}"
        return next((row["rule_id"] for row in self.query(target, segment)
                     if row["rule_id"] == rule_id), None)

    def apply(self, ip: str, segment: str, action: str, applied_by: str,
              valid_until: datetime | None, note: str = "") -> str:
        target = self._target(ip, segment)
        owner = OWNER.fullmatch(applied_by)
        if action != "contain" or owner is None or valid_until is None:
            raise ConnectorError("nftables requires an identified, time-limited containment")
        rule_id = f"nft-v4-{target}-{owner[1]}"
        existing = self.query(target, segment)
        remaining = int((valid_until - utcnow()).total_seconds())
        if remaining < 1:
            raise ConnectorError("Containment authorization has expired")

        if existing:
            if existing[0]["rule_id"] != rule_id:
                raise ConnectorError("Target is already contained by a different action")
            return rule_id

        self._run("create", "element", "inet", TABLE, SET, "{", target, "timeout",
                  f"{remaining}s", "comment", f'"{owner[0]}"', "}")
        return rule_id

    def remove(self, rule_id: str) -> None:
        match = RULE_ID.fullmatch(rule_id)
        if match is None:
            raise ConnectorError("Invalid Noid nftables rule ID")
        target = self._target(match[1], self.segment)
        if not any(row["rule_id"] == rule_id for row in self.query(target, self.segment)):
            return
        try:
            self._run("delete", "element", "inet", TABLE, SET, "{", target, "}")
        except ConnectorTimeout:
            raise
        except ConnectorError:
            # The element can expire between the query and deletion.
            if any(row["rule_id"] == rule_id for row in self.query(target, self.segment)):
                raise
