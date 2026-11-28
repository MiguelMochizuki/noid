"""Exercise nft command outcomes without altering the host firewall."""

import subprocess
from datetime import timedelta

import pytest

from noid.connector import ConnectorError, ConnectorTimeout
from noid.db import utcnow
from noid.nft_connector import NftConnector

TARGET = "192.0.2.10"
NEIGHBOR = "192.0.2.11"
SEGMENT = "iot-cam"
OWNER = "noid:action-7"
RULE_ID = f"nft-v4-{TARGET}-7"


def test_apply_duplicate_keeps_same_owner_without_rewriting_element(monkeypatch):
    connector = NftConnector(SEGMENT, 8080)
    elements = []
    commands = []
    monkeypatch.setattr(connector, "all_state", lambda: elements.copy())

    def run(*args):
        commands.append(args)
        elements.append({"ip": TARGET, "rule_id": RULE_ID})
        return ""

    monkeypatch.setattr(connector, "_run", run)
    deadline = utcnow() + timedelta(minutes=5)
    assert connector.apply(TARGET, SEGMENT, "contain", OWNER, deadline) == RULE_ID
    assert connector.apply(TARGET, SEGMENT, "contain", OWNER, deadline) == RULE_ID
    with pytest.raises(ConnectorError):
        connector.apply(TARGET, SEGMENT, "contain", "noid:action-8", deadline)

    command, = commands
    assert command[:6] == ("create", "element", "inet", "noid_lab", "blocked_v4", "{")
    assert command[6] == TARGET
    assert command[-3:] == ("comment", f'"{OWNER}"', "}")


def test_remove_is_idempotent_and_preserves_neighbor_and_foreign_owner(monkeypatch):
    connector = NftConnector(SEGMENT, 8080)
    neighbor = {"ip": NEIGHBOR, "rule_id": f"nft-v4-{NEIGHBOR}-8"}
    elements = [{"ip": TARGET, "rule_id": RULE_ID}, neighbor]
    commands = []
    monkeypatch.setattr(connector, "all_state", lambda: elements.copy())

    def run(*args):
        commands.append(args)
        elements[:] = [element for element in elements if element["ip"] != args[-2]]
        return ""

    monkeypatch.setattr(connector, "_run", run)
    connector.remove(f"nft-v4-{TARGET}-8")
    assert commands == []
    connector.remove(RULE_ID)
    connector.remove(RULE_ID)

    assert commands == [
        ("delete", "element", "inet", "noid_lab", "blocked_v4", "{", TARGET, "}")
    ]
    assert connector.all_state() == [neighbor]


def test_nft_subprocess_timeout_leaves_result_unknown(monkeypatch):
    connector = NftConnector(SEGMENT, 8080)
    monkeypatch.setattr(
        connector, "all_state", lambda: [{"ip": TARGET, "rule_id": RULE_ID}]
    )

    def run(command, **options):
        assert command[:3] == ["nft", "delete", "element"]
        assert options["timeout"] == 2
        assert options["check"] is True
        raise subprocess.TimeoutExpired(command, options["timeout"])

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(ConnectorTimeout):
        connector.remove(RULE_ID)


@pytest.mark.parametrize(("lookup_seconds", "expected_timeout"), [(2, "3s"), (6, None)])
def test_apply_recomputes_ttl_after_lookup(monkeypatch, lookup_seconds, expected_timeout):
    connector = NftConnector(SEGMENT, 8080)
    now = utcnow()
    deadline = now + timedelta(seconds=5)
    commands = []

    def read_state():
        nonlocal now
        now += timedelta(seconds=lookup_seconds)
        return []

    monkeypatch.setattr("noid.nft_connector.utcnow", lambda: now)
    monkeypatch.setattr(connector, "all_state", read_state)
    monkeypatch.setattr(connector, "_run", lambda *args: commands.append(args))
    if expected_timeout is None:
        with pytest.raises(ConnectorError, match="authorization has expired"):
            connector.apply(TARGET, SEGMENT, "contain", OWNER, deadline)
        assert commands == []
    else:
        assert connector.apply(TARGET, SEGMENT, "contain", OWNER, deadline) == RULE_ID
        command, = commands
        assert command[7:9] == ("timeout", expected_timeout)
