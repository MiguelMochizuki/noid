from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import which
from subprocess import CompletedProcess, run
from threading import Event
from time import monotonic, sleep

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from noid import post_incident_demo

BASE = "/api/demo/post-incident"
HEADERS = {"X-Noid-Demo": "synthetic"}
LIVE = {"source": "live", "category": "unexpected_diagnostics", "score": 0.8}
REPLAY = {"source": "replay", "reason": "classificador indisponível"}
REJECTED = {
    "phase": "rejected",
    "diff": "bad diff",
    "before": "before output",
    "after": "after output",
    "message": "patch rejected",
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("NOID_POST_INCIDENT_DEMO", "1")
    monkeypatch.delenv("NOID_DEMO_REHEARSAL", raising=False)
    app = FastAPI()
    assert post_incident_demo.register_demo(app)
    with TestClient(app) as client:
        yield client


def advance(client, step):
    response = client.post(f"{BASE}/{step}", headers=HEADERS)
    assert response.status_code == 200, response.text
    return response.json()


def wait_for_state(client, predicate):
    deadline = monotonic() + 3
    while monotonic() < deadline:
        state = client.get(BASE).json()
        if predicate(state):
            return state
        sleep(0.01)
    pytest.fail(f"Unexpected demo state: {state}")


def test_jev_runs_in_parallel_and_stays_hidden_on_acceptance(client, monkeypatch):
    jev_started = Event()
    devin_started = Event()
    allow_devin = Event()

    def classify():
        jev_started.set()
        assert devin_started.wait(3)
        return LIVE

    def prepare(*args):
        devin_started.set()
        assert jev_started.wait(3)
        assert allow_devin.wait(3)
        return {"phase": "ready"}

    monkeypatch.setattr(post_incident_demo, "classify_gateway", classify)
    monkeypatch.setattr(post_incident_demo, "prepare_correction", prepare)
    assert advance(client, "replay")["phase"] == "contained"
    assert not jev_started.is_set()

    try:
        assert advance(client, "devin")["phase"] == "running"
        assert jev_started.wait(3)
        assert devin_started.wait(3)
        running = client.get(BASE).json()
        assert running["phase"] == "running"
        assert "triage" not in running
    finally:
        allow_devin.set()

    accepted = wait_for_state(client, lambda state: state["phase"] == "ready")
    assert "triage" not in accepted


def test_rejection_is_immediate_then_exposes_jev_for_review(client, monkeypatch):
    allow_jev = Event()

    def classify():
        assert allow_jev.wait(3)
        return LIVE

    monkeypatch.setattr(post_incident_demo, "classify_gateway", classify)
    monkeypatch.setattr(post_incident_demo, "prepare_correction", lambda *args: REJECTED)
    advance(client, "replay")
    try:
        advance(client, "devin")
        rejected = wait_for_state(client, lambda state: state["phase"] == "rejected")
        assert rejected["diff"] == REJECTED["diff"]
        assert rejected["before"] == REJECTED["before"]
        assert rejected["after"] == REJECTED["after"]
        assert rejected["triage_pending"] is True
        assert "triage" not in rejected
        assert client.post(f"{BASE}/retry", headers=HEADERS).status_code == 409
    finally:
        allow_jev.set()
    reviewed = wait_for_state(client, lambda state: state.get("triage") == LIVE)
    assert reviewed["phase"] == "rejected"
    assert not reviewed.get("triage_pending")


def test_reset_isolates_late_jev_response_from_next_attempt(client, monkeypatch):
    first_started = Event()
    first_released = Event()
    second_started = Event()
    second_released = Event()
    futures = []

    class TrackedExecutor(ThreadPoolExecutor):
        def submit(self, callback, *args, **kwargs):
            future = super().submit(callback, *args, **kwargs)
            futures.append(future)
            return future

    monkeypatch.setattr(post_incident_demo, "ThreadPoolExecutor", TrackedExecutor)

    def first_classify():
        first_started.set()
        assert first_released.wait(3)
        return LIVE

    def second_classify():
        second_started.set()
        assert second_released.wait(3)
        return REPLAY

    monkeypatch.setattr(post_incident_demo, "classify_gateway", first_classify)
    monkeypatch.setattr(post_incident_demo, "prepare_correction", lambda *args: REJECTED)

    try:
        advance(client, "replay")
        advance(client, "devin")
        assert first_started.wait(3)
        wait_for_state(client, lambda state: state.get("triage_pending"))
        assert advance(client, "reset")["phase"] == "idle"

        monkeypatch.setattr(post_incident_demo, "classify_gateway", second_classify)
        advance(client, "replay")
        advance(client, "devin")
        assert second_started.wait(3)
        wait_for_state(client, lambda state: state.get("triage_pending"))
        first_released.set()
        futures[1].result(timeout=3)
        current = client.get(BASE).json()
        assert current["triage_pending"] is True
        assert "triage" not in current

        second_released.set()
        reviewed = wait_for_state(client, lambda state: state.get("triage") == REPLAY)
        assert reviewed["phase"] == "rejected"
    finally:
        first_released.set()
        second_released.set()


@pytest.mark.parametrize(
    "violation", ["failing-regression", "changed-profile", "changed-test", "duplicate-key"],
)
def test_prepare_correction_rejects_unverified_patch(tmp_path, monkeypatch, violation):
    original_capture = post_incident_demo.capture
    fixture = Path(post_incident_demo.__file__).resolve().parents[2] / "fixtures/gateway-defaults"
    artifact = tmp_path / "candidate.json"

    def capture(command, folder, timeout=10):
        if command[0] != "fake-devin":
            return original_capture(command, folder, timeout)
        config = folder / "gateway.json"
        original = config.read_text()
        revised = original
        if violation != "failing-regression":
            revised = revised.replace("true", "false")
        if violation in {"failing-regression", "changed-profile"}:
            revised = revised.replace('"profile": "factory-default"', '"profile": "wrong-profile"')
        if violation == "duplicate-key":
            revised = revised.replace('"diagnostics_enabled": false,', '"diagnostics_enabled": false, "diagnostics_enabled": false,')
        assert original != revised
        config.write_text(revised)
        if violation == "changed-test":
            (folder / "test_gateway_defaults.py").write_text("")
        return CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(post_incident_demo, "capture", capture)
    result = post_incident_demo.prepare_correction(fixture, "fake-devin", artifact)
    assert result["phase"] == "rejected"
    assert "gateway.json" in result["diff"]
    assert not artifact.exists()
    if violation == "changed-profile":
        assert "OK" in result["after"]


def test_retry_uses_jev_and_repeats_mandatory_acceptance(client, monkeypatch):
    real_capture = post_incident_demo.capture
    prompts = []
    classifications = []

    def classify():
        classifications.append(True)
        return LIVE

    def capture(command, folder, timeout=10):
        if command[0] != "retry-test-devin":
            return real_capture(command, folder, timeout)
        prompts.append(command[-1])
        config = folder / "gateway.json"
        original = config.read_text()
        assert '"diagnostics_enabled": true' in original
        revised = original.replace("true", "false")
        if len(prompts) < 3:
            revised = revised.replace("factory-default", "wrong-profile")
        config.write_text(revised)
        return CompletedProcess(command, 0, "", "")

    monkeypatch.setenv("NOID_DEVIN_BIN", "retry-test-devin")
    monkeypatch.setattr(post_incident_demo, "classify_gateway", classify)
    monkeypatch.setattr(post_incident_demo, "capture", capture)

    assert client.post(f"{BASE}/retry", headers=HEADERS).status_code == 409
    advance(client, "replay")
    advance(client, "devin")
    first = wait_for_state(client, lambda state: state.get("triage") == LIVE)
    assert first["phase"] == "rejected"
    assert "OK" in first["after"]
    assert prompts[0] == post_incident_demo.PROMPT

    retrying = advance(client, "retry")
    assert retrying["phase"] == "running" and retrying["is_retry"]
    second = wait_for_state(client, lambda state: state["phase"] == "rejected")
    assert second["triage"] == LIVE
    assert first["message"] in prompts[1]
    assert "wrong-profile" in prompts[1]
    assert '"category": "unexpected_diagnostics"' in prompts[1]

    advance(client, "retry")
    accepted = wait_for_state(client, lambda state: state["phase"] == "ready")
    assert "triage" not in accepted
    assert "FAILED (failures=1)" in accepted["before"]
    assert "OK" in accepted["after"]
    assert "wrong-profile" not in accepted["diff"]
    assert len(classifications) == 1


def test_panel_refreshes_evidence_when_retry_finishes_before_poll():
    node = which("node")
    if node is None:
        pytest.skip("Node.js required to exercise the panel JavaScript")
    script = post_incident_demo.PAGE.split("<script>", 1)[1].split("</script>", 1)[0]
    script, startup, _ = script.rpartition("\nrefresh();")
    assert startup
    harness = """
const assert = require("node:assert/strict");
function element() {
  return {
    dataset: {}, children: [],
    append(...children) { this.children.push(...children); },
    replaceChildren() { this.children = []; }
  };
}
const elements = new Map();
const document = {
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
  },
  createElement: element
};
"""
    scenario = """
const rejected = {phase: "rejected", diff: "old diff", before: "old before", after: "old after"};
const accepted = {phase: "ready", diff: "new diff", before: "new before", after: "new after"};
render(rejected);
render(accepted);
assert.match(byId("status").textContent, /^Patch aceito/);
const output = () => byId("live").children.slice(1).map(detail => detail.children[1].textContent);
assert.deepEqual(output(), ["new diff", "new before", "new after"]);
const diff = byId("live").children[1];
diff.open = false;
render(accepted);
assert.equal(byId("live").children[1], diff);
assert.equal(diff.open, false);
render({...rejected, diff: "second rejected diff"});
assert.deepEqual(output(), ["second rejected diff", "old before", "old after"]);
"""
    result = run([node], input=harness + script + scenario, text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr
