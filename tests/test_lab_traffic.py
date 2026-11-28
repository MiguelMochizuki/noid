"""Real loopback traffic with a test-only enforcement point."""

from contextlib import contextmanager
from socket import create_connection
from socketserver import BaseRequestHandler, TCPServer
from threading import Thread
from time import monotonic

from fastapi.testclient import TestClient

from test_secured_worker import ALERT, LEASE, auth, processed_event, secured_app


@contextmanager
def listener(handler):
    with TCPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


def read_response(address, identity):
    with create_connection(address, timeout=2) as sock:
        sock.sendall(identity)
        sock.shutdown(1)
        with sock.makefile("rb") as response:
            return response.read()


def test_simulator_drives_real_loopback_traffic(secured_app):
    target = b"camera"
    neighbor = b"neighbor"

    class Echo(BaseRequestHandler):
        def handle(self):
            with self.request.makefile("rb") as stream:
                self.request.sendall(stream.read())

    with TestClient(secured_app()) as client, listener(Echo) as backend:
        class EnforcementPoint(BaseRequestHandler):
            def handle(self):
                with self.request.makefile("rb") as stream:
                    identity = stream.read()
                rules = client.get("/api/connector/state", headers=auth("operator"))
                rules.raise_for_status()
                confined = any(
                    rule["ip"] == LEASE["ip"] and rule["segment"] == LEASE["segment"]
                    for rule in rules.json()["state"]
                )
                if identity == target and confined:
                    return
                self.request.sendall(read_response(backend, identity))

        with listener(EnforcementPoint) as gate:
            assert read_response(gate, target) == target
            assert read_response(gate, neighbor) == neighbor

            lease = client.post("/api/device-observations/dhcp", json=LEASE,
                                headers=auth("dhcp"))
            assert lease.status_code == 201, lease.text
            start = monotonic()
            alert = client.post("/api/events/suricata", json=ALERT,
                                headers=auth("suricata"))
            assert alert.status_code == 201, alert.text
            event = processed_event(client, f"/api/events/{alert.json()['event_id']}")
            detail = f"/api/incidents/{event['incident_id']}"
            actions = client.get(detail, headers=auth("operator")).json()["actions"]
            assert [action["status"] for action in actions] == ["verified"]
            assert read_response(gate, target) == b""
            blocked_after = monotonic() - start
            assert read_response(gate, neighbor) == neighbor

            start = monotonic()
            reverted = client.post(f"{detail}/revert", headers=auth("operator"))
            assert reverted.status_code == 200, reverted.text
            assert reverted.json()["status"] == "reverted"
            assert read_response(gate, target) == target
            restored_after = monotonic() - start
            assert read_response(gate, neighbor) == neighbor
            print(f"Loopback TCP: contained={blocked_after:.3f}s restored={restored_after:.3f}s")
