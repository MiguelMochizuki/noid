#!/bin/sh
# Observation-mode pilot trial. Everything runs inside an isolated Docker
# network with disposable clients, a disposable HTTP service and a dedicated
# PostgreSQL. The Noid connector is SIMULATED and containment is PAUSED:
# no firewall is touched and no traffic is affected. Tokens are generated at
# runtime, passed only via environment, and never printed or written to disk.
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
context=$(mktemp -d)
prefix="noid-obs-$(basename "$context" | tr '[:upper:]' '[:lower:]')"
network="$prefix-net"
image="$prefix:lab"
server="$prefix-server"
target="$prefix-target"
neighbor="$prefix-neighbor"
postgres="$prefix-db"
pgdata="$prefix-pgdata"

cleanup() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        docker logs "$server" >&2 2>/dev/null || true
        docker exec "$target" cat /tmp/noid-tcp.log >&2 2>/dev/null || true
        docker exec "$neighbor" cat /tmp/noid-tcp.log >&2 2>/dev/null || true
        docker logs "$postgres" >&2 2>/dev/null || true
    fi
    cleanup_failed=0
    if containers=$(docker ps -a --format '{{.Names}}'); then
        for container in "$server" "$target" "$neighbor" "$postgres"; do
            if printf '%s\n' "$containers" | grep -Fxq "$container"; then
                docker rm -fv "$container" >/dev/null || cleanup_failed=1
            fi
        done
    else
        cleanup_failed=1
    fi
    if networks=$(docker network ls --format '{{.Name}}'); then
        if printf '%s\n' "$networks" | grep -Fxq "$network"; then
            docker network rm "$network" >/dev/null || cleanup_failed=1
        fi
    else
        cleanup_failed=1
    fi
    if images=$(docker image ls --format '{{.Repository}}:{{.Tag}}'); then
        if printf '%s\n' "$images" | grep -Fxq "$image"; then
            docker image rm "$image" >/dev/null || cleanup_failed=1
        fi
    else
        cleanup_failed=1
    fi
    if volumes=$(docker volume ls --format '{{.Name}}'); then
        if printf '%s\n' "$volumes" | grep -Fxq "$pgdata"; then
            docker volume rm "$pgdata" >/dev/null || cleanup_failed=1
        fi
    else
        cleanup_failed=1
    fi
    if [ "$cleanup_failed" -ne 0 ]; then
        printf 'Docker cleanup failed for %s\n' "$prefix" >&2
        [ "$status" -ne 0 ] || status=1
    fi
    rm -f "$context/pyproject.toml" "$context/Dockerfile"
    rmdir "$context"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ev() {
    printf 'E%s %s\n' "$1" "$2"
}

code_sha=$(git -C "$repo" rev-parse --short HEAD)
ev 00 "code=$code_sha harness=observation connector=sim pause=1 auto_remediate=0 slack=0"

cp "$repo/pyproject.toml" "$context/"
cat > "$context/Dockerfile" <<'DOCKERFILE'
FROM python:3.13-alpine
COPY pyproject.toml /tmp/pyproject.toml
RUN python -c 'import subprocess, sys, tomllib; project = tomllib.load(open("/tmp/pyproject.toml", "rb"))["project"]; deps = project["dependencies"] + project["optional-dependencies"]["postgres"]; subprocess.run([sys.executable, "-m", "pip", "install", "--no-cache-dir", *deps], check=True)'
DOCKERFILE
docker build -t "$image" "$context" >/dev/null

# Tokens of distinct roles, generated per run. They are only passed through
# docker -e / docker exec -e and are never printed or persisted.
tok_suricata="obs-suricata-$(openssl rand -hex 16)"
tok_dhcp="obs-dhcp-$(openssl rand -hex 16)"
tok_operator="obs-operator-$(openssl rand -hex 16)"
access=$(printf '{"site":"lab","suricata":{"sensor-01":"%s"},"dhcp":{"dhcp-01":"%s"},"operator":{"operator-01":"%s"}}' \
    "$tok_suricata" "$tok_dhcp" "$tok_operator")

docker network create --internal "$network" >/dev/null
docker run -d --name "$postgres" --network "$network" \
  --mount "type=volume,src=$pgdata,dst=/var/lib/postgresql/data" \
  -e POSTGRES_USER=noid -e POSTGRES_PASSWORD=noid-lab-test -e POSTGRES_DB=noid \
  postgres:17-alpine >/dev/null
tries=0
until docker exec "$postgres" pg_isready -h 127.0.0.1 -U noid -d noid >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 40 ] || exit 1
    sleep 0.5
done
db_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$postgres")
test -n "$db_ip"
ev 01 "postgres=up dedicated=1"

docker run -d --name "$server" --network "$network" --cap-drop ALL \
    --mount "type=bind,src=$repo/src,dst=/noid/src,readonly" \
    -e PYTHONPYCACHEPREFIX=/tmp/noid-pycache -e PYTHONDONTWRITEBYTECODE=1 \
    -e PYTHONPATH=/noid/src \
    -e "NOID_DATABASE_URL=postgresql+psycopg://noid:noid-lab-test@$db_ip:5432/noid" \
    -e NOID_CONNECTOR=sim -e NOID_PAUSE_CONTAINMENT=1 \
    -e NOID_AUTO_REMEDIATE=0 -e NOID_SLACK_ENABLED=0 \
    -e "NOID_ACCESS_JSON=$access" \
    "$image" sh -ec '
        mkdir /tmp/www
        printf "noid-ok\n" > /tmp/www/index.html
        python -m http.server 8080 --bind 0.0.0.0 --directory /tmp/www --protocol HTTP/1.1 &
        exec python -c "from noid.cli import main; raise SystemExit(main())" serve --port 8081
    ' >/dev/null
for client in "$target" "$neighbor"; do
    docker run -d --name "$client" --network "$network" --cap-drop ALL "$image" sleep 180 >/dev/null
done

address() {
    docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}
server_ip=$(address "$server")
target_ip=$(address "$target")
neighbor_ip=$(address "$neighbor")
test -n "$server_ip" && test -n "$target_ip" && test -n "$neighbor_ip"

probe() {
    response=$(docker exec "$1" wget -T 2 -qO- "http://$server_ip:8080/" 2>/dev/null) || return 1
    [ "$response" = noid-ok ]
}
ready() {
    attempts=0
    until probe "$1"; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt 20 ] || return 1
        sleep 1
    done
}
ready "$target"
ready "$neighbor"
ev 02 "baseline target=$target_ip neighbor=$neighbor_ip service=$server_ip:8080 both_reachable=1"

# One long-lived socket per client, held open across the whole trial. In
# observation mode nothing may reset or disturb these sockets.
start_tcp_client() {
    docker exec -i "$1" sh -c 'cat > /tmp/noid-tcp.py' <<'PY'
import http.client
import socket
import sys
from pathlib import Path
from time import monotonic, sleep

host = sys.argv[1]
base = Path("/tmp")

def exchange(sock):
    sock.sendall(b"GET / HTTP/1.1\r\nHost: noid-lab\r\nConnection: keep-alive\r\n\r\n")
    with http.client.HTTPResponse(sock) as response:
        response.begin()
        assert response.status == 200 and response.read() == b"noid-ok\n"

def wait_for(phase):
    deadline = monotonic() + 90
    while not (base / f"noid-tcp-{phase}").exists():
        assert monotonic() < deadline, f"timed out waiting for {phase}"
        sleep(0.05)

with socket.create_connection((host, 8080), timeout=2) as sock:
    exchange(sock)
    (base / "noid-tcp-ready").touch()
    wait_for("during")
    exchange(sock)  # the same socket must still work while Noid observes
    (base / "noid-tcp-during-done").touch()
    wait_for("after")
    exchange(sock)
    (base / "noid-tcp-after-done").touch()
PY
    docker exec -d "$1" sh -c 'exec python /tmp/noid-tcp.py "$@" >/tmp/noid-tcp.log 2>&1' sh "$server_ip"
}
wait_tcp_client() {
    attempts=0
    until docker exec "$1" test -f "/tmp/noid-tcp-$2"; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt 40 ] || return 1
        sleep 0.25
    done
}
start_tcp_client "$target"
start_tcp_client "$neighbor"
wait_tcp_client "$target" ready
wait_tcp_client "$neighbor" ready
ev 03 "sockets target+neighbor established first_exchange=ok"

# All API calls run inside the server container: the lab network is internal
# and the host cannot reach the API. Tokens arrive only via environment.
docker exec -i \
    -e "TOK_SURICATA=$tok_suricata" -e "TOK_DHCP=$tok_dhcp" -e "TOK_OPERATOR=$tok_operator" \
    "$server" python - "$target_ip" <<'PY'
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

tokens = {
    "suricata": os.environ["TOK_SURICATA"],
    "dhcp": os.environ["TOK_DHCP"],
    "operator": os.environ["TOK_OPERATOR"],
}
base = "http://127.0.0.1:8081"


def request(path, role=None, data=None, method=None):
    headers = {}
    if role is not None:
        headers["Authorization"] = f"Bearer {tokens[role]}"
    body = None
    if data is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(data).encode()
    try:
        with urlopen(Request(base + path, body, headers, method=method), timeout=3) as r:
            return r.status, json.load(r)
    except HTTPError as exc:
        return exc.code, None


def ev(i, msg):
    print(f"E{i} {msg}", flush=True)


deadline = monotonic() + 20
while True:
    try:
        status, state = request("/api/connector/state", "operator")
        break
    except URLError:
        if monotonic() >= deadline:
            raise
        sleep(0.25)
assert status == 200 and state["simulated"] is True, state
assert state["connector"] == "sim" and state["containment_paused"] is True, state
assert state["state"] == [], state
ev(10, "connector/state simulated=true containment_paused=true state=[]")

now = datetime.now(timezone.utc)
ip = sys.argv[1]
lease_payload = {
    "asset": "cam-obs-01", "mac": "02:00:5e:10:00:51", "segment": "iot-cam",
    "ip": ip, "valid_from": (now - timedelta(seconds=5)).isoformat(),
}
alert = {
    "event_type": "alert", "segment": "iot-cam", "src_ip": ip,
    "dest_ip": "198.51.100.7", "dest_port": 4444, "proto": "TCP",
    "timestamp": now.isoformat(),
    "alert": {"signature": "Observation lab synthetic alert",
              "signature_id": 991051, "severity": 2},
}

status, _ = request("/api/connector/state")
assert status == 401, status
status, _ = request("/api/connector/state", "dhcp")
assert status == 403, status
# Valid payloads with swapped roles must be refused by role, not by
# validation — exactly 403, never a parse-level 422.
status, _ = request("/api/device-observations/dhcp", "suricata", lease_payload)
assert status == 403, status
status, _ = request("/api/events/suricata", "dhcp", alert)
assert status == 403, status
ev(11, "auth no_token=401 cross_role=403 valid_payloads")

status, lease = request("/api/device-observations/dhcp", "dhcp", lease_payload)
assert status == 201 and lease["status"] == "ingested", (status, lease)
status, dup = request("/api/device-observations/dhcp", "dhcp", lease_payload)
assert status == 200 and dup["status"] == "duplicate", (status, dup)
ev(12, "dhcp authenticated=201 duplicate=200")

status, opened = request("/api/events/suricata", "suricata", alert)
assert status == 201 and opened["status"] == "ingested", (status, opened)
event_id = opened["event_id"]
ev(13, f"alert ingested event_id={event_id}")

deadline = monotonic() + 20
while True:
    _, event = request(f"/api/events/{event_id}", "operator")
    assert event["status"] != "failed", event
    if event["status"] == "processed":
        break
    assert monotonic() < deadline, event
    sleep(0.05)
incident_id = event["incident_id"]
assert incident_id is not None, event
ev(14, f"event processed incident_id={incident_id}")

_, detail = request(f"/api/incidents/{incident_id}", "operator")
incident = detail["incident"]
assert incident["status"] == "open", incident
assert incident["needs_review"] is False, incident
assert incident["src_ip"] == ip and incident["segment"] == "iot-cam", incident
assert detail["asset"] is not None and detail["asset"]["name"] == "cam-obs-01", detail["asset"]
assert detail["actions"] == [], detail["actions"]
assert detail["action_events"] == [], detail["action_events"]
assert len(detail["evidence"]) == 1, detail["evidence"]
ev(15, f"correlation asset=cam-obs-01 incident={incident_id} actions=0 evidence=1")

_, audit_rows = request("/api/audit", "operator")
kinds = {row["event"] for row in audit_rows}
assert {"containment_paused", "dhcp_binding_ingested", "incident_opened"} <= kinds, kinds
assert not kinds & {
    "approved", "approval_deduplicated", "incident_contained",
    "auto_remediation_evaluated", "revert_requested",
}, kinds
ev(16, f"audit containment_paused+dhcp_binding_ingested+incident_opened present={len(audit_rows)}rows")

_, state = request("/api/connector/state", "operator")
assert state["simulated"] is True and state["containment_paused"] is True, state
assert state["state"] == [], state
status, _ = request("/api/reconcile", "operator", method="POST")
assert status == 200, status
_, state = request("/api/connector/state", "operator")
assert state["state"] == [], state
_, detail = request(f"/api/incidents/{incident_id}", "operator")
assert detail["actions"] == [] and detail["action_events"] == [], detail
_, audit_rows = request("/api/audit", "operator")
kinds = {row["event"] for row in audit_rows}
assert not kinds & {
    "approved", "approval_deduplicated", "incident_contained",
    "auto_remediation_evaluated", "revert_requested",
}, kinds
ev(17, "reconcile=200 state=[] actions=0 action_events=0 no containment audit events")
PY

probe "$target"
probe "$neighbor"
docker exec "$target" touch /tmp/noid-tcp-during
docker exec "$neighbor" touch /tmp/noid-tcp-during
wait_tcp_client "$target" during-done
wait_tcp_client "$neighbor" during-done
ev 20 "during-observation both clients reused original sockets"

docker exec "$target" touch /tmp/noid-tcp-after
docker exec "$neighbor" touch /tmp/noid-tcp-after
wait_tcp_client "$target" after-done
wait_tcp_client "$neighbor" after-done

# Numbered stability probes at a fixed cadence on both clients.
lost=0
for round in 1 2 3 4 5; do
    probe "$target" || lost=$((lost + 1))
    probe "$neighbor" || lost=$((lost + 1))
    sleep 0.5
done
test "$lost" -eq 0
ev 21 "stability probes=10 lost=0 sockets_unchanged=1"
ev 22 "PASS observation trial: ingestion+correlation proven, zero containment, connectivity stable"
printf '%s\n' 'PASS: observation-mode trial — authenticated ingestion, correlation and audit trail verified; no containment; both clients stable.'
