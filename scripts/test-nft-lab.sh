#!/bin/sh
# Native nftables end-to-end test. All firewall changes are sandboxed in Docker.
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
context=$(mktemp -d)
prefix="noid-native-nft-$(basename "$context" | tr '[:upper:]' '[:lower:]')"
network="$prefix-net"
image="$prefix:lab"
server="$prefix-server"
target="$prefix-target"
neighbor="$prefix-neighbor"

cleanup() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        docker logs "$server" >&2 2>/dev/null || true
    fi
    docker rm -f "$server" "$target" "$neighbor" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -f "$context/pyproject.toml" "$context/Dockerfile"
    rmdir "$context"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp "$repo/pyproject.toml" "$context/"
cat > "$context/Dockerfile" <<'DOCKERFILE'
FROM python:3.13-alpine
RUN apk add --no-cache nftables
COPY pyproject.toml /tmp/pyproject.toml
RUN python -c 'import subprocess, sys, tomllib; f = open("/tmp/pyproject.toml", "rb"); subprocess.run([sys.executable, "-m", "pip", "install", "--no-cache-dir", *tomllib.load(f)["project"]["dependencies"]], check=True)'
DOCKERFILE
docker build -t "$image" "$context"

access='{"site":"lab","suricata":{"sensor-01":"test-suricata-token-for-qa"},"dhcp":{"dhcp-01":"test-dhcp-token-for-qa-only"},"operator":{"operator-01":"test-operator-token-for-qa"}}'
docker network create --internal "$network" >/dev/null
docker run -d --name "$server" --network "$network" --cap-drop ALL --cap-add NET_ADMIN \
    --mount "type=bind,src=$repo/src,dst=/noid/src,readonly" \
    -e PYTHONPATH=/noid/src -e NOID_DATABASE_URL=sqlite:////tmp/noid-native.db \
    -e "NOID_TEST_TIMEOUT_FIRST_REMOVE=${NOID_TEST_TIMEOUT_FIRST_REMOVE:-0}" \
    -e NOID_CONNECTOR=nftables -e NOID_NFT_SEGMENT=iot-cam -e NOID_NFT_PORT=8080 \
    -e "NOID_ACCESS_JSON=$access" -e NOID_AUTO_REMEDIATE=1 \
    -e NOID_AUTO_REMEDIATE_DEVICE=cam-01 -e 'NOID_AUTO_REMEDIATE_SIGNATURE=Native Linux lab alert' \
    "$image" sh -ec '
        nft add table inet noid_lab
        nft "add set inet noid_lab blocked_v4 { type ipv4_addr; flags timeout; }"
        nft "add chain inet noid_lab ingress { type filter hook input priority 0; policy accept; }"
        nft "add rule inet noid_lab ingress ip saddr @blocked_v4 tcp dport 8080 reject with tcp reset"
        mkdir /tmp/www
        printf "noid-ok\n" > /tmp/www/index.html
        python -m http.server 8080 --bind 0.0.0.0 --directory /tmp/www &
        if [ "$NOID_TEST_TIMEOUT_FIRST_REMOVE" = 1 ]; then
            export NOID_REAL_NFT=$(command -v nft)
            mkdir /tmp/noid-test-bin
            cat > /tmp/noid-test-bin/nft <<"NFT_WRAPPER"
#!/bin/sh
if [ "$1" = delete ] && [ "$2" = element ] && [ "$3" = inet ] &&
   [ "$4" = noid_lab ] && [ "$5" = blocked_v4 ] &&
   [ ! -e /tmp/noid-first-delete ]; then
    touch /tmp/noid-first-delete
    exec sleep 10
fi
exec "$NOID_REAL_NFT" "$@"
NFT_WRAPPER
            chmod +x /tmp/noid-test-bin/nft
            export PATH="/tmp/noid-test-bin:$PATH"
        fi
        exec python -c "from noid.cli import main; raise SystemExit(main())" serve --port 8081
    ' >/dev/null
for client in "$target" "$neighbor"; do
    docker run -d --name "$client" --network "$network" --cap-drop ALL "$image" sleep 120 >/dev/null
done

address() {
    docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}

server_ip=$(address "$server")
target_ip=$(address "$target")
test -n "$server_ip"
test -n "$target_ip"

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
printf '%s\n' 'Baseline: both clients reached the service.'

# HTTP client runs inside the server container. The host cannot reach the API.
incident=$(docker exec -i "$server" python - "$target_ip" <<'PY'
import json
import sys
from datetime import datetime, timedelta, timezone
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

tokens = {
    "dhcp": "test-dhcp-token-for-qa-only",
    "suricata": "test-suricata-token-for-qa",
    "operator": "test-operator-token-for-qa",
}


def request(path, role, data=None):
    headers = {"Authorization": f"Bearer {tokens[role]}"}
    body = None
    if data is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(data).encode()
    with urlopen(Request("http://127.0.0.1:8081" + path, body, headers), timeout=3) as response:
        return response.status, json.load(response)


deadline = monotonic() + 20
while True:
    try:
        _, before = request("/api/connector/state", "operator")
        break
    except URLError:
        if monotonic() >= deadline:
            raise
        sleep(0.25)
assert before["simulated"] is False and before["state"] == [], before

now = datetime.now(timezone.utc)
ip = sys.argv[1]
status, lease = request("/api/device-observations/dhcp", "dhcp", {
    "asset": "cam-01", "mac": "02:00:5e:10:00:41", "segment": "iot-cam",
    "ip": ip, "valid_from": (now - timedelta(seconds=5)).isoformat(),
})
assert status == 201, lease
alert = {
    "event_type": "alert", "segment": "iot-cam", "src_ip": ip,
    "timestamp": now.isoformat(),
    "alert": {"signature": "Native Linux lab alert", "signature_id": 991041},
}
status, opened = request("/api/events/suricata", "suricata", alert)
assert status == 201, opened
event_id = opened["event_id"]
deadline = monotonic() + 20
while True:
    status, event = request(f"/api/events/{event_id}", "operator")
    assert event["status"] != "failed", event
    if event["status"] == "processed":
        break
    assert monotonic() < deadline, event
    sleep(0.05)
deadline = monotonic() + 20
while True:
    _, detail = request(f"/api/incidents/{event['incident_id']}", "operator")
    actions = detail["actions"]
    assert len(actions) == 1, detail
    if actions[0]["status"] == "verified":
        break
    assert actions[0]["status"] in ("pending", "applied") and monotonic() < deadline, detail
    sleep(0.05)
_, actual = request("/api/connector/state", "operator")
assert actual["simulated"] is False, actual
assert [row["ip"] for row in actual["state"]] == [ip], actual
status, duplicate = request("/api/events/suricata", "suricata", alert)
assert status == 200 and duplicate["event_id"] == event_id, duplicate
print(event["incident_id"])
PY
)

# Verify native state and separate data-plane probes before requesting reversal.
docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
expect_target_blocked() {
docker exec -i "$target" python - "$server_ip" <<'PY'
import errno
import socket
import sys

try:
    with socket.create_connection((sys.argv[1], 8080), timeout=2):
        raise SystemExit("FAIL: target connected during containment")
except OSError as exc:
    # A TCP reset in response to SYN normally surfaces as ECONNREFUSED.
    if exc.errno not in (errno.ECONNREFUSED, errno.ECONNRESET):
        raise
PY
}
expect_target_blocked
probe "$neighbor"
printf '%s\n' 'Containment: target blocked by nftables; neighbor still reachable.'

if [ "${NOID_TEST_TIMEOUT_FIRST_REMOVE:-0}" = 1 ]; then
    docker exec -i "$server" python - "$incident" <<'PY'
import json
import sys
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
incident = f"http://127.0.0.1:8081/api/incidents/{sys.argv[1]}"
with urlopen(Request(incident + "/revert", headers=headers, method="POST"), timeout=8) as response:
    first = json.load(response)
assert first["status"] == "indeterminate" and not first["ok"], first
with urlopen(Request(incident, headers=headers), timeout=5) as response:
    detail = json.load(response)
assert detail["incident"]["status"] == "contained", detail
assert [action["status"] for action in detail["actions"]] == ["verified", "indeterminate"], detail
PY
    docker exec "$server" test -f /tmp/noid-first-delete
    docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
    expect_target_blocked
    probe "$neighbor"
    printf '%s\n' 'First reversal timed out: kernel rule preserved, target still blocked, neighbor still reachable.'
fi

docker exec -i "$server" python - "$incident" <<'PY'
import json
import sys
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
base = "http://127.0.0.1:8081"
with urlopen(Request(base + f"/api/incidents/{sys.argv[1]}/revert", headers=headers,
                     method="POST"), timeout=5) as response:
    result = json.load(response)
assert result["status"] == "reverted", result
with urlopen(Request(base + "/api/connector/state", headers=headers), timeout=5) as response:
    state = json.load(response)
assert state["simulated"] is False and state["state"] == [], state
PY

if docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null 2>&1; then
    echo 'FAIL: Noid left the target in the nftables set after reversal' >&2
    exit 1
fi
probe "$target"
probe "$neighbor"
printf '%s\n' 'PASS: native nftables containment blocked the target, preserved the neighbor, and authenticated reversal restored the target.'
