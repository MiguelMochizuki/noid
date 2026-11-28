#!/bin/sh
# Native nftables end-to-end test. All firewall changes are sandboxed in Docker.
# Optional real Chromium reversal (Docker, Python 3, Node 22+, and Chrome):
# NOID_TEST_CHROMIUM_REVERSAL=1 NOID_TEST_CHROMIUM_BIN=/path/to/chrome sh scripts/test-nft-lab.sh
set -eu

safe_pause="${NOID_TEST_POSTGRES_SAFE_PAUSE:-0}"
case "$safe_pause" in 0|1) ;; *) exit 2 ;; esac
recovery="${NOID_TEST_POSTGRES_RECOVERY:-0}"
crash_before_create="${NOID_TEST_POSTGRES_CRASH_BEFORE_CREATE:-0}"
case "$crash_before_create" in 0|1) ;; *) exit 2 ;; esac
pause_after_create="${NOID_TEST_POSTGRES_PAUSE_AFTER_CREATE:-0}"
case "$pause_after_create" in 0|1) ;; *) exit 2 ;; esac
if [ "$pause_after_create" = 1 ]; then
    if [ "$safe_pause$recovery$crash_before_create" != 000 ]; then
        echo 'Paused recovery after create already includes the post-create crash.' >&2
        exit 2
    fi
    recovery=1
fi
if [ "$safe_pause" = 1 ]; then
    if [ "$recovery$crash_before_create" != 00 ]; then
        echo 'Safe pause already includes the pre-create crash.' >&2
        exit 2
    fi
    crash_before_create=1
fi
restart_after_create_timeout="${NOID_TEST_POSTGRES_RESTART_AFTER_CREATE_TIMEOUT:-0}"
restart_after_completed_create_timeout="${NOID_TEST_POSTGRES_RESTART_AFTER_COMPLETED_CREATE_TIMEOUT:-0}"
restart_after_exhausted_creates="${NOID_TEST_POSTGRES_RESTART_AFTER_EXHAUSTED_CREATES:-0}"
case "$recovery$crash_before_create$safe_pause$pause_after_create$restart_after_create_timeout$restart_after_completed_create_timeout$restart_after_exhausted_creates" in
    *000) ;;
    0000100|0000010|0000001) recovery=1 ;;
    *) echo 'Select only one containment restart scenario.' >&2; exit 2 ;;
esac
if [ "$crash_before_create" = 1 ]; then
    recovery=1
fi
reversal_recovery="${NOID_TEST_POSTGRES_REVERSAL_RECOVERY:-0}"
crash_before_delete="${NOID_TEST_POSTGRES_CRASH_BEFORE_DELETE:-0}"
case "$crash_before_delete" in 0|1) ;; *) exit 2 ;; esac
if [ "$crash_before_delete" = 1 ]; then
    reversal_recovery=1
fi
expire_after_exhausted_deletes="${NOID_TEST_POSTGRES_EXPIRE_AFTER_EXHAUSTED_DELETES:-0}"
expire_while_stopped="${NOID_TEST_POSTGRES_EXPIRE_WHILE_STOPPED:-0}"
pause_after_exhausted_deletes="${NOID_TEST_POSTGRES_PAUSE_AFTER_EXHAUSTED_DELETES:-0}"
case "$expire_while_stopped$pause_after_exhausted_deletes$expire_after_exhausted_deletes" in
    000|001) ;;
    100|010) expire_after_exhausted_deletes=1 ;;
    *) echo 'Select only one expiry scenario.' >&2; exit 2 ;;
esac
case "$expire_after_exhausted_deletes$reversal_recovery" in
    00|01|10) ;;
    *) echo 'Expiry after exhausted deletes is a separate reversal scenario.' >&2; exit 2 ;;
esac
if [ "$expire_after_exhausted_deletes" = 1 ]; then
    reversal_recovery=1
fi
restart_after_delete_timeout="${NOID_TEST_POSTGRES_RESTART_AFTER_DELETE_TIMEOUT:-0}"
restart_after_completed_delete_timeout="${NOID_TEST_POSTGRES_RESTART_AFTER_COMPLETED_DELETE_TIMEOUT:-0}"
restart_after_exhausted_deletes="${NOID_TEST_POSTGRES_RESTART_AFTER_EXHAUSTED_DELETES:-0}"
case "$reversal_recovery$crash_before_delete$expire_after_exhausted_deletes$restart_after_delete_timeout$restart_after_completed_delete_timeout$restart_after_exhausted_deletes" in
    *000) ;;
    000100|000010|000001) reversal_recovery=1 ;;
    *) echo 'Select only one reversal restart scenario.' >&2; exit 2 ;;
esac
timeout_remove="${NOID_TEST_TIMEOUT_FIRST_REMOVE:-0}"
paused_expiry="${NOID_TEST_POSTGRES_PAUSED_EXPIRY:-0}"
verified_expiry_while_stopped="${NOID_TEST_POSTGRES_VERIFIED_EXPIRY_WHILE_STOPPED:-0}"
case "$verified_expiry_while_stopped$paused_expiry" in
    00|01) ;;
    10) paused_expiry=1 ;;
    *) echo 'Select only one verified expiry scenario.' >&2; exit 2 ;;
esac
case "$recovery$reversal_recovery$timeout_remove$paused_expiry" in
    0000|1000|0100|0010|0001) ;;
    *) echo 'Select only one optional test scenario.' >&2; exit 2 ;;
esac
chromium_reversal="${NOID_TEST_CHROMIUM_REVERSAL:-0}"
case "$chromium_reversal$recovery$reversal_recovery$timeout_remove$paused_expiry" in
    0????) ;;
    10000)
        recovery=1
        : "${NOID_TEST_CHROMIUM_BIN:?Set NOID_TEST_CHROMIUM_BIN to a Chromium executable}"
        test -x "$NOID_TEST_CHROMIUM_BIN"
        command -v python3 >/dev/null
        node -e 'if (typeof WebSocket !== "function") process.exit(1)'
        ;;
    *) echo 'Select Chromium reversal without other optional scenarios.' >&2; exit 2 ;;
esac
postgres_mode=$((recovery + reversal_recovery + paused_expiry))

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
context=$(mktemp -d)
prefix="noid-native-nft-$(basename "$context" | tr '[:upper:]' '[:lower:]')"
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
        if [ "$postgres_mode" = 1 ]; then
            docker exec "$server" cat /tmp/noid-worker.log >&2 || true
            docker logs "$postgres" >&2 2>/dev/null || true
        fi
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
    if [ "$postgres_mode" = 1 ]; then
        if volumes=$(docker volume ls --format '{{.Name}}'); then
            if printf '%s\n' "$volumes" | grep -Fxq "$pgdata"; then
                docker volume rm "$pgdata" >/dev/null || cleanup_failed=1
            fi
        else
            cleanup_failed=1
        fi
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

cp "$repo/pyproject.toml" "$context/"
cat > "$context/Dockerfile" <<'DOCKERFILE'
FROM python:3.13-alpine
RUN apk add --no-cache nftables
COPY pyproject.toml /tmp/pyproject.toml
ARG NOID_TEST_POSTGRES_RECOVERY=0
RUN python -c 'import os, subprocess, sys, tomllib; project = tomllib.load(open("/tmp/pyproject.toml", "rb"))["project"]; deps = project["dependencies"]; deps += project["optional-dependencies"]["postgres"] if os.environ["NOID_TEST_POSTGRES_RECOVERY"] == "1" else []; subprocess.run([sys.executable, "-m", "pip", "install", "--no-cache-dir", *deps], check=True)'
DOCKERFILE
docker build --build-arg "NOID_TEST_POSTGRES_RECOVERY=$postgres_mode" -t "$image" "$context"

access='{"site":"lab","suricata":{"sensor-01":"test-suricata-token-for-qa"},"dhcp":{"dhcp-01":"test-dhcp-token-for-qa-only"},"operator":{"operator-01":"test-operator-token-for-qa"}}'
docker network create --internal "$network" >/dev/null
database_url=sqlite:////tmp/noid-native.db
if [ "$postgres_mode" = 1 ]; then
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
    database_url="postgresql+psycopg://noid:noid-lab-test@$db_ip:5432/noid"
fi
docker run -d --name "$server" --network "$network" --cap-drop ALL --cap-add NET_ADMIN \
    --mount "type=bind,src=$repo/src,dst=/noid/src,readonly" \
    -e PYTHONPYCACHEPREFIX=/tmp/noid-pycache -e PYTHONDONTWRITEBYTECODE=1 \
    -e PYTHONPATH=/noid/src -e "NOID_DATABASE_URL=$database_url" -e "NOID_TEST_POSTGRES_RECOVERY=$recovery" \
    -e "NOID_TEST_POSTGRES_PAUSED_EXPIRY=$paused_expiry" \
    -e "NOID_TEST_POSTGRES_CRASH_BEFORE_CREATE=$crash_before_create" \
    -e "NOID_TEST_POSTGRES_CRASH_BEFORE_DELETE=$crash_before_delete" \
    -e "NOID_TEST_POSTGRES_EXPIRE_AFTER_EXHAUSTED_DELETES=$expire_after_exhausted_deletes" \
    -e "NOID_TEST_POSTGRES_RESTART_AFTER_CREATE_TIMEOUT=$restart_after_create_timeout" \
    -e "NOID_TEST_POSTGRES_RESTART_AFTER_COMPLETED_CREATE_TIMEOUT=$restart_after_completed_create_timeout" \
    -e "NOID_TEST_POSTGRES_RESTART_AFTER_EXHAUSTED_CREATES=$restart_after_exhausted_creates" \
    -e "NOID_TEST_POSTGRES_RESTART_AFTER_DELETE_TIMEOUT=$restart_after_delete_timeout" \
    -e "NOID_TEST_POSTGRES_RESTART_AFTER_COMPLETED_DELETE_TIMEOUT=$restart_after_completed_delete_timeout" \
    -e "NOID_TEST_POSTGRES_RESTART_AFTER_EXHAUSTED_DELETES=$restart_after_exhausted_deletes" \
    -e "NOID_TEST_POSTGRES_REVERSAL_RECOVERY=$reversal_recovery" -e "NOID_TEST_TIMEOUT_FIRST_REMOVE=$timeout_remove" \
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
        python -m http.server 8080 --bind 0.0.0.0 --directory /tmp/www --protocol HTTP/1.1 &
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
        if [ "$NOID_TEST_POSTGRES_RECOVERY" = 1 ] || [ "$NOID_TEST_POSTGRES_REVERSAL_RECOVERY" = 1 ] ||
           [ "$NOID_TEST_POSTGRES_PAUSED_EXPIRY" = 1 ]; then
            exec sleep 300
        fi
        exec python -c "from noid.cli import main; raise SystemExit(main())" serve --port 8081
    ' >/dev/null
if [ "$postgres_mode" = 1 ]; then
docker exec -i "$server" sh -s <<'SETUP'
set -eu
mkdir -p /tmp/noid-crash-bin
cat > /tmp/noid-crash-bin/nft <<'WRAPPER'
#!/bin/sh
# Shorten only the kernel TTL for the expiry test; let nftables expire it naturally.
if [ "$NOID_TEST_POSTGRES_EXPIRE_AFTER_EXHAUSTED_DELETES" = 1 ] &&
   [ "$1" = create ] && [ "$2" = element ] && [ "$3" = inet ] &&
   [ "$4" = noid_lab ] && [ "$5" = blocked_v4 ] && [ "$8" = timeout ]; then
    ip=$7
    shift 9
    exec /usr/sbin/nft create element inet noid_lab blocked_v4 '{' "$ip" timeout 35s "$@"
fi
# The next state read is reached only after the delayed create times out.
if { [ "$NOID_TEST_POSTGRES_RESTART_AFTER_CREATE_TIMEOUT" = 1 ] ||
     [ "$NOID_TEST_POSTGRES_RESTART_AFTER_COMPLETED_CREATE_TIMEOUT" = 1 ]; } &&
   [ "$1" = -j ] && [ "$2" = list ] && [ "$3" = table ] &&
   [ "$4" = inet ] && [ "$5" = noid_lab ] &&
   [ -e /tmp/noid-create-return-delayed ] && [ ! -e /tmp/noid-containment-crash ]; then
    touch /tmp/noid-containment-crash
    kill -KILL "$(cat /tmp/noid-worker.pid)"
    exit 0
fi
if [ "$NOID_TEST_POSTGRES_RECOVERY" = 1 ] &&
   [ "$1" = create ] && [ "$2" = element ] && [ "$3" = inet ] &&
   [ "$4" = noid_lab ] && [ "$5" = blocked_v4 ]; then
    printf '%s\n' create >> /tmp/noid-kernel-create-calls
    if [ "$NOID_TEST_POSTGRES_RESTART_AFTER_EXHAUSTED_CREATES" = 1 ]; then
        exec sleep 10
    fi
    if [ ! -e /tmp/noid-containment-crash ]; then
        if [ "$NOID_TEST_POSTGRES_RESTART_AFTER_COMPLETED_CREATE_TIMEOUT" = 1 ]; then
            printf '%s\n' create >> /tmp/noid-kernel-create-attempts
            /usr/sbin/nft "$@" || exit "$?"
            printf '%s\n' create >> /tmp/noid-kernel-creates
            touch /tmp/noid-create-return-delayed
            exec sleep 10
        fi
        if [ "$NOID_TEST_POSTGRES_RESTART_AFTER_CREATE_TIMEOUT" = 1 ]; then
            touch /tmp/noid-create-return-delayed
            exec sleep 10
        fi
        if [ "$NOID_TEST_POSTGRES_CRASH_BEFORE_CREATE" = 0 ]; then
            printf '%s\n' create >> /tmp/noid-kernel-create-attempts
            /usr/sbin/nft "$@" || exit "$?"
            printf '%s\n' create >> /tmp/noid-kernel-creates
        fi
        touch /tmp/noid-containment-crash
        kill -KILL "$(cat /tmp/noid-worker.pid)"
        exit 0
    fi
    printf '%s\n' create >> /tmp/noid-kernel-create-attempts
    /usr/sbin/nft "$@" || exit "$?"
    printf '%s\n' create >> /tmp/noid-kernel-creates
    exit 0
fi
# Stop on the first verification read after the timed-out delete.
if [ "$NOID_TEST_POSTGRES_RESTART_AFTER_COMPLETED_DELETE_TIMEOUT" = 1 ] &&
   [ "$1" = -j ] && [ "$2" = list ] && [ "$3" = table ] &&
   [ "$4" = inet ] && [ "$5" = noid_lab ] &&
   [ -e /tmp/noid-delete-return-delayed ] && [ ! -e /tmp/noid-reversal-crash ]; then
    touch /tmp/noid-reversal-crash
    kill -KILL "$(cat /tmp/noid-worker.pid)"
    exit 0
fi
if [ "$NOID_TEST_POSTGRES_PAUSED_EXPIRY" = 1 ] &&
   [ "$1" = delete ] && [ "$2" = element ] && [ "$3" = inet ] &&
   [ "$4" = noid_lab ] && [ "$5" = blocked_v4 ]; then
    printf '%s\n' delete >> /tmp/noid-kernel-delete-calls
fi
if [ "$NOID_TEST_POSTGRES_REVERSAL_RECOVERY" = 1 ] &&
   [ "$1" = delete ] && [ "$2" = element ] && [ "$3" = inet ] &&
   [ "$4" = noid_lab ] && [ "$5" = blocked_v4 ]; then
    printf '%s\n' delete >> /tmp/noid-kernel-delete-calls
    if [ "$NOID_TEST_POSTGRES_RESTART_AFTER_EXHAUSTED_DELETES" = 1 ] ||
       [ "$NOID_TEST_POSTGRES_EXPIRE_AFTER_EXHAUSTED_DELETES" = 1 ]; then
        exec sleep 10
    fi
    if [ "$NOID_TEST_POSTGRES_RESTART_AFTER_COMPLETED_DELETE_TIMEOUT" = 1 ] &&
       [ ! -e /tmp/noid-delete-return-delayed ]; then
        /usr/sbin/nft "$@" || exit "$?"
        printf '%s\n' delete >> /tmp/noid-kernel-deletes
        touch /tmp/noid-delete-return-delayed
        exec sleep 10
    fi
    if [ ! -e /tmp/noid-reversal-crash ]; then
        if [ "$NOID_TEST_POSTGRES_RESTART_AFTER_DELETE_TIMEOUT" = 1 ]; then
            touch /tmp/noid-reversal-crash
            exec sleep 10
        fi
        if [ "$NOID_TEST_POSTGRES_CRASH_BEFORE_DELETE" = 0 ]; then
            /usr/sbin/nft "$@" || exit "$?"
            printf '%s\n' delete >> /tmp/noid-kernel-deletes
        fi
        touch /tmp/noid-reversal-crash
        kill -KILL "$(cat /tmp/noid-worker.pid)"
        exit 0
    fi
    /usr/sbin/nft "$@" || exit "$?"
    printf '%s\n' delete >> /tmp/noid-kernel-deletes
    exit 0
fi
exec /usr/sbin/nft "$@"
WRAPPER
chmod +x /tmp/noid-crash-bin/nft
cat > /tmp/noid-launch <<'LAUNCH'
#!/bin/sh
export PATH="/tmp/noid-crash-bin:$PATH"
export NOID_PAUSE_CONTAINMENT="${1:-0}"
echo "$$" > /tmp/noid-worker.pid
exec python -c '
import os
from noid import remediation
from noid.cli import main

if os.environ["NOID_TEST_POSTGRES_PAUSED_EXPIRY"] == "1":
    remediation.TTL_SECONDS = 40
raise SystemExit(main())
' serve --port 8081 >>/tmp/noid-worker.log 2>&1
LAUNCH
chmod +x /tmp/noid-launch
SETUP
docker exec -d "$server" /tmp/noid-launch
fi
for client in "$target" "$neighbor"; do
    docker run -d --name "$client" --network "$network" --cap-drop ALL "$image" sleep 180 >/dev/null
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

ready() {
    attempts=0
    until probe "$1"; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt 20 ] || return 1
        sleep 1
    done
}

stop_noid() {
    docker exec "$server" sh -c 'kill -TERM "$(cat /tmp/noid-worker.pid)"'
    tries=0
    while docker exec "$server" sh -c 'kill -0 "$(cat /tmp/noid-worker.pid)" 2>/dev/null'; do
        tries=$((tries + 1))
        [ "$tries" -lt 40 ] || return 1
        sleep 0.25
    done
}

ready "$target"
ready "$neighbor"
printf '%s\n' 'Baseline: both clients reached the service.'

# Keep one socket per client across all phases. Use raw socket writes so an HTTP
# client cannot silently reconnect after the kernel rejects a packet.
start_tcp_client() {
    docker exec -i "$1" sh -c 'cat > /tmp/noid-tcp.py' <<'PY'
import http.client
import select
import socket
import sys
from contextlib import ExitStack
from pathlib import Path
from time import monotonic, sleep

host, role = sys.argv[1:]
base = Path("/tmp")

def exchange(sock):
    sock.sendall(b"GET / HTTP/1.1\r\nHost: noid-lab\r\nConnection: keep-alive\r\n\r\n")
    with http.client.HTTPResponse(sock) as response:
        response.begin()
        assert not response.will_close, "server did not offer a persistent connection"
        assert response.status == 200 and response.read() == b"noid-ok\n"

def wait_for(phase):
    # Allow API readiness, event processing, and rule verification to finish.
    deadline = monotonic() + 90
    while not (base / f"noid-tcp-{phase}").exists():
        assert monotonic() < deadline, f"timed out waiting for {phase}"
        sleep(0.05)

with ExitStack() as sockets:
    sock = sockets.enter_context(socket.create_connection((host, 8080), timeout=2))
    exchange(sock)
    if role == "target":
        idle = sockets.enter_context(socket.create_connection((host, 8080), timeout=2))
        exchange(idle)
    (base / "noid-tcp-ready").touch()

    wait_for("during")
    if role == "target":
        try:
            exchange(sock)
        except ConnectionResetError:
            pass
        else:
            raise AssertionError("established target socket transferred during containment")
        assert not select.select([idle], [], [], 0)[0], "idle socket received data or closed"
    else:
        exchange(sock)
    (base / "noid-tcp-during-done").touch()

    wait_for("after")
    if role == "target":
        try:
            exchange(sock)
        except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
            pass
        else:
            raise AssertionError("reset target socket unexpectedly resumed")
        exchange(idle)
    else:
        exchange(sock)
    (base / "noid-tcp-after-done").touch()
PY
    docker exec -d "$1" sh -c 'exec python /tmp/noid-tcp.py "$@" >/tmp/noid-tcp.log 2>&1' sh "$server_ip" "$2"
}

wait_tcp_client() {
    attempts=0
    until docker exec "$1" test -f "/tmp/noid-tcp-$2"; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt 40 ] || return 1
        sleep 0.25
    done
}

start_tcp_client "$target" target
start_tcp_client "$neighbor" neighbor
wait_tcp_client "$target" ready
wait_tcp_client "$neighbor" ready

# HTTP client runs inside the server container. The host cannot reach the API.
incident=$(docker exec -i "$server" python - "$target_ip" "$recovery" <<'PY'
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
if sys.argv[2] == "1":
    print(event_id)
    sys.exit(0)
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
if [ "$restart_after_exhausted_creates" = 1 ]; then
    max_attempts=$(docker exec "$server" python -c 'from noid.actions import MAX_ATTEMPTS; print(MAX_ATTEMPTS)')
    [ "$max_attempts" -ge 2 ] || {
        echo 'The create exhaustion scenario requires at least one automatic retry' >&2
        exit 1
    }
    read_containment() {
        docker exec "$postgres" psql -U noid -d noid -Atc \
          "select id || ':' || status || ':' || attempts || ':' || coalesce(connector_rule_id, 'none') from actions where kind = 'contain'"
    }
    tries=0
    while :; do
        terminal=$(read_containment)
        case "$terminal" in *:indeterminate:"$max_attempts":none) break ;; esac
        tries=$((tries + 1))
        [ "$tries" -lt 80 ] || { echo "Expected exhausted containment, got $terminal" >&2; exit 1; }
        sleep 0.25
    done
    action_id=${terminal%%:*}
    docker exec "$server" sh -c 'kill -KILL "$(cat /tmp/noid-worker.pid)"'
    tries=0
    while docker exec "$server" sh -c 'kill -0 "$(cat /tmp/noid-worker.pid)" 2>/dev/null'; do
        tries=$((tries + 1))
        [ "$tries" -lt 40 ] || exit 1
        sleep 0.25
    done
    test "$(read_containment)" = "$terminal"
    probe "$target"
    probe "$neighbor"
    printf '%s\n' "Before restart: PostgreSQL containment $terminal, both clients reachable."
    docker exec -d "$server" /tmp/noid-launch
    docker exec -i "$server" python - "$incident" "$action_id" "$max_attempts" <<'PY'
import json
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

event_id, action_id, max_attempts = map(int, sys.argv[1:])
headers = {"Authorization": "Bearer test-operator-token-for-qa"}

def get(path):
    with urlopen(Request("http://127.0.0.1:8081" + path, headers=headers), timeout=3) as response:
        return json.load(response)

deadline = monotonic() + 15
while True:
    try:
        event = get(f"/api/events/{event_id}")
        break
    except URLError:
        assert monotonic() < deadline, "Noid did not restart"
        sleep(0.1)

for _ in range(4):
    detail = get(f"/api/incidents/{event['incident_id']}")
    action, = detail["actions"]
    assert detail["incident"]["status"] == "open", detail
    assert (action["id"], action["status"], action["attempts"]) == (
        action_id, "indeterminate", max_attempts,
    ), detail
    assert sum(
        entry["event"] == "timeout" and entry["action_id"] == action_id
        for entry in detail["action_events"]
    ) == max_attempts, detail
    state = get("/api/connector/state")
    assert not state["simulated"] and state["state"] == [], state
    sleep(1)
PY
    calls=$(docker exec "$server" sh -c 'wc -l < /tmp/noid-kernel-create-calls')
    test "$calls" -eq "$max_attempts"
    docker exec "$server" test ! -e /tmp/noid-kernel-creates
    probe "$target"
    probe "$neighbor"
    printf '%s\n' 'PASS: after restart, action still indeterminate, no new create, both clients reachable.'
    exit 0
fi

if [ "$recovery" = 1 ]; then
event_id="$incident"
tries=0
until docker exec "$server" sh -c 'test -f /tmp/noid-containment-crash && ! kill -0 "$(cat /tmp/noid-worker.pid)" 2>/dev/null'; do
    tries=$((tries + 1))
    [ "$tries" -lt 40 ] || exit 1
    sleep 0.25
done
if [ "$crash_before_create" = 1 ] || [ "$restart_after_create_timeout" = 1 ]; then
    docker exec -i "$server" python - <<'PY'
import json
import subprocess

state = json.loads(subprocess.check_output(
    ["nft", "-j", "list", "set", "inet", "noid_lab", "blocked_v4"],
))
blocked, = [obj["set"] for obj in state["nftables"] if "set" in obj]
assert not blocked.get("elem"), blocked
PY
    docker exec "$server" test ! -e /tmp/noid-kernel-create-attempts
    docker exec "$server" test ! -e /tmp/noid-kernel-creates
    probe "$target"
    crash_state='kernel element absent and target reachable'
else
    docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
    expect_target_blocked
    crash_state='kernel element present and target blocked'
fi
probe "$neighbor"
pending=$(docker exec "$postgres" psql -U noid -d noid -Atc "select id || ':' || incident_id || ':' || status || ':' || coalesce(connector_rule_id, 'none') from actions")
case "$pending" in
    *:pending:none) ;;
    *) echo "Expected rolled back verification with durable pending action, got $pending" >&2; exit 1;;
esac
printf '%s\n' "Crash observed: $crash_state, neighbor reachable, PostgreSQL action was $pending."
action_id=${pending%%:*}
if [ "$safe_pause" = 1 ]; then
    docker exec -d "$server" /tmp/noid-launch 1
    docker exec -i "$server" python - "$event_id" "$action_id" <<'PY'
import json
import sys
from pathlib import Path
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
base = "http://127.0.0.1:8081"

def request(path, method="GET"):
    with urlopen(Request(base + path, headers=headers, method=method), timeout=3) as response:
        return json.load(response)

event_id, action_id = map(int, sys.argv[1:])
deadline = monotonic() + 20
while True:
    try:
        event = request(f"/api/events/{event_id}")
        break
    except URLError:
        assert monotonic() < deadline, "paused API did not become ready"
        sleep(0.1)
assert event["status"] == "processed", event

# A manual reconcile must honor the same pause as the periodic worker.
request("/api/reconcile", "POST")
for _ in range(4):
    detail = request(f"/api/incidents/{event['incident_id']}")
    action, = detail["actions"]
    assert action["id"] == action_id, detail
    assert action["status"] == "pending" and action["attempts"] == 0, detail
    state = request("/api/connector/state")
    assert not state["simulated"] and state["state"] == [], state
    assert state["containment_paused"] is True, state
    assert not Path("/tmp/noid-kernel-create-attempts").exists()
    sleep(0.5)
PY
    probe "$target"
    probe "$neighbor"
    printf '%s\n' 'Paused: PostgreSQL action stayed pending; worker and manual reconcile made no nftables writes.'
    stop_noid
fi
docker exec -d "$server" /tmp/noid-launch "$pause_after_create"
incident=$(docker exec -i "$server" python - "$event_id" "$action_id" "$pause_after_create" <<'PY'
import json
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
def get(path):
    with urlopen(Request("http://127.0.0.1:8081" + path, headers=headers), timeout=3) as response:
        return json.load(response)

deadline = monotonic() + 20
while monotonic() < deadline:
    try:
        event = get(f"/api/events/{sys.argv[1]}")
        detail = get(f"/api/incidents/{event['incident_id']}")
    except URLError:
        sleep(0.1)
        continue
    action, = detail["actions"]
    assert action["id"] == int(sys.argv[2]), detail
    if action["status"] == "verified":
        state = get("/api/connector/state")
        rule, = state["state"]
        assert not state["simulated"] and rule["rule_id"] == action["connector_rule_id"], state
        assert state["containment_paused"] == (sys.argv[3] == "1"), state
        if sys.argv[3] == "1":
            assert detail["incident"]["status"] == "contained", detail
            assert action["attempts"] == 0, detail
        print(event["incident_id"])
        break
    sleep(0.1)
else:
    raise AssertionError("Worker did not recover its native action")
PY
)
create_attempts=$(docker exec "$server" sh -c 'wc -l < /tmp/noid-kernel-create-attempts')
creates=$(docker exec "$server" sh -c 'wc -l < /tmp/noid-kernel-creates')
test "$create_attempts" -eq 1
test "$creates" -eq 1
if [ "$restart_after_completed_create_timeout" = 1 ]; then
    calls=$(docker exec "$server" sh -c 'wc -l < /tmp/noid-kernel-create-calls')
    test "$calls" -eq 1
    printf '%s\n' 'Recovery after completed create timed out: no second create call.'
fi
printf '%s\n' 'Recovery: the same PostgreSQL action became verified with exactly one kernel element and one native create.'
fi

# Verify native state and separate data-plane probes before requesting reversal.
docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
expect_target_blocked
probe "$neighbor"
printf '%s\n' 'Containment: target blocked by nftables; neighbor still reachable.'

docker exec "$target" touch /tmp/noid-tcp-during
docker exec "$neighbor" touch /tmp/noid-tcp-during
wait_tcp_client "$target" during-done
wait_tcp_client "$neighbor" during-done
printf '%s\n' 'Established TCP: target socket reset during containment; neighbor used its original socket.'

if [ "$safe_pause" = 1 ]; then
    stop_noid
    docker exec -d "$server" /tmp/noid-launch 1
    docker exec -i "$server" python - "$target_ip" <<'PY'
import json
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
url = "http://127.0.0.1:8081/api/connector/state"
deadline = monotonic() + 20
while True:
    try:
        with urlopen(Request(url, headers=headers), timeout=3) as response:
            state = json.load(response)
        break
    except URLError:
        assert monotonic() < deadline, "paused API did not become ready"
        sleep(0.1)
assert not state["simulated"] and state["containment_paused"] is True, state
rule, = state["state"]
assert rule["ip"] == sys.argv[1], state
PY
    expect_target_blocked
    probe "$neighbor"
    printf '%s\n' 'Paused: existing rule remained active before manual reversal.'
fi

if [ "$expire_after_exhausted_deletes" = 1 ] || [ "$restart_after_exhausted_deletes" = 1 ]; then
    reversal_id=$(docker exec -i "$server" python - "$incident" <<'PY'
import json
import sys
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
url = f"http://127.0.0.1:8081/api/incidents/{int(sys.argv[1])}/revert"
with urlopen(Request(url, headers=headers, method="POST"), timeout=8) as response:
    result = json.load(response)
assert not result["ok"] and result["status"] == "indeterminate", result
assert "timed out" in result["detail"], result
print(result["action_id"])
PY
    )
    max_attempts=$(docker exec "$server" python -c 'from noid.actions import MAX_ATTEMPTS; print(MAX_ATTEMPTS)')
    [ "$max_attempts" -ge 2 ] || {
        echo 'The delete exhaustion and expiry scenarios require at least one automatic retry' >&2
        exit 1
    }
    read_reversal() {
        docker exec "$postgres" psql -U noid -d noid -Atc \
            "select id || ':' || status || ':' || attempts from actions where kind = 'revert'"
    }
    expected="$reversal_id:indeterminate:$max_attempts"
    tries=0
    until [ "$(read_reversal)" = "$expected" ]; do
        tries=$((tries + 1))
        [ "$tries" -lt 100 ] || { echo 'Expected the reversal to exhaust removal attempts' >&2; exit 1; }
        sleep 0.25
    done
    if [ "$restart_after_exhausted_deletes" = 1 ]; then
        docker exec "$server" sh -c 'kill -KILL "$(cat /tmp/noid-worker.pid)"'
        tries=0
        while docker exec "$server" sh -c 'kill -0 "$(cat /tmp/noid-worker.pid)" 2>/dev/null'; do
            tries=$((tries + 1))
            [ "$tries" -lt 40 ] || exit 1
            sleep 0.25
        done
        docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
        expect_target_blocked
        probe "$neighbor"
        printf '%s\n' "Before restart: PostgreSQL reversal $expected, target blocked and neighbor reachable."
        docker exec -d "$server" /tmp/noid-launch
        docker exec -i "$server" python - "$incident" "$reversal_id" "$max_attempts" "$target_ip" <<'PY'
import json
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

from noid.actions import REVERT_RETRY_DELAY

incident_id, reversal_id, max_attempts = map(int, sys.argv[1:4])
target_ip = sys.argv[4]
headers = {"Authorization": "Bearer test-operator-token-for-qa"}

def get(path):
    with urlopen(Request("http://127.0.0.1:8081" + path, headers=headers), timeout=3) as response:
        return json.load(response)

deadline = monotonic() + 15
while True:
    try:
        get("/api/connector/state")
        break
    except URLError:
        assert monotonic() < deadline, "Noid did not restart"
        sleep(0.1)

deadline = monotonic() + REVERT_RETRY_DELAY.total_seconds() + 2
while monotonic() < deadline:
    detail = get(f"/api/incidents/{incident_id}")
    contain, reversal = detail["actions"]
    assert detail["incident"]["status"] == "contained", detail
    assert (reversal["id"], reversal["status"], reversal["attempts"]) == (
        reversal_id, "indeterminate", max_attempts,
    ), detail
    assert reversal["reverts_action_id"] == contain["id"], detail
    state = get("/api/connector/state")
    assert not state["simulated"] and [row["ip"] for row in state["state"]] == [target_ip], state
    sleep(0.5)
PY
        test "$(read_reversal)" = "$expected"
        calls=$(docker exec "$server" sh -c 'wc -l < /tmp/noid-kernel-delete-calls')
        test "$calls" -eq "$max_attempts"
        docker exec "$server" test ! -e /tmp/noid-kernel-deletes
        expect_target_blocked
        probe "$neighbor"
        printf '%s\n' 'PASS: reversal still indeterminate after restart, no new delete, target blocked and neighbor reachable.'
        exit 0
    fi
    docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
    expect_target_blocked
    probe "$neighbor"
    printf '%s\n' "Before expiry: PostgreSQL reversal $expected, kernel rule present."
    if [ "$expire_while_stopped" = 1 ]; then
        stop_noid
        docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
        tries=0
        while :; do
            element_count=$(docker exec -i "$server" python - <<'PY'
import json
import subprocess

data = json.loads(subprocess.check_output(
    ["nft", "-j", "list", "set", "inet", "noid_lab", "blocked_v4"],
))
blocked, = [entry["set"] for entry in data["nftables"] if "set" in entry]
print(len(blocked.get("elem", [])))
PY
            )
            [ "$element_count" -ne 0 ] || break
            probe "$neighbor"
            tries=$((tries + 1))
            [ "$tries" -lt 50 ] || { echo 'Kernel rule did not expire while Noid was stopped' >&2; exit 1; }
            sleep 1
        done
        docker exec "$server" sh -c '! kill -0 "$(cat /tmp/noid-worker.pid)" 2>/dev/null'
        test "$(read_reversal)" = "$expected"
        probe "$target"
        probe "$neighbor"
        printf '%s\n' 'While Noid was stopped: kernel rule expired, both clients reachable, reversal still indeterminate.'
        docker exec -d "$server" /tmp/noid-launch
    elif [ "$pause_after_exhausted_deletes" = 1 ]; then
        stop_noid
        docker exec -d "$server" /tmp/noid-launch 1
    fi
    docker exec -i "$server" python - "$incident" "$reversal_id" "$max_attempts" "$pause_after_exhausted_deletes" "$target_ip" <<'PY'
import json
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

incident_id, reversal_id, max_attempts = map(int, sys.argv[1:4])
paused = sys.argv[4] == "1"
target_ip = sys.argv[5]
headers = {"Authorization": "Bearer test-operator-token-for-qa"}

def get(path):
    with urlopen(Request("http://127.0.0.1:8081" + path, headers=headers), timeout=3) as response:
        return json.load(response)

ready_deadline = monotonic() + 10
while True:
    try:
        state = get("/api/connector/state")
        break
    except URLError:
        assert monotonic() < ready_deadline, "API did not become ready"
        sleep(0.1)

if paused:
    assert not state["simulated"] and state["containment_paused"] is True, state
    rule, = state["state"]
    assert rule["ip"] == target_ip, state
    detail = get(f"/api/incidents/{incident_id}")
    contain, reversal = detail["actions"]
    assert (reversal["id"], reversal["status"], reversal["attempts"]) == (
        reversal_id, "indeterminate", max_attempts,
    ), detail
    assert reversal["reverts_action_id"] == contain["id"], detail
    assert contain["connector_rule_id"] == rule["rule_id"], detail
    assert detail["incident"]["status"] == "contained", detail
    print("Restarted in pause: same exhausted reversal and owned rule still active.", flush=True)

deadline = monotonic() + 50
while monotonic() < deadline:
    detail = get(f"/api/incidents/{incident_id}")
    contain, reversal = detail["actions"]
    assert reversal["id"] == reversal_id and reversal["attempts"] == max_attempts, detail
    assert reversal["reverts_action_id"] == contain["id"], detail
    if reversal["status"] == "reverted":
        assert contain["status"] == "reverted", detail
        assert detail["incident"]["status"] == "open", detail
        state = get("/api/connector/state")
        assert not state["simulated"] and state["state"] == [], state
        assert state["containment_paused"] is paused, state
        break
    assert reversal["status"] == "indeterminate", detail
    sleep(0.5)
else:
    raise AssertionError("Noid did not complete the exhausted reversal after kernel expiry")
PY
    test "$(read_reversal)" = "$reversal_id:reverted:$max_attempts"
    calls=$(docker exec "$server" sh -c 'wc -l < /tmp/noid-kernel-delete-calls')
    test "$calls" -eq "$max_attempts"
    docker exec "$server" test ! -e /tmp/noid-kernel-deletes
    docker exec "$server" nft -j list set inet noid_lab blocked_v4 |
        docker exec -i "$server" python -c 'import json, sys; sets = [entry["set"] for entry in json.load(sys.stdin)["nftables"] if "set" in entry]; assert len(sets) == 1 and not sets[0].get("elem"), sets'
    probe "$target"
    probe "$neighbor"
    docker exec "$target" touch /tmp/noid-tcp-after
    docker exec "$neighbor" touch /tmp/noid-tcp-after
    wait_tcp_client "$target" after-done
    wait_tcp_client "$neighbor" after-done
    printf '%s\n' 'PASS: native expiry completed the same reversal, reopened the incident and preserved the neighbor without a new delete.'
    exit 0
fi

first_reversal_id=
if [ "$timeout_remove" = 1 ]; then
    first_reversal_id=$(docker exec -i "$server" python - "$incident" <<'PY'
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
contain, reversal = detail["actions"]
assert contain["status"] == "reverting", detail
assert reversal["status"] == "pending" and reversal["id"] == first["action_id"], detail
assert reversal["reverts_action_id"] == contain["id"], detail
print(reversal["id"])
PY
    )
    docker exec "$server" test -f /tmp/noid-first-delete
    docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
    expect_target_blocked
    probe "$neighbor"
    printf '%s\n' 'First reversal timed out: kernel rule preserved, target still blocked, neighbor still reachable.'
fi

if [ "$reversal_recovery" = 1 ]; then
timeout_reversal_id=$(docker exec -i "$server" python - "$incident" "$restart_after_delete_timeout" <<'PY'
import http.client
import json
import os
import signal
from pathlib import Path
import sys
from urllib.error import URLError
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
url = f"http://127.0.0.1:8081/api/incidents/{int(sys.argv[1])}/revert"
if sys.argv[2] == "1":
    with urlopen(Request(url, headers=headers, method="POST"), timeout=8) as response:
        first = json.load(response)
    assert first["status"] == "indeterminate" and not first["ok"], first
    assert "timed out" in first["detail"], first
    os.kill(int(Path("/tmp/noid-worker.pid").read_text()), signal.SIGKILL)
    print(first["action_id"])
    sys.exit(0)
try:
    with urlopen(Request(url, headers=headers, method="POST"), timeout=5) as response:
        raise AssertionError(f"Noid returned HTTP {response.status} before the crash")
except (http.client.RemoteDisconnected, ConnectionResetError):
    pass
except URLError as exc:
    if not isinstance(exc.reason, (http.client.RemoteDisconnected, ConnectionResetError)):
        raise
PY
)
tries=0
until docker exec "$server" sh -c 'test -f /tmp/noid-reversal-crash && ! kill -0 "$(cat /tmp/noid-worker.pid)" 2>/dev/null'; do
    tries=$((tries + 1))
    [ "$tries" -lt 40 ] || exit 1
    sleep 0.25
done
if [ "$crash_before_delete" = 1 ] || [ "$restart_after_delete_timeout" = 1 ]; then
    docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
    docker exec "$server" test ! -e /tmp/noid-kernel-deletes
    expect_target_blocked
    crash_state='kernel rule present, target blocked, neighbor reachable'
else
    if docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null 2>&1; then
        echo 'FAIL: kernel rule still present after crash during reversal' >&2
        exit 1
    fi
    probe "$target"
    crash_state='kernel rule absent, both clients reachable'
fi
probe "$neighbor"
pending=$(docker exec "$postgres" psql -U noid -d noid -Atc \
  "select id || ':' || status from actions where kind = 'revert'")
case "$pending" in
    *:pending) ;;
    *) echo "Expected one durable pending reversal, got $pending" >&2; exit 1;;
esac
reversal_id=${pending%%:*}
if [ "$restart_after_delete_timeout" = 1 ]; then
    test "$reversal_id" = "$timeout_reversal_id"
fi
if [ "$restart_after_delete_timeout" = 1 ] || [ "$restart_after_completed_delete_timeout" = 1 ]; then
    attempt=$(docker exec "$postgres" psql -U noid -d noid -Atc \
      "select attempts from actions where kind = 'revert'")
    test "$attempt" = 1
fi
case "$reversal_id" in *[!0-9]*|'') exit 1;; esac
printf '%s\n' "Crash observed: $crash_state, PostgreSQL reversal was $pending."
docker exec -d "$server" /tmp/noid-launch
docker exec -i "$server" python - "$incident" "$reversal_id" <<'PY'
import json
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
base = "http://127.0.0.1:8081"

def get(path):
    with urlopen(Request(base + path, headers=headers), timeout=3) as response:
        return json.load(response)

deadline = monotonic() + 20
while monotonic() < deadline:
    try:
        detail = get(f"/api/incidents/{int(sys.argv[1])}")
    except URLError:
        sleep(0.1)
        continue
    reversal, = [action for action in detail["actions"] if action["kind"] == "revert"]
    assert reversal["id"] == int(sys.argv[2]), detail
    if reversal["status"] == "reverted":
        assert detail["incident"]["status"] == "open", detail
        assert len(detail["actions"]) == 2, detail
        assert all(action["status"] == "reverted" for action in detail["actions"]), detail
        state = get("/api/connector/state")
        assert not state["simulated"] and state["state"] == [], state
        break
    sleep(0.1)
else:
    raise AssertionError("Worker did not finish the same durable reversal")
PY
deletes=$(docker exec "$server" sh -c 'wc -l < /tmp/noid-kernel-deletes')
test "$deletes" -eq 1
if [ "$restart_after_completed_delete_timeout" = 1 ]; then
    calls=$(docker exec "$server" sh -c 'wc -l < /tmp/noid-kernel-delete-calls')
    test "$calls" -eq 1
    printf '%s\n' 'Recovery after completed delete timed out: no second delete call.'
fi
printf '%s\n' 'Recovery: the same PostgreSQL reversal completed with one native delete.'
elif [ "$paused_expiry" = 1 ]; then
stop_noid
if [ "$verified_expiry_while_stopped" = 1 ]; then
    read_verified_containment() {
        docker exec "$postgres" psql -U noid -d noid -Atc \
          "select a.id from actions a join incidents i on i.id = a.incident_id
           where a.kind = 'contain' and a.status = 'verified' and i.status = 'contained'
           and not exists (select 1 from actions r where r.incident_id = i.id and r.kind = 'revert')"
    }
    containment_id=$(read_verified_containment)
    case "$containment_id" in *[!0-9]*|'') exit 1;; esac
    docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null
    expect_target_blocked
    docker exec -i "$server" python - <<'PY'
import json
import subprocess
from time import monotonic, sleep

deadline = monotonic() + 50
while True:
    state = json.loads(subprocess.check_output(
        ["nft", "-j", "list", "set", "inet", "noid_lab", "blocked_v4"],
    ))
    blocked, = [obj["set"] for obj in state["nftables"] if "set" in obj]
    if not blocked.get("elem"):
        break
    assert monotonic() < deadline, blocked
    sleep(0.5)
PY
    probe "$target"
    probe "$neighbor"
    docker exec "$server" sh -c '! kill -0 "$(cat /tmp/noid-worker.pid)" 2>/dev/null'
    test "$(read_verified_containment)" = "$containment_id"
    docker exec "$server" test ! -e /tmp/noid-kernel-delete-calls
    printf '%s\n' 'While Noid was stopped: kernel rule expired and both clients reached the service; PostgreSQL still recorded verified containment.'
    docker exec -d "$server" /tmp/noid-launch 1
else
docker exec -d "$server" /tmp/noid-launch 1
containment_id=$(docker exec -i "$server" python - "$incident" "$target_ip" <<'PY'
import json
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
url = f"http://127.0.0.1:8081/api/incidents/{sys.argv[1]}"
def get(path):
    with urlopen(Request(path, headers=headers), timeout=3) as response:
        return json.load(response)

state_url = "http://127.0.0.1:8081/api/connector/state"
ready_deadline = monotonic() + 10
while True:
    try:
        state = get(state_url)
        break
    except URLError:
        assert monotonic() < ready_deadline, "paused API did not become ready"
        sleep(0.1)
assert not state["simulated"] and state["containment_paused"] is True, state
rule, = state["state"]
before = get(url)
action, = before["actions"]
assert before["incident"]["status"] == "contained", before
assert action["kind"] == "contain" and action["status"] == "verified", before
assert rule["ip"] == sys.argv[2] and rule["rule_id"] == action["connector_rule_id"], state

print(action["id"])
PY
)
expect_target_blocked
probe "$neighbor"
printf '%s\n' 'Paused: the same verified rule still blocks only the target.'
fi

docker exec -i "$server" python - "$incident" "$containment_id" <<'PY'
import json
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}

def get(path):
    with urlopen(Request("http://127.0.0.1:8081" + path, headers=headers), timeout=3) as response:
        return json.load(response)

incident_id, containment_id = map(int, sys.argv[1:])
ready_deadline = monotonic() + 10
while True:
    try:
        state = get("/api/connector/state")
        break
    except URLError:
        assert monotonic() < ready_deadline, "paused API did not become ready"
        sleep(0.1)
assert not state["simulated"] and state["containment_paused"] is True, state

deadline = monotonic() + 55
while True:
    detail = get(f"/api/incidents/{incident_id}")
    if detail["incident"]["status"] == "open":
        contain, reversal = detail["actions"]
        assert contain["kind"] == "contain" and contain["status"] == "reverted", detail
        assert reversal["kind"] == "revert" and reversal["status"] == "reverted", detail
        assert reversal["reverts_action_id"] == contain["id"] == containment_id, detail
        assert reversal["attempts"] == 0, detail
        assert any(event["action_id"] == reversal["id"] and event["event"] == "expiry_registered"
                   for event in detail["action_events"]), detail
        state = get("/api/connector/state")
        assert state["containment_paused"] is True and state["state"] == [], state
        break
    assert detail["incident"]["status"] == "contained" and monotonic() < deadline, detail
    sleep(0.2)
PY
docker exec -i "$server" python - <<'PY'
import json
import subprocess

state = json.loads(subprocess.check_output(
    ["nft", "-j", "list", "set", "inet", "noid_lab", "blocked_v4"],
))
blocked, = [obj["set"] for obj in state["nftables"] if "set" in obj]
assert not blocked.get("elem"), blocked
PY
docker exec "$server" test ! -e /tmp/noid-kernel-delete-calls
probe "$target"
probe "$neighbor"
printf '%s\n' 'Natural expiry while paused: kernel set empty, target reachable, incident reopened without a delete.'
else
if [ "$chromium_reversal" = 1 ]; then
    node "$repo/scripts/nft-lab-chromium.mjs" "$server" "$incident" "$NOID_TEST_CHROMIUM_BIN"
    kernel_state=$(docker exec "$server" nft -j list set inet noid_lab blocked_v4)
    printf '%s\n' "$kernel_state" | docker exec -i "$server" python -c '
import json, sys
sets = [row["set"] for row in json.load(sys.stdin)["nftables"] if "set" in row]
assert len(sets) == 1 and not sets[0].get("elem"), sets
'
else
docker exec -i "$server" python - "$incident" "$first_reversal_id" "$pause_after_create" <<'PY'
import json
import sys
from urllib.request import Request, urlopen

headers = {"Authorization": "Bearer test-operator-token-for-qa"}
base = "http://127.0.0.1:8081"
with urlopen(Request(base + f"/api/incidents/{sys.argv[1]}/revert", headers=headers,
                     method="POST"), timeout=5) as response:
    result = json.load(response)
assert result["status"] == "reverted", result
if sys.argv[2]:
    assert result["action_id"] == int(sys.argv[2]), result
with urlopen(Request(base + "/api/connector/state", headers=headers), timeout=5) as response:
    state = json.load(response)
assert state["simulated"] is False and state["state"] == [], state
if sys.argv[3] == "1":
    assert state["containment_paused"] is True, state
PY
fi
fi

if docker exec "$server" nft "get element inet noid_lab blocked_v4 { $target_ip }" >/dev/null 2>&1; then
    echo 'FAIL: Noid left the target in the nftables set after reversal' >&2
    exit 1
fi
docker exec "$target" touch /tmp/noid-tcp-after
docker exec "$neighbor" touch /tmp/noid-tcp-after
wait_tcp_client "$target" after-done
wait_tcp_client "$neighbor" after-done
printf '%s\n' 'After reversal: the reset socket stayed unusable; the idle target and the neighbor reused their sockets.'
probe "$target"
probe "$neighbor"
if [ "$safe_pause" = 1 ]; then
    printf '%s\n' 'PASS: pending action survived pause, resumed once, and authenticated manual reversal restored access while paused.'
fi
if [ "$pause_after_create" = 1 ]; then
    printf '%s\n' 'PASS: while paused, the worker recovered the existing native rule without creating it again, and authenticated reversal restored access.'
fi
if [ "$paused_expiry" = 1 ]; then
    printf '%s\n' 'PASS: native containment expired while paused and target access returned on a new connection.'
else
    printf '%s\n' 'PASS: native nftables containment blocked the target, preserved the neighbor, and authenticated reversal restored target access on a new connection.'
fi
