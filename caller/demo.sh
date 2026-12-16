#!/usr/bin/env bash
# Start the identity provider and the API on localhost, run the demo cases,
# then stop both. Only the two processes started here are stopped, by PID.
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python}"
IDP_PORT="${IDP_PORT:-9000}"
API_PORT="${API_PORT:-8000}"
export IDP_URL="http://127.0.0.1:${IDP_PORT}"
export API_URL="http://127.0.0.1:${API_PORT}"
LOG_DIR=".demo-logs"
PIDS=()

stop_services() {
  for pid in "${PIDS[@]:-}"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid"
      wait "$pid" 2>/dev/null || true
    fi
  done
}
trap stop_services EXIT

wait_until_up() { # name, pid, url
  for _ in $(seq 1 50); do
    if ! kill -0 "$2" 2>/dev/null; then
      echo "$1 exited during start-up, see ${LOG_DIR}/$1.log" >&2
      exit 1
    fi
    if curl --silent --fail --output /dev/null "$3" && kill -0 "$2" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  echo "$1 did not answer at $3, see ${LOG_DIR}/$1.log" >&2
  exit 1
}

# Refuse to run against something that is already listening: the cases must hit
# the two services started below and nothing else.
for port in "$IDP_PORT" "$API_PORT"; do
  if ! "$PYTHON" -c 'import socket, sys; socket.socket().bind(("127.0.0.1", int(sys.argv[1])))' "$port" 2>/dev/null; then
    echo "port ${port} is in use, set IDP_PORT and API_PORT to free ports" >&2
    exit 1
  fi
done

mkdir -p "$LOG_DIR"

IDP_ISSUER="$IDP_URL" \
  "$PYTHON" -m uvicorn idp.main:create_app --factory \
  --host 127.0.0.1 --port "$IDP_PORT" >"${LOG_DIR}/idp.log" 2>&1 &
PIDS+=("$!")
wait_until_up idp "${PIDS[0]}" "${IDP_URL}/.well-known/openid-configuration"

# The audience is this API's own URL. The trust policy is issuer -> subject -> role.
# The refresh limit is 0 so the key rotation case does not have to wait; keep the
# default outside a demo.
API_AUDIENCE="$API_URL" \
  API_TRUST_POLICY="{\"${IDP_URL}\": {\"report-reader\": \"reader\", \"billing-worker\": \"writer\"}}" \
  API_JWKS_MIN_REFRESH_SECONDS=0 \
  "$PYTHON" -m uvicorn api.main:create_app --factory \
  --host 127.0.0.1 --port "$API_PORT" >"${LOG_DIR}/api.log" 2>&1 &
PIDS+=("$!")
wait_until_up api "${PIDS[1]}" "${API_URL}/healthz"

"$PYTHON" -m caller.demo_checks
