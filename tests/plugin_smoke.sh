#!/bin/sh
# Smoke test: boot a binary with the external hello plugin and curl /hello.
# Usage: plugin_smoke.sh <path-to-ronfire-binary>
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <path-to-ronfire-binary>" >&2
  exit 2
fi

BIN=$1
PID=
TMP=

cleanup() {
  if [ -n "$PID" ]; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  if [ -n "$TMP" ]; then
    rm -rf "$TMP"
  fi
}
trap cleanup EXIT

TMP="$(mktemp -d /tmp/ronfire-plugin-smoke-XXXXXX)"
SOCK="$TMP/sock"
ROOT="$TMP/www"
CONF="$TMP/ronfire.conf"
LOG="$TMP/server.log"
mkdir "$ROOT"

fail() { echo "FAIL: $1" >&2; exit 1; }

cat > "$CONF" <<'EOF'
[plugin.hello.example]
route = /hello
message = plugin smoke ok
EOF

"$BIN" "$SOCK" --root "$ROOT" --config "$CONF" > "$LOG" 2>&1 &
PID=$!

# Wait for the socket to appear.
for _ in $(seq 1 100); do
  [ -S "$SOCK" ] && break
  sleep 0.05
done
if [ ! -S "$SOCK" ]; then
  echo "socket never appeared" >&2
  cat "$LOG" >&2
  exit 1
fi

BODY_FILE="$TMP/hello.body"
CODE=$(curl --silent --show-error --max-time 5 --output "$BODY_FILE" \
  --write-out '%{http_code}' --unix-socket "$SOCK" http://localhost/hello) \
  || fail "hello request failed"
[ "$CODE" = "200" ] || fail "hello code: $CODE"
BODY=$(cat "$BODY_FILE")
[ "$BODY" = 'plugin smoke ok' ] || fail "hello body: $BODY"

CODE=$(curl --silent --show-error --max-time 5 --output /dev/null \
  --write-out '%{http_code}' --unix-socket "$SOCK" http://localhost/missing) \
  || fail "missing request failed"
[ "$CODE" = "404" ] || fail "missing code: $CODE"

echo "plugin smoke: ok"
