#!/bin/sh
# Smoke test: boot a binary with the external hello plugin and curl /hello.
# Usage: plugin_smoke.sh <path-to-ronfire-binary>
set -u

BIN="$1"
SOCK="/tmp/ronfire-plugin-smoke-$$.sock"
TMP="$(mktemp -d /tmp/ronfire-plugin-smoke-root-XXXXXX)"
ROOT="$TMP/www"
CONF="$TMP/ronfire.conf"
LOG="$TMP/server.log"
mkdir "$ROOT"
trap 'kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; rm -f "$SOCK"; rm -rf "$TMP"' EXIT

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

fail() { echo "FAIL: $1" >&2; exit 1; }

BODY=$(curl -s --unix-socket "$SOCK" http://localhost/hello)
[ "$BODY" = 'plugin smoke ok' ] || fail "hello body: $BODY"

CODE=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" http://localhost/missing)
[ "$CODE" = "404" ] || fail "missing code: $CODE"

echo "plugin smoke: ok"
