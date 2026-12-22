#!/usr/bin/env bash
# Smoke test: opens https://wikipedia.org in headless Chromium (Playwright)
# through a freshly built roxy and checks what roxy recorded.
#
# Usage: tests/smoke/run.sh [url]          (needs internet access, node, npm)
# Output: target/smoke/ (config/, log/, screenshot.png, roxy.out, roxy.err)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SMOKE="$ROOT/tests/smoke"
OUT="$ROOT/target/smoke"
PORT="${ROXY_SMOKE_PORT:-18883}"
URL="${1:-https://wikipedia.org}"

cd "$ROOT"
cargo build --release --quiet

if [ ! -d "$SMOKE/node_modules/playwright" ]; then
  (cd "$SMOKE" && npm install --no-audit --no-fund --silent)
fi
(cd "$SMOKE" && npx --no-install playwright install chromium >/dev/null)

rm -rf "$OUT" && mkdir -p "$OUT"
./target/release/roxy -p "$PORT" --config-dir "$OUT/config" --log-dir "$OUT/log" \
  >"$OUT/roxy.out" 2>"$OUT/roxy.err" &
ROXY_PID=$!
trap 'kill $ROXY_PID 2>/dev/null || true' EXIT
for _ in $(seq 50); do
  grep -q "listening" "$OUT/roxy.out" 2>/dev/null && break
  sleep 0.1
done

node "$SMOKE/visit.js" "http://127.0.0.1:$PORT" "$URL" "$OUT/screenshot.png" | tee "$OUT/summary.json"
sleep 1 # let roxy finish writing and decoding bodies

SESSION="$(ls -d "$OUT"/log/127.0.0.1/*/ | head -1)"
fail=0
check() { # description, command...
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  ok    $desc"; else echo "  FAIL  $desc"; fail=1; fi
}
has() { ls "$SESSION" | grep -qE "$1"; }

echo
echo "Checks ($SESSION):"
check "page loaded with HTTP 200"            grep -q '"status": 200' "$OUT/summary.json"
check "no failed browser requests"           grep -q '"failed": \[\]' "$OUT/summary.json"
check "CA generated in config dir"           test -f "$OUT/config/roxy-ca.crt"
check "access.log has 5+ requests"           test "$(wc -l <"$OUT/log/access.log")" -ge 5
check "redirect recorded (.res.301.head)"    has '^0001_wikipedia\.org_443_GET_\.res\.301\.head$'
check "root path is empty in file name"      has '^0002_www\.wikipedia\.org_443_GET_\.req\.head$'
check "page body is .res.200.body.html"      has '_GET_\.res\.200\.body\.html$'
check "page body is decompressed HTML"       grep -qi '<!doctype html' "$SESSION"/0002_*.res.200.body.html
check "image recorded as .png"               has '\.res\.200\.body\.png$'
check "script recorded as .js"               has '\.res\.200\.body\.js$'
check "svg recorded as .svg"                 has '\.res\.200\.body\.svg$'
check "path uses only [A-Za-z0-9-]"          bash -c "! ls '$SESSION' | sed -E 's/^[0-9]{4}_[^_]+_[0-9]+_[A-Z]+_//; s/\..*//' | grep -qE '[^A-Za-z0-9-]'"
echo
echo "Recorded files:"
ls "$SESSION" | sed 's/^/  /'
echo
echo "roxy stderr (some CertificateUnknown alerts are normal here: Chromium does not trust"
echo "the smoke-test CA; real failures show up in the checks above):"
sed 's/^/  /' "$OUT/roxy.err" | head -20

[ "$fail" = 0 ] && echo && echo "SMOKE TEST PASSED" || { echo; echo "SMOKE TEST FAILED"; exit 1; }
