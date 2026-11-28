#!/usr/bin/env bash
# Capture the demo transcript from the REAL CLI (no hand-edited output).
# Runs from inside a scratch dir with relative paths, so the transcript
# never contains the builder's absolute paths. The fixture server runs
# locally for the demo (fixtures are local files, not real shops).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH=/tmp/skimscan-demo
BIN="$SCRATCH/bin"
rm -rf "$SCRATCH"
mkdir -p "$BIN" "$ROOT/demo"
ln -sf "$ROOT/dist/cli.js" "$BIN/skimscan"
chmod +x "$ROOT/dist/cli.js"
export PATH="$BIN:$PATH"

node "$ROOT/scripts/serve-fixtures.js" > "$SCRATCH/server.log" 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do
  grep -q "fixture server ready" "$SCRATCH/server.log" 2>/dev/null && break
  sleep 0.2
done

OUT="$ROOT/demo/transcript.txt"
cd "$ROOT"
{
  echo "# skimscan demo - real CLI output"
  echo "# (fixtures are local files served by scripts/serve-fixtures.js;"
  echo "#  infohawk-reconstructed and papercut-reconstructed are RECONSTRUCTED"
  echo "#  from public reporting - InfoHawk 27/11/2026, Guardio 22/11/2026."
  echo "#  The number of real cards stolen in either incident is UNKNOWN.)"
  echo ""
  echo "$ skimscan init demo-shop"
  (cd "$SCRATCH" && skimscan init demo-shop)
  echo ""
  echo "$ cd examples/clean-checkout"
  echo "$ skimscan audit http://127.0.0.1:18123/clean-checkout/checkout.html"
  (cd "$ROOT/examples/clean-checkout" && skimscan audit http://127.0.0.1:18123/clean-checkout/checkout.html) || echo "exit: $?"
  echo ""
  echo "$ skimscan audit http://127.0.0.1:18123/infohawk-reconstructed/checkout.html"
  skimscan audit http://127.0.0.1:18123/infohawk-reconstructed/checkout.html || echo "exit: $?"
  echo ""
  echo "$ skimscan audit --desktop --json http://127.0.0.1:18123/infohawk-reconstructed/checkout.html > baseline.json"
  skimscan audit --desktop --json http://127.0.0.1:18123/infohawk-reconstructed/checkout.html > "$SCRATCH/baseline.json" || echo "exit: $?"
  echo "$ skimscan diff --baseline baseline.json http://127.0.0.1:18123/infohawk-reconstructed/checkout.html"
  (cd "$SCRATCH" && skimscan diff --baseline baseline.json http://127.0.0.1:18123/infohawk-reconstructed/checkout.html) || echo "exit: $?"
} > "$OUT" 2>&1

echo "transcript written: $OUT ($(wc -l < "$OUT") lines)"
