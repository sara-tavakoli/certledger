#!/usr/bin/env bash
# Run the full demo without Docker: a local chain, seeded certificates and the verifier page.
# Needs Foundry (anvil) and Python 3.10+. Stop with Ctrl-C.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -e "cli[dev]"
fi

anvil --silent --port 8545 &
ANVIL=$!
trap 'kill $ANVIL $WEB 2>/dev/null || true' EXIT INT TERM
WEB=""

.venv/bin/python -m certledger.demo --rpc-url http://127.0.0.1:8545 --samples demo/samples --out web/runtime
.venv/bin/python -m http.server 8080 --bind 127.0.0.1 --directory web >/dev/null 2>&1 &
WEB=$!
echo
echo "Verifier running at http://localhost:8080  (Ctrl-C to stop)"
wait $ANVIL
