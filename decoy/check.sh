#!/bin/sh
# Proves the decoy can't reach anything outside. Run it while the decoy is up.
cd "$(dirname "$0")" || exit 1
probe() { docker compose exec -T "$1" /cowrie/cowrie-env/bin/python3 - < check_isolation.py; }

echo "== Control: the relay, which is allowed out. Expect LEAK lines."
if probe relay; then
  echo "FAILED: the check found no way out of the relay, so it proves nothing."
  exit 1
fi
echo "== Cowrie. Every line must say blocked."
if probe cowrie; then echo "PASSED: the decoy is sealed."; else echo "FAILED: see above."; exit 1; fi
