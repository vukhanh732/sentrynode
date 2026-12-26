#!/bin/sh
# Starts the decoy, collector, API and website on this computer only.
#   ./start.sh         start everything
#   ./start.sh stop    stop everything and keep the data
set -e
cd "$(dirname "$0")"
compose="docker compose -f docker-compose.watch.yml"

if [ "$1" = "stop" ]; then
  exec $compose stop -t 5
fi

# A new shared secret on every start. It is never written to a file.
AGENT_TOKEN=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
export AGENT_TOKEN
$compose up -d --build

echo
echo "Checking that the decoy is sealed off..."
sleep 3
if ! decoy/check.sh; then
  $compose stop -t 5
  echo "Stopped everything, because the decoy was not sealed."
  exit 1
fi

cat <<'TEXT'

Ready:
  1. Log in to the decoy:  ssh -p 2222 admin@127.0.0.1    (password: admin)
  2. Run a few commands, then type exit.
  3. Wait about 20 seconds and open http://127.0.0.1:8090

Stop with ./start.sh stop
TEXT
