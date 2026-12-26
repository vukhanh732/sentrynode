# SentryNode

A Python log collector and FastAPI detection API. SSH failures and suspicious HTTP requests become structured alerts that can be investigated through the API.

[Live API documentation](https://sentrynode-backend.onrender.com/docs) · [Alerts feed](https://sentrynode-backend.onrender.com/api/alerts) · [Portfolio case study](https://security-vu.netlify.app/sentrynode.html)

The public demo shows sample alerts and may take time to wake up. To send your own events, run the API locally with an agent token. The Render demo uses temporary storage.

## Live Attack Watch

A decoy SSH server records what visitors type, SentryNode detects the attacks, and a static site shows the result.

[Open the site](https://vukhanh732.github.io/sentrynode/) or [read an investigation](https://vukhanh732.github.io/sentrynode/investigations.html). It shows **sample data only**: I made up the attacks, then ran them through the real parser, rules and export. The decoy has never been open to the internet.

```mermaid
flowchart LR
  V[Visitor] -->|port 2222| R[Relay]
  subgraph sealed [Sealed network: no way out]
    C[Cowrie decoy]
  end
  R --> C
  C -->|JSON log| L[(Log volume)]
  L -->|read-only| K[Collector]
  subgraph private [Private network]
    K -->|token| A[API and rules]
    A --> D[(SQLite)]
  end
  D --> E[Export: hide, shorten, delay]
  E -->|one JSON file| S[Static site]
```

### Run it

You need Docker with Compose 2.20 or later, and an SSH client.

```bash
./start.sh                      # builds, starts and checks that the decoy is sealed
ssh -p 2222 admin@127.0.0.1     # password: admin
```

Type a few commands, then `exit`. About 20 seconds later the session appears at <http://127.0.0.1:8090>. SSH may warn that the host key changed, because the decoy makes new keys when it's recreated.

`./start.sh stop` stops everything and keeps the data. `docker compose -f docker-compose.watch.yml down -v` deletes the data too, including the raw logs.

### Detection rules

| Rule | Fires when | ATT&CK |
| --- | --- | --- |
| Brute force | 5 failed passwords from one address in 10 minutes | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| One source, many usernames | 5 different usernames from one address in 10 minutes | [T1110](https://attack.mitre.org/techniques/T1110/) |
| Login, then commands | A command runs after a successful login | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| Attempted download | `wget`, `curl` or similar is tried, or a file is uploaded | [T1105](https://attack.mitre.org/techniques/T1105/) |

Rules use the time an event happened, not when it arrived. A continuing attack updates one alert instead of raising many.

### Threat model

| Risk | What reduces it |
| --- | --- |
| Someone breaks out of Cowrie | Its network has no route out. It runs without root, extra privileges, a writable system or the Docker socket. `decoy/check.sh` tests the network. |
| The decoy is used to attack others | No outbound traffic, and SSH forwarding is off |
| Someone floods it | Limits on memory, CPU, processes, connections and upload size |
| Attacker text runs in a visitor's browser | It's added as plain text only, and a Content Security Policy blocks inline scripts |
| Decoy data leaks through `/api/alerts` | It's kept in separate tables that no API route reads |
| A real person's password is published | The collector drops passwords that aren't on a short common list, and the export checks again |
| An odd event stops collection | The collector skips malformed lines and any single event the API rejects |
| Events are lost or counted twice | The collector saves its place only after delivery, and the API drops repeats |

### Known limits

- The relay isn't sealed. It can reach the internet and this computer, so it's small and never interprets traffic.
- Redaction can't catch every trick, such as an address built from shell variables. Read each export before publishing it.
- Cowrie's raw log holds full IP addresses and every password until you delete it. The private database holds full IP addresses and commands.
- Nothing deletes old data automatically, and a long flood could fill the disk.
- An attacker who changes address often won't trigger the two rules that count by address.
- Cowrie is a simulation, and some attackers will recognise it.
- SFTP uploads are recorded, but appear to fail for the visitor. I haven't found out why.
- An IP address shows where traffic came from, not who sent it.

Read [docs/GO-LIVE.md](docs/GO-LIVE.md) before hosting the decoy anywhere.

### Work on it

```bash
pip install -r backend/requirements.txt -r agent/requirements.txt -r watch/requirements.txt
(cd backend && python -m pytest tests/unit -q)
(cd agent && python -m pytest tests -q)
python -m pytest watch/tests -q

python watch/make_sample.py     # rebuild the sample data
python watch/build.py           # rebuild the investigations page
git subtree push --prefix watch/site origin gh-pages   # publish committed changes
```

To write an investigation, copy `watch/investigations/_template.md`, remove the underscore from its name, fill it in and run `watch/build.py`.

## Working request path

```text
SSH / nginx log files
    → Python collector → bounded HTTP batches
    → FastAPI validation and rate limits
    → detection rules → SQLite alert history

IP reputation endpoint → AbuseIPDB → optional Redis cache
```

- The collector watches SSH and nginx logs and sends batches of up to 500 events.
- Rules detect SSH brute force and suspicious HTTP requests.
- A separate IP reputation endpoint uses AbuseIPDB and an optional Redis cache.

The Compose setup starts the API and Redis. RabbitMQ, Elasticsearch, InfluxDB and Grafana are not connected to the request path.

## Run the API locally

Python 3.10+:

```bash
git clone https://github.com/vukhanh732/sentrynode.git
cd sentrynode
python3 -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements.txt
cd backend
export AGENT_TOKEN='replace-with-a-private-random-secret'
export ALERT_DB_PATH=data/alerts.sqlite3
DEMOMODE=true uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000/docs>. Redis is optional. Set `ABUSEIPDBAPIKEY` for real reputation lookups; without it, the API labels results as unverified. See [`.env.example`](.env.example) for settings.

Try ingestion against your local instance:

```bash
curl -X POST http://127.0.0.1:8000/api/logs \
  -H 'Content-Type: application/json' \
  -H "X-Agent-Token: $AGENT_TOKEN" \
  -d '{"agentid":"local-demo","hostname":"web-01","events":[{"source":"nginx","httpmethod":"GET","httppath":"/../../etc/passwd","srcip":"192.0.2.10"}]}'
curl http://127.0.0.1:8000/api/alerts
```

For the local Docker demo, copy `.env.example` to `.env`, set a private `AGENT_TOKEN`, and run `docker compose up -d --build`. The named SQLite volume keeps alert history across container restarts; `docker compose down -v` removes it.

## Collector and delivery behavior

From the repository root, with the virtual environment active:

```bash
pip install -r agent/requirements.txt
cd agent
BACKEND_URL=http://127.0.0.1:8000 python -m collector.main
```

The default watch paths are `/var/log/auth.log` and `/var/log/nginx/access.log`; configure them in [`AgentConfig`](agent/collector/config.py) for your host. The process needs read access to those files.

The shipper retries the same payload after temporary failures:

| Condition | Delivery behavior |
| --- | --- |
| Transport error, HTTP 408 / 429 / 5xx | Initial attempt plus at most five retries |
| Retry delay | 1, 2, 4, 8, 16 seconds; numeric `Retry-After` is capped at 30 seconds |
| Other HTTP errors | Fail immediately |
| More than 500 events | Send sequential chunks, stopping if a chunk fails |
| Task cancellation | Propagate cancellation |

For SSH and nginx logs there is no disk spool. Batches can be lost after retries or duplicated after an ambiguous timeout. The API rejects missing or invalid agent tokens.

## Verify

From the repository root with backend dependencies installed:

```bash
(cd backend && python -m pytest tests/unit -q)
(cd agent && python -m pytest tests -q)
```

Tests cover detection, authentication, alert persistence, reputation failures, collector parsing and delivery retries. HTTP delivery tests use mocked transports. Integration tests under `backend/tests/integration` require running services.

## Scope and next work

Alert history is stored in SQLite. Detection windows reset on restart. This project has not been tested at production scale.
