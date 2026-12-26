"""Writes the one JSON file the public website reads.

    python -m app.export_public --out watch.json               # 24-hour delay
    python -m app.export_public --out watch.json --local-test  # your own machine only

Every field is chosen by hand below. Nothing is copied across by default, so a
new database column can't leak just because someone added it.
"""

import argparse
import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import get_settings
from app.services import redact
from app.services.cowrie_rules import RULES, TIME_FORMAT
from app.services.cowrie_store import CowrieStore

DELAY = timedelta(hours=24)
DAYS = 14
TOP_USERNAMES = 8
MAX_SESSIONS = 12
MAX_STEPS = 40
LOGINS = ("login_failed", "login_success")
DOWNLOADS = ("download", "download_failed")


def _step(event: sqlite3.Row, start: datetime) -> Optional[Dict[str, Any]]:
    kind = event["eventtype"]
    step: Dict[str, Any] = {"at": int((datetime.strptime(event["ts"], TIME_FORMAT) - start).total_seconds())}
    if kind in LOGINS:
        if event["auth"] != "password":
            return None
        return {
            **step,
            "kind": "login",
            "username": redact.username(event["username"]),
            "password": redact.password(event["password"]),
            "accepted": kind == "login_success",
        }
    if kind == "command":
        return {**step, "kind": "command", "text": redact.command(event["text"])}
    if kind == "input":
        return {**step, "kind": "command", "text": "[hidden: typed into another program]"}
    if kind in DOWNLOADS:
        return {**step, "kind": "download", "text": redact.command(event["text"])}
    if kind == "upload":
        return {**step, "kind": "upload", "text": redact.command(event["text"])}
    return None


def _session(connection: sqlite3.Connection, row: sqlite3.Row, number: int) -> Dict[str, Any]:
    start = datetime.strptime(row["first_ts"], TIME_FORMAT)
    end = datetime.strptime(row["last_ts"], TIME_FORMAT)
    events = connection.execute("SELECT * FROM cowrie_events WHERE session = ? ORDER BY ts, rowid", (row["session"],))
    steps = [step for step in (_step(event, start) for event in events) if step]
    # Rules that watch a source can involve several sessions from that source.
    alerts = connection.execute(
        "SELECT DISTINCT rule FROM cowrie_alerts WHERE session = :session OR (srcip = :srcip"
        " AND rule IN ('ssh_bruteforce', 'many_usernames') AND first_ts <= :last_ts AND last_ts >= :first_ts)",
        dict(row),
    )
    found = {alert["rule"] for alert in alerts}
    return {
        "id": f"session-{number:02d}",  # our own number, not Cowrie's session ID
        "started_at": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_s": round((end - start).total_seconds()),
        "source": redact.ip(row["srcip"]),
        "alerts": [rule for rule in RULES if rule in found],
        "steps": steps[:MAX_STEPS],
        "steps_omitted": max(0, len(steps) - MAX_STEPS),
    }


def build(store: CowrieStore, mode: str = "live", now: Optional[datetime] = None) -> Dict[str, Any]:
    if mode not in ("live", "sample", "local-test"):
        raise ValueError("unknown mode")
    now = now or datetime.now(timezone.utc)
    cutoff = now if mode == "local-test" else now - DELAY
    first_day = cutoff.date() - timedelta(days=DAYS - 1)
    # A session counts only once all of it is old enough.
    period = {"start": f"{first_day}T00:00:00.000000Z", "end": cutoff.strftime(TIME_FORMAT)}
    eligible = "FROM cowrie_sessions s WHERE s.first_ts >= :start AND s.last_ts <= :end"
    logins = f"{' , '.join(repr(kind) for kind in LOGINS)}"

    with closing(store.connect()) as connection:
        attempts = (
            f"FROM cowrie_events e WHERE e.eventtype IN ({logins}) AND e.auth = 'password'"
            f" AND e.session IN (SELECT s.session {eligible})"
        )
        by_day = dict(
            connection.execute(f"SELECT substr(e.ts, 1, 10), count(*) {attempts} GROUP BY 1", period).fetchall()
        )
        names: Dict[str, int] = {}
        hidden = 0
        for name, count in connection.execute(f"SELECT e.username, count(*) {attempts} GROUP BY 1", period):
            if redact.username(name) is None:
                hidden += count
            else:
                names[name] = count
        ranked = sorted(names.items(), key=lambda item: (-item[1], item[0]))
        rules = dict(
            connection.execute(
                "SELECT rule, count(*) FROM cowrie_alerts WHERE first_ts >= :start AND last_ts <= :end GROUP BY rule",
                period,
            ).fetchall()
        )
        sessions = connection.execute(f"SELECT count(*) {eligible}", period).fetchone()[0]
        got_in = "EXISTS (SELECT 1 FROM cowrie_events e WHERE e.session = s.session AND e.eventtype = 'login_success')"
        accepted = connection.execute(f"SELECT count(*) {eligible} AND {got_in}", period).fetchone()[0]
        tried = (
            "EXISTS (SELECT 1 FROM cowrie_events e WHERE e.session = s.session"
            f" AND e.auth = 'password' AND e.eventtype IN ({logins}))"
        )
        # Most visits never get in, so without this split they'd fill the list.
        recent: List[sqlite3.Row] = []
        for condition, limit in ((got_in, MAX_SESSIONS * 2 // 3), (f"{tried} AND NOT {got_in}", MAX_SESSIONS // 3)):
            recent += connection.execute(
                f"SELECT s.* {eligible} AND {condition} ORDER BY s.first_ts DESC LIMIT {limit}", period
            ).fetchall()
        recent.sort(key=lambda row: row["first_ts"], reverse=True)

        return {
            "schema": 1,
            "mode": mode,
            "delay_hours": 0 if mode == "local-test" else 24,
            "totals": {
                "attempts": sum(by_day.values()),
                "sessions": sessions,
                "accepted": accepted,
                "alerts": sum(rules.values()),
            },
            "daily": [
                {"date": day, "attempts": by_day.get(day, 0)}
                for day in (str(first_day + timedelta(days=i)) for i in range(DAYS))
            ],
            "usernames": [{"name": name, "attempts": count} for name, count in ranked[:TOP_USERNAMES]],
            "usernames_other": sum(count for _, count in ranked[TOP_USERNAMES:]),
            "usernames_hidden": hidden,
            "rules": [
                {
                    "rule": rule,
                    "name": name,
                    "technique": technique,
                    "technique_name": technique_name,
                    "alerts": rules.get(rule, 0),
                }
                for rule, (name, technique, technique_name) in RULES.items()
            ],
            "sessions": [_session(connection, row, i) for i, row in enumerate(recent, 1)],
        }


def to_json(data: Dict[str, Any], decoy_addresses: str = "") -> str:
    """Check the finished text as a whole, and refuse to continue if it looks unsafe."""
    text = json.dumps(data, indent=1, ensure_ascii=True) + "\n"
    if not redact.is_safe(text):
        raise SystemExit("Stopped: the export contains a full IP address or a working link. Nothing was written.")
    for address in filter(None, re.split(r"[\s,]+", decoy_addresses)):
        if address.lower() in text.lower():
            raise SystemExit("Stopped: the export contains the decoy's own address. Nothing was written.")
    return text


def main() -> None:
    parser = argparse.ArgumentParser(description="Write the sanitised file for the public website.")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--local-test", action="store_true", help="skip the 24-hour delay; never publish the result")
    options = parser.parse_args()
    out = options.out.resolve()
    if options.local_test and out.parts[-4:-1] == ("watch", "site", "data"):
        raise SystemExit("Stopped: local test data must not go in the folder that gets published.")
    if not options.local_test and not os.getenv("DECOY_ADDRESSES"):
        raise SystemExit(
            "Stopped: set DECOY_ADDRESSES to the decoy's IP address and hostname so they can be checked for."
        )
    data = build(CowrieStore(get_settings().alert_db_path), "local-test" if options.local_test else "live")
    text = to_json(data, os.getenv("DECOY_ADDRESSES", ""))
    temporary = out.with_name(out.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(out)  # the site never sees a half-written file
    print(f"wrote {out}: {data['totals']}")


if __name__ == "__main__":
    main()
