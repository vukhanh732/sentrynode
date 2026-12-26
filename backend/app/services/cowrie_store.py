"""Private storage for decoy sessions, events and alerts.

These tables are separate from the "alerts" table on purpose: that one is
public through GET /api/alerts, and decoy data must never be.
"""

import ipaddress
import re
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List

from app.services.cowrie_rules import CowrieRules

EVENT_TYPES = {
    "connect",
    "closed",
    "login_failed",
    "login_success",
    "command",
    "input",
    "download",
    "download_failed",
    "file_written",
    "upload",
}
EVENT_ID = re.compile(r"[0-9a-f]{64}")
SESSION = re.compile(r"[\w-]{1,64}", re.ASCII)
TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cowrie_sessions (
    session TEXT PRIMARY KEY,
    srcip TEXT NOT NULL,
    first_ts TEXT NOT NULL,
    last_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cowrie_events (
    event_id TEXT PRIMARY KEY,
    session TEXT NOT NULL REFERENCES cowrie_sessions(session),
    srcip TEXT NOT NULL,
    eventtype TEXT NOT NULL,
    ts TEXT NOT NULL,
    auth TEXT,
    username TEXT,
    password TEXT,
    text TEXT
);
CREATE INDEX IF NOT EXISTS cowrie_events_by_ip ON cowrie_events (srcip, ts);
CREATE INDEX IF NOT EXISTS cowrie_events_by_session ON cowrie_events (session, ts);
CREATE TABLE IF NOT EXISTS cowrie_alerts (
    id INTEGER PRIMARY KEY,
    rule TEXT NOT NULL,
    technique TEXT NOT NULL,
    srcip TEXT NOT NULL,
    session TEXT NOT NULL,
    first_ts TEXT NOT NULL,
    last_ts TEXT NOT NULL,
    count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS cowrie_alerts_by_ip ON cowrie_alerts (rule, srcip, last_ts);
"""


def normalise_time(value: str) -> str:
    """Always six decimal places, so that sorting as text is sorting by time."""
    if "." not in value:
        value = value.replace("Z", ".0Z")
    return datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT)


def validate_cowrie_event(event: Dict[str, Any]) -> None:
    """Raise ValueError unless the event is exactly the shape we store."""
    for key, limit in (("eventid", 64), ("session", 64), ("eventtype", 32), ("srcip", 45), ("timestamp", 32)):
        value = event.get(key)
        if not isinstance(value, str) or len(value) > limit:
            raise ValueError(f"{key} is missing or too long")
    for key, limit in (("username", 256), ("password", 64), ("text", 2000), ("auth", 16)):
        value = event.get(key)
        if value is not None and (not isinstance(value, str) or len(value) > limit):
            raise ValueError(f"{key} must be text of at most {limit} characters")
    if not EVENT_ID.fullmatch(event["eventid"]) or not SESSION.fullmatch(event["session"]):
        raise ValueError("eventid or session has the wrong format")
    if event["eventtype"] not in EVENT_TYPES:
        raise ValueError("unknown eventtype")
    ipaddress.ip_address(event["srcip"])
    normalise_time(event["timestamp"])


class CowrieStore:
    def __init__(self, path: str, threshold: int = 5, window_minutes: int = 10) -> None:
        self.path = path
        self.rules = CowrieRules(threshold, window_minutes)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as connection:
            connection.executescript(SCHEMA)

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        return connection

    def add(self, events: Iterable[Dict[str, Any]]) -> int:
        """Store new events and run the rules on them. Returns how many were new.

        It all happens in one transaction: if anything fails, nothing is kept,
        and the collector can safely send the whole batch again.
        """
        new = 0
        with closing(self.connect()) as connection, connection:
            for event in events:
                row = {
                    "event_id": event["eventid"],
                    "session": event["session"],
                    "srcip": event["srcip"],
                    "eventtype": event["eventtype"],
                    "ts": normalise_time(event["timestamp"]),
                    **{key: event.get(key) for key in ("auth", "username", "password", "text")},
                }
                connection.execute(
                    "INSERT INTO cowrie_sessions VALUES (:session, :srcip, :ts, :ts) ON CONFLICT (session) DO UPDATE"
                    " SET first_ts = min(first_ts, excluded.first_ts), last_ts = max(last_ts, excluded.last_ts)",
                    row,
                )
                added = connection.execute(
                    "INSERT OR IGNORE INTO cowrie_events VALUES"
                    " (:event_id, :session, :srcip, :eventtype, :ts, :auth, :username, :password, :text)",
                    row,
                ).rowcount
                # A repeat adds no row, so it can't be counted twice by a rule.
                if added:
                    new += 1
                    self.rules.run(connection, row)
        return new

    def alerts(self) -> List[Dict[str, Any]]:
        with closing(self.connect()) as connection:
            return [dict(row) for row in connection.execute("SELECT * FROM cowrie_alerts ORDER BY id")]
