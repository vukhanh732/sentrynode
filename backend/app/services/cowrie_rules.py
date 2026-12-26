"""The four detection rules for the decoy.

Each rule looks at stored events using the time they happened, not the time
they arrived. A restart or a slow delivery therefore doesn't change the result.
"""

import sqlite3
from datetime import datetime, timedelta
from typing import Any, Dict

TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

# Rule -> (name, ATT&CK technique ID, technique name). IDs checked on attack.mitre.org.
RULES = {
    "ssh_bruteforce": ("Brute force", "T1110.001", "Password Guessing"),
    "login_then_commands": ("Login, then commands", "T1059.004", "Unix Shell"),
    # Not T1110.003 (Password Spraying): that needs evidence that a few
    # passwords were reused, and this rule only counts usernames.
    "many_usernames": ("One source, many usernames", "T1110", "Brute Force"),
    "download_attempt": ("Attempted download", "T1105", "Ingress Tool Transfer"),
}

FAILURES = (
    "SELECT count(*) FROM cowrie_events WHERE srcip = ? AND ts BETWEEN ? AND ?"
    " AND eventtype = 'login_failed' AND auth = 'password'"
)
USERNAMES = (
    "SELECT count(DISTINCT username) FROM cowrie_events WHERE srcip = ? AND ts BETWEEN ? AND ?"
    " AND eventtype IN ('login_failed', 'login_success') AND auth = 'password'"
)


class CowrieRules:
    def __init__(self, threshold: int, window_minutes: int) -> None:
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def run(self, connection: sqlite3.Connection, event: Dict[str, Any]) -> None:
        kind = event["eventtype"]
        if event["auth"] == "password" and kind == "login_failed":
            self._by_source(connection, event, "ssh_bruteforce", FAILURES)
        if event["auth"] == "password" and kind in ("login_failed", "login_success"):
            self._by_source(connection, event, "many_usernames", USERNAMES)
        if kind == "command" and self._logged_in(connection, event):
            self._by_session(connection, event, "login_then_commands")
        if kind in ("download", "download_failed", "upload"):
            self._by_session(connection, event, "download_attempt")

    def _shift(self, ts: str, change: timedelta) -> str:
        return (datetime.strptime(ts, TIME_FORMAT) + change).strftime(TIME_FORMAT)

    def _by_source(self, connection: sqlite3.Connection, event: Dict[str, Any], rule: str, query: str) -> None:
        """Alert when one address reaches the threshold inside the window.

        While the same attack carries on, its alert is updated. Otherwise a
        thousand guesses would raise hundreds of identical alerts.
        """
        ts, srcip = event["ts"], event["srcip"]
        earliest, latest = self._shift(ts, -self.window), self._shift(ts, self.window)
        current = connection.execute(
            "SELECT id, first_ts, last_ts FROM cowrie_alerts WHERE rule = ? AND srcip = ?"
            " AND last_ts >= ? AND first_ts <= ? ORDER BY last_ts DESC LIMIT 1",
            (rule, srcip, earliest, latest),
        ).fetchone()
        if current:
            first, last = min(current["first_ts"], ts), max(current["last_ts"], ts)
            count = connection.execute(query, (srcip, first, last)).fetchone()[0]
            connection.execute(
                "UPDATE cowrie_alerts SET first_ts = ?, last_ts = ?, count = ? WHERE id = ?",
                (first, last, count, current["id"]),
            )
            return
        count = connection.execute(query, (srcip, earliest, ts)).fetchone()[0]
        if count >= self.threshold:
            first = connection.execute(
                "SELECT min(ts) FROM cowrie_events WHERE srcip = ? AND ts BETWEEN ? AND ? AND auth = 'password'",
                (srcip, earliest, ts),
            ).fetchone()[0]
            self._insert(connection, event, rule, first, count)

    def _logged_in(self, connection: sqlite3.Connection, event: Dict[str, Any]) -> bool:
        return bool(
            connection.execute(
                "SELECT 1 FROM cowrie_events WHERE session = ? AND eventtype = 'login_success' AND ts <= ? LIMIT 1",
                (event["session"], event["ts"]),
            ).fetchone()
        )

    def _by_session(self, connection: sqlite3.Connection, event: Dict[str, Any], rule: str) -> None:
        """One alert per session, however many commands or downloads it has."""
        updated = connection.execute(
            "UPDATE cowrie_alerts SET count = count + 1, first_ts = min(first_ts, ?), last_ts = max(last_ts, ?)"
            " WHERE rule = ? AND session = ? AND srcip = ?",
            (event["ts"], event["ts"], rule, event["session"], event["srcip"]),
        ).rowcount
        if not updated:
            self._insert(connection, event, rule, event["ts"], 1)

    def _insert(self, connection: sqlite3.Connection, event: Dict[str, Any], rule: str, first: str, count: int) -> None:
        connection.execute(
            "INSERT INTO cowrie_alerts (rule, technique, srcip, session, first_ts, last_ts, count)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (rule, RULES[rule][1], event["srcip"], event["session"], first, event["ts"], count),
        )
