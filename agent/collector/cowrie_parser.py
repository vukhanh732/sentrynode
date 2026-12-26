"""Turns one line of Cowrie's JSON log into a small event for the API.

Everything in these lines may have been typed by an attacker. We only copy
text: nothing here is run, opened or fetched.
"""
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Optional

COMMON_PASSWORDS = frozenset(
    (Path(__file__).parent / "common_passwords.txt").read_text(encoding="utf-8").split()
)

# Cowrie's event name -> ours. Anything not listed is ignored.
EVENT_TYPES = {
    "cowrie.session.connect": "connect",
    "cowrie.session.closed": "closed",
    "cowrie.login.failed": "login_failed",
    "cowrie.login.success": "login_success",
    "cowrie.command.input": "command",
    "cowrie.session.file_download": "download",
    "cowrie.session.file_download.failed": "download_failed",
    "cowrie.session.file_upload": "upload",
}
TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z")
SESSION = re.compile(r"[\w-]{1,64}", re.ASCII)
MAX_TEXT = 2000


def _text(value, limit=MAX_TEXT) -> Optional[str]:
    if not isinstance(value, str):
        return None
    # Broken Unicode would make the whole batch impossible to send.
    return value.encode("utf-8", "replace").decode("utf-8")[:limit]


def parse_cowrie_line(line: bytes) -> Optional[dict]:
    """Return an event, or None if the line is malformed or not one we use."""
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None

    name, session, timestamp = data.get("eventid"), data.get("session"), data.get("timestamp")
    kind = EVENT_TYPES.get(name) if isinstance(name, str) else None
    if not kind or not isinstance(session, str) or not SESSION.fullmatch(session):
        return None
    if not isinstance(timestamp, str) or not TIMESTAMP.fullmatch(timestamp):
        return None
    try:
        srcip = str(ipaddress.ip_address(data.get("src_ip", "")))
    except ValueError:
        return None

    event = {
        "source": "cowrie",
        # The same line always gets the same ID, so the API can drop repeats.
        "eventid": hashlib.sha256(line.strip()).hexdigest(),
        "eventtype": kind,
        "session": session,
        "srcip": srcip,
        "timestamp": timestamp,
    }
    if kind.startswith("login"):
        event["username"] = _text(data.get("username"), 256)
        password = data.get("password")
        event["auth"] = "password" if isinstance(password, str) else "key"
        # Attackers try real people's leaked passwords. Uncommon ones stop here.
        event["password"] = password if isinstance(password, str) and password in COMMON_PASSWORDS else None
    elif kind == "command":
        event["text"] = _text(data.get("input"))
        if data.get("realm"):
            # Typed into another program, such as a new password for "passwd".
            event["eventtype"] = "input"
    elif kind in ("download", "download_failed"):
        event["text"] = _text(data.get("url"))
        if not event["text"]:
            # No address: this is text the attacker saved with ">", not a download.
            event["eventtype"] = "file_written"
    elif kind == "upload":
        event["text"] = _text(data.get("filename"))
    return event
