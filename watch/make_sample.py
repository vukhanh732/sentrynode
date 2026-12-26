"""Writes the sample data the public site shows.

The attacks are invented here, as Cowrie log lines. Everything after that is
the real code: the collector's parser, the detection rules and the export.
Addresses come from ranges reserved for documentation (RFC 5737).
"""
import json
import random
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "agent"), str(ROOT / "backend")]

from app import export_public  # noqa: E402
from app.services.cowrie_store import CowrieStore, validate_cowrie_event  # noqa: E402
from collector.cowrie_parser import parse_cowrie_line  # noqa: E402

OUT = ROOT / "watch" / "site" / "data" / "watch.json"
NOW = datetime(2026, 12, 25, 23, 59, 59, tzinfo=timezone.utc)
FIRST_DAY = datetime(2026, 12, 11, tzinfo=timezone.utc)
VISITS = [14, 19, 12, 17, 35, 24, 15, 18, 14, 46, 29, 17, 15, 20]
NAMES = ["root"] * 11 + ["admin"] * 4 + ["ubuntu", "ubuntu", "test", "test", "user", "oracle", "postgres", "git", "pi", "x-odd"]
GUESSES = ["123456", "admin", "root", "12345678", "qwerty", "1234", "test", "not-a-common-one", "another-odd-one"]


class Log:
    def __init__(self):
        self.lines, self.sessions = [], 0

    def visit(self, start, ip, steps):
        """steps: (seconds, event name, fields)"""
        self.sessions += 1
        session = f"{self.sessions:012x}"
        last = steps[-1][0] if steps else 0
        for at, name, fields in [(0, "session.connect", {}), *steps, (last + 1, "session.closed", {})]:
            stamp = (start + timedelta(seconds=at)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            data = {"eventid": f"cowrie.{name}", "session": session, "src_ip": ip, "timestamp": stamp, **fields}
            self.lines.append((stamp, json.dumps(data).encode()))


def bad(at, username, password):
    return at, "login.failed", {"username": username, "password": password}


def good(at, username, password):
    return at, "login.success", {"username": username, "password": password}


def cmd(at, text):
    return at, "command.input", {"input": text}


def chosen_visits(log):
    """A few hand-written sessions, so each rule has a clear example to read."""
    link = "http://198.51.100.7/setup.sh"
    log.visit(datetime(2026, 12, 24, 3, 12, 8, tzinfo=timezone.utc), "203.0.113.24", [
        bad(1, "root", "123456"), bad(3, "root", "root"), bad(5, "root", "12345678"), bad(7, "root", "qwerty"),
        bad(9, "root", "not-a-common-one"), good(12, "root", "password"), cmd(14, "uname -a"),
        cmd(17, "cat /proc/cpuinfo | grep model"), cmd(23, f"wget {link}"),
        (24, "session.file_download.failed", {"url": link}),
    ])
    log.visit(datetime(2026, 12, 24, 23, 10, 55, tzinfo=timezone.utc), "198.51.100.81", [
        bad(1, "ubuntu", "ubuntu"), bad(4, "oracle", "oracle"), bad(7, "postgres", "postgres"), bad(11, "test", "test"),
        bad(15, "git", "123456"), bad(19, "user", "not-a-common-one"), bad(24, "x-odd", "another-odd-one"),
    ])
    log.visit(datetime(2026, 12, 22, 9, 5, 31, tzinfo=timezone.utc), "192.0.2.140", [
        good(2, "admin", "admin"), cmd(9, "id"), cmd(21, "ls -la /home"), cmd(38, 'echo "root:made-up" | chpasswd'),
        cmd(60, "exit"),
    ])
    log.visit(datetime(2026, 12, 20, 22, 17, 2, tzinfo=timezone.utc), "203.0.113.77", [
        good(1, "root", "admin"), cmd(6, "echo '<script>alert(\"hello\")</script>' > /var/www/html/index.html"),
    ])
    log.visit(datetime(2026, 12, 18, 14, 51, 44, tzinfo=timezone.utc), "198.51.100.12", [
        good(2, "root", "password"), (6, "session.file_upload", {"filename": "update.sh"}),
        cmd(8, "chmod +x update.sh; ./update.sh"),
    ])


def build():
    pick = random.Random(7)  # fixed, so the file is the same every time
    log = Log()
    chosen_visits(log)
    for day, visits in enumerate(VISITS):
        for _ in range(visits):
            start = FIRST_DAY + timedelta(days=day, seconds=pick.randrange(86000))
            ip = pick.choice(["192.0.2", "198.51.100", "203.0.113"]) + f".{pick.randrange(1, 255)}"
            tries, name = pick.choice([1, 1, 2, 3, 3, 4, 6, 14]), pick.choice(NAMES)
            log.visit(start, ip, [bad(1 + i * 3, name, pick.choice(GUESSES)) for i in range(tries)])

    events = [parse_cowrie_line(line) for _, line in sorted(log.lines)]
    for event in events:
        validate_cowrie_event(event)
    with tempfile.TemporaryDirectory() as folder:
        store = CowrieStore(str(Path(folder) / "sample.sqlite3"))
        store.add(events)
        return export_public.build(store, mode="sample", now=NOW)


if __name__ == "__main__":
    result = build()
    OUT.write_text(export_public.to_json(result), encoding="utf-8")
    print(f"wrote {OUT}: {result['totals']}")
