import asyncio
import json
import logging
from pathlib import Path

import httpx
import pytest

from collector.config import AgentConfig
from collector.cowrie_parser import COMMON_PASSWORDS, parse_cowrie_line
from collector.durable_tailer import DurableTailer, make_deliver
from collector.shipper import LogShipper

LOG = logging.getLogger("test")


def line(eventid="cowrie.command.input", **fields):
    data = {"eventid": eventid, "session": "abc123", "src_ip": "203.0.113.9",
            "dst_ip": "192.0.2.50", "timestamp": "2026-12-26T09:04:13.604040Z", **fields}
    return json.dumps(data).encode() + b"\n"


@pytest.mark.parametrize("eventid,fields,kind", [
    ("cowrie.session.connect", {}, "connect"),
    ("cowrie.session.closed", {}, "closed"),
    ("cowrie.login.failed", {"username": "root", "password": "x"}, "login_failed"),
    ("cowrie.login.success", {"username": "root", "password": "x"}, "login_success"),
    ("cowrie.command.input", {"input": "id"}, "command"),
    ("cowrie.command.input", {"input": "newpass", "realm": "passwd"}, "input"),
    ("cowrie.session.file_download", {"url": "http://192.0.2.1/a"}, "download"),
    ("cowrie.session.file_download", {"destfile": "/tmp/x"}, "file_written"),
    ("cowrie.session.file_download.failed", {"url": "http://192.0.2.1/a"}, "download_failed"),
    ("cowrie.session.file_upload", {"filename": "a.sh"}, "upload"),
])
def test_parses_each_event_and_keeps_time_and_session(eventid, fields, kind):
    event = parse_cowrie_line(line(eventid, **fields))
    assert event["eventtype"] == kind
    assert event["timestamp"] == "2026-12-26T09:04:13.604040Z"
    assert event["session"] == "abc123"
    assert "192.0.2.50" not in json.dumps(event)  # the decoy's own address


def test_uncommon_password_never_leaves_the_collector():
    event = parse_cowrie_line(line("cowrie.login.failed", username="ann", password="Real-Person-77", message="[ann/Real-Person-77]"))
    assert event["password"] is None and "Real-Person-77" not in json.dumps(event)
    assert parse_cowrie_line(line("cowrie.login.failed", username="a", password="123456"))["password"] == "123456"


def test_key_logins_are_marked_so_they_are_not_counted_as_password_guesses():
    assert parse_cowrie_line(line("cowrie.login.failed", username="a", fingerprint="x"))["auth"] == "key"


@pytest.mark.parametrize("bad", [
    b"", b"\n", b"not json\n", b"[1]\n", b'{"eventid": "cowrie.login.fai\n', b"\xff\xfe\n", b"[" * 100000,
    line("cowrie.client.kex"), line(src_ip="nonsense"), line(session=None), line(session="../x"),
    line(timestamp="yesterday"), line(eventid=["x"]),
])
def test_malformed_or_unused_lines_are_ignored(bad):
    assert parse_cowrie_line(bad) is None


def test_hostile_text_is_kept_as_plain_sendable_text():
    event = parse_cowrie_line(line(input="<script>alert(1)</script> \ud800" + "a" * 5000))
    assert event["text"].startswith("<script>alert(1)</script> ?") and len(event["text"]) == 2000
    json.dumps(event, ensure_ascii=False).encode("utf-8")


def test_both_password_lists_match():
    root = Path(__file__).parents[2]
    assert set((root / "backend/app/data/common_passwords.txt").read_text().split()) == COMMON_PASSWORDS


class Api:
    def __init__(self):
        self.up, self.got = True, []

    async def deliver(self, events):
        if self.up:
            self.got += [e["text"] for e in events]
        return self.up


def tailer(tmp_path, api):
    return DurableTailer(str(tmp_path / "cowrie.json"), str(tmp_path / "state"), parse_cowrie_line, api.deliver, LOG)


def drain(t):
    async def run():
        while await t.poll():
            pass
    asyncio.run(run())


def cmd(text):
    return line(input=text)


def test_reads_existing_lines_and_resumes_after_restart(tmp_path):
    log, api = tmp_path / "cowrie.json", Api()
    log.write_bytes(cmd("1") + b"garbage\n" + cmd("2"))
    drain(tailer(tmp_path, api))
    log.open("ab").write(cmd("3"))
    drain(tailer(tmp_path, api))
    assert api.got == ["1", "2", "3"]


def test_rotation_loses_nothing(tmp_path):
    log, api = tmp_path / "cowrie.json", Api()
    log.write_bytes(cmd("1"))
    t = tailer(tmp_path, api)
    drain(t)
    log.open("ab").write(cmd("2"))
    log.rename(tmp_path / "cowrie.json.2026-12-26")
    log.write_bytes(cmd("3"))
    drain(t)
    assert api.got == ["1", "2", "3"]


def test_half_written_line_waits(tmp_path):
    log, api = tmp_path / "cowrie.json", Api()
    whole = cmd("2")
    log.write_bytes(cmd("1") + whole[:20])
    t = tailer(tmp_path, api)
    drain(t)
    assert api.got == ["1"]
    log.open("ab").write(whole[20:])
    drain(t)
    assert api.got == ["1", "2"]


def test_failed_delivery_is_sent_again(tmp_path):
    (tmp_path / "cowrie.json").write_bytes(cmd("1"))
    api = Api()
    api.up = False
    t = tailer(tmp_path, api)
    drain(t)
    api.up = True
    drain(t)
    assert api.got == ["1"]


def test_oversized_line_does_not_block_later_ones(tmp_path):
    (tmp_path / "cowrie.json").write_bytes(cmd("1") + b"x" * 2_500_000 + b"\n" + cmd("2"))
    api = Api()
    drain(tailer(tmp_path, api))
    assert api.got == ["1", "2"]


def test_one_rejected_event_does_not_block_the_rest():
    got = []

    def handler(request):
        texts = [e["text"] for e in json.loads(request.content)["events"]]
        if "bad" in texts:
            return httpx.Response(422)
        got.extend(texts)
        return httpx.Response(200)

    async def run():
        shipper = LogShipper(AgentConfig())
        shipper.http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        return await make_deliver(shipper, LOG)([{"text": t} for t in ("a", "b", "bad", "c")])

    assert asyncio.run(run()) and got == ["a", "b", "c"]
