import json
import re
import sys
from pathlib import Path

import pytest

WATCH = Path(__file__).parents[1]
sys.path.insert(0, str(WATCH))
import build  # noqa: E402
import make_sample  # noqa: E402

SITE = WATCH / "site"
HEAD = "title: {}\ndate: 2027-01-01\ndata: sample\n\n"


def test_markdown_cannot_inject_html():
    page = build.article(HEAD.format("<img src=x>") + "<script>alert(1)</script>\n\n[x](javascript:alert(1))\n\n![x](http://192.0.2.1/a)")
    assert "<script" not in page and "<img" not in page and 'href="javascript' not in page
    assert "&lt;script&gt;" in page


def test_investigation_must_say_what_data_it_uses():
    with pytest.raises(ValueError):
        build.parse("title: x\ndate: 2027-01-01\ndata: real\n\nbody")


def test_published_pages_match_their_sources():
    assert (SITE / "investigations.html").read_text(encoding="utf-8") == build.build()
    assert json.loads((SITE / "data/watch.json").read_text(encoding="utf-8")) == make_sample.build()


def test_sample_data_is_labelled_and_has_no_full_addresses_or_live_links():
    text = (SITE / "data/watch.json").read_text(encoding="utf-8")
    assert json.loads(text)["mode"] == "sample"
    assert not re.search(r"\d+\.\d+\.\d+\.\d+", text) and "http:" not in text and "https:" not in text


def test_sample_totals_add_up():
    data = make_sample.build()
    attempts = data["totals"]["attempts"]
    assert attempts == sum(d["attempts"] for d in data["daily"])
    assert attempts == sum(u["attempts"] for u in data["usernames"]) + data["usernames_hidden"]


@pytest.mark.parametrize("name", ["index.html", "investigations.html"])
def test_every_page_has_a_strict_policy_and_sample_label(name):
    page = (SITE / name).read_text(encoding="utf-8")
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', page)[1]
    assert "default-src 'none'" in policy and "unsafe" not in policy
    assert "Sample data." in page
    assert not re.search(r"<script(?![^>]*\bsrc=)|\son\w+=|\sstyle=", page)


def test_script_never_builds_html_from_text():
    code = re.sub(r"//.*", "", (SITE / "app.js").read_text(encoding="utf-8"))
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\b", code)
