"""Turns the Markdown files in watch/investigations into one web page.

Needs markdown-it-py (pip install -r watch/requirements.txt). Raw HTML in the
Markdown is shown as text, so pasted attacker text can't become part of the page.
"""
import re
from html import escape
from pathlib import Path

from markdown_it import MarkdownIt

HERE = Path(__file__).parent
LABELS = {"sample": "Based on sample data", "recorded": "Based on recorded data"}
EMPTY = """<div class="prose"><p>I haven’t published an investigation yet. Each one will answer the same six questions:</p>
<ol><li><b>What happened?</b> A short timeline.</li><li><b>What’s the evidence?</b> The log lines that support it.</li>
<li><b>What’s the verdict?</b> How serious it was, and why.</li><li><b>Which ATT&amp;CK technique fits?</b> And why that one.</li>
<li><b>What should a defender do?</b> Practical steps for a real server.</li><li><b>What am I unsure of?</b> Gaps, and other explanations.</li></ol></div>"""


def parse(text):
    """Split the 'key: value' lines at the top from the Markdown below."""
    head, _, body = text.partition("\n\n")
    fields = dict(re.findall(r"^(\w+):\s*(.+)$", head, re.M))
    missing = {"title", "date", "data"} - fields.keys()
    if missing or fields["data"] not in LABELS:
        raise ValueError(f"check the lines at the top of the file (missing: {sorted(missing)}, data: sample or recorded)")
    return fields, re.sub(r"<!--.*?-->", "", body, flags=re.S)


def article(text):
    fields, body = parse(text)
    # Images are off so a pasted link can't make a visitor's browser fetch it.
    markdown = MarkdownIt("commonmark", {"html": False}).disable("image")
    html = re.sub(r"(</?h)2>", r"\g<1>3>", markdown.render(body))
    # Long log lines scroll sideways on phones, so keyboards must be able to reach them.
    html = html.replace("<pre>", '<pre tabindex="0">')
    return (
        f'<article class="case"><h2>{escape(fields["title"])}</h2>'
        f'<p class="small">{escape(fields["date"])} · {LABELS[fields["data"]]}</p><div class="prose">{html}</div></article>'
    )


def build(folder=HERE / "investigations"):
    files = sorted((f for f in folder.glob("*.md") if not f.name.startswith("_")), reverse=True)
    content = "\n".join(article(f.read_text(encoding="utf-8")) for f in files) or EMPTY
    return (HERE / "investigations.template.html").read_text(encoding="utf-8").replace("{{content}}", content)


if __name__ == "__main__":
    (HERE / "site" / "investigations.html").write_text(build(), encoding="utf-8")
    print("wrote watch/site/investigations.html")
