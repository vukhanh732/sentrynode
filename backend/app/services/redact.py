"""Makes attacker text safe to publish.

The rule is "when in doubt, hide it". Automatic redaction can't catch every
trick, so docs/GO-LIVE.md also says to read each export before publishing it.
"""

import ipaddress
import re
from pathlib import Path
from typing import Optional

DATA = Path(__file__).parents[1] / "data"
COMMON_PASSWORDS = frozenset((DATA / "common_passwords.txt").read_text(encoding="utf-8").split())
COMMON_USERNAMES = frozenset((DATA / "common_usernames.txt").read_text(encoding="utf-8").split())

MAX_COMMAND = 300
FILE_ENDINGS = set(
    "sh py pl rb js php txt log conf cfg json xml yml yaml html htm bin elf so gz tgz tar zip bz2 xz".split()
)

IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}(?!\d)")
IPV6 = re.compile(r"(?<![\w:])(?=[0-9a-f:.]*:[0-9a-f:.]*:)[0-9a-f:]{3,}[0-9a-f:.]*", re.I)
URL = re.compile(r"\b([a-z][a-z0-9+.-]*)://([^\s/'\"<>|;&?#)]*)([^\s'\"<>|;&?#)]*)([?#][^\s'\"<>|;&)]*)?", re.I)
DOMAIN = re.compile(r"(?<![\w.@/\[-])((?:[a-z0-9_-]+\.)+)([a-z][a-z0-9-]{1,23})(?![\w\]])", re.I)
EMAIL = re.compile(r"[^\s'\"<>|;&=:]+@[^\s'\"<>|;&]+")
SSH_KEY = re.compile(r"\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+|sk-\S+@openssh\.com)\s+[^'\"|;&>]*", re.I)
LONG_VALUE = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
BIG_NUMBER = re.compile(r"(?<![\w.])(?:0x[0-9a-f]{6,}|\d{8,})(?![\w.])", re.I)
ENCODED = re.compile(r"(?:\\+x[0-9a-f]{2}|%[0-9a-f]{2}|\\+[0-7]{3}|\\+u[0-9a-f]{4})", re.I)
HARMLESS = re.compile(r"/etc/(?:passwd|shadow)\b|\bch(?:own|grp)\s+(?:-\w+\s+)*[\w.-]+:[\w.-]*")
SECRET = re.compile(
    r"passw|\bpasswd\b|\bpwd\s*=|secret|token|api.?key|private.?key|credential|authorization|bearer|sshpass"
    r"|\bIDENTIFIED\b|useradd|usermod|openssl|BEGIN [A-Z ]*KEY|(?:^|\s)-(?:u|p)\s*\S|--(?:user|pass)"
    r"|(?:^|[\s'\"=])[\w.-]+:[^\s:/'\"]{2,}",
    re.I,
)
UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")


def username(value: Optional[str]) -> Optional[str]:
    """People sometimes type a password or email address as the username."""
    return value if value in COMMON_USERNAMES else None


def password(value: Optional[str]) -> Optional[str]:
    return value if value in COMMON_PASSWORDS else None


def ip(value: str) -> str:
    """203.0.113.9 -> 203.0.113.x"""
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is None:
            return ":".join(address.exploded.split(":")[:3]) + "::x"
        address = address.ipv4_mapped
    return ".".join(str(address).split(".")[:3]) + ".x"


def _host(host: str) -> str:
    if "@" in host:
        return "[address hidden]"
    name, _, port = host.partition(":")
    if IPV4.fullmatch(name):
        name = ip_in_text(name).replace(".", "[.]")
    elif re.fullmatch(r"(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*", name, re.I):
        name = name.replace(".", "[.]")
    else:
        return "[address hidden]"  # an address written as one number, IPv6, or something odd
    return name + (f":{port}" if port.isdigit() else "")


def _url(match: "re.Match[str]") -> str:
    scheme, host, path, query = match.groups()
    scheme = re.sub("tt", "xx", scheme, count=1, flags=re.I) if scheme.lower().startswith("http") else scheme[0] + "xx"
    return f"{scheme}://{_host(host)}{path}{'?[hidden]' if query else ''}"


def ip_in_text(text: str) -> str:
    return IPV4.sub(r"\1.\2.\3.x", text)


def _domain(match: "re.Match[str]") -> str:
    if match[2].lower() in FILE_ENDINGS and match[1].count(".") == 1:
        following = match.string[match.end() : match.end() + 1]
        if following not in ("/", ":"):
            return match[0]  # a file name such as setup.sh
    return match[0].replace(".", "[.]")


def command(value: Optional[str]) -> str:
    """Return a safe version of a command, or a short note if it can't be made safe."""
    text = UNPRINTABLE.sub(" ", value or "").strip()
    if not text:
        return "[empty command]"
    if len(text) >= 2000:
        return "[hidden: command too long]"
    if ENCODED.search(text) or re.search(r"\\\n|\$'", text):
        return "[hidden: contains encoded text]"
    text = SSH_KEY.sub("[SSH key hidden]", text)
    # Look for secrets with addresses removed, so "host:80" isn't mistaken for one.
    if SECRET.search(HARMLESS.sub("", IPV6.sub("", IPV4.sub("", URL.sub("", text))))):
        return "[hidden: may contain a password or key]"

    text = URL.sub(_url, text)
    text = EMAIL.sub("[address hidden]", text)
    text = ip_in_text(text)
    text = IPV6.sub("[address hidden]", text)
    text = DOMAIN.sub(_domain, text)
    text = LONG_VALUE.sub("[long value hidden]", text)
    text = BIG_NUMBER.sub("[number hidden]", text)
    if len(text) > MAX_COMMAND:
        text = text[:MAX_COMMAND].rstrip() + "…"
    return text if is_safe(text) else "[hidden: could not be made safe]"


def is_safe(text: str) -> bool:
    """A last, independent check for full addresses and working links."""
    return not (
        re.search(r"\d{1,3}(?:\.\d{1,3}){3}", text) or re.search(r"\b(?:https?|ftps?|tftp|sftp)://", text, re.I)
    )
