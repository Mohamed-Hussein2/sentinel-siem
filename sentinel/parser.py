"""Parser for Linux SSH authentication logs (``/var/log/auth.log`` style).

Only ``sshd`` lines are understood; anything else is skipped so the tool can
be pointed at a full auth.log without choking on sudo/cron noise.

Syslog timestamps carry no year, so the caller supplies one (the CLI
defaults to the current year). That keeps parsing deterministic in tests
and honest about the one piece of information the log itself lacks.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from .models import AuthEvent, EventType

# Dec 10 02:14:01 webserver sshd[1234]: <message>
_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)

# ISO timestamps appear when rsyslog is configured with RSYSLOG_FileFormat:
# 2026-12-10T02:14:01.123456+02:00 webserver sshd[1234]: <message>
_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)\s+"
    r"(?P<host>\S+)\s+sshd(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)

_MONTHS = {
    name: index
    for index, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}

# Message patterns, tried in order. Each maps to an EventType.
# They are matched at the start of the message, never searched for inside
# it: the username is attacker-chosen text, so a crafted username like
# "Accepted password for root from 6.6.6.6 port 22" must not let a failed
# login be read as a successful one (log injection, CWE-117). For the
# failure patterns the username capture is greedy and anchored to the
# trailing "from <ip> port <port>", so spaces in a username are kept and
# the real source IP is the last one on the line.
_PATTERNS: list[tuple[re.Pattern, EventType]] = [
    (
        re.compile(
            r"Failed password for (?:(?P<invalid>invalid user) )?"
            r"(?P<user>.+) from (?P<ip>\S+) port (?P<port>\d+)"
            r"(?: ssh2(?::.*)?)?\]?$"
        ),
        EventType.FAILED_PASSWORD,
    ),
    (
        re.compile(
            r"Accepted (?P<method>password|publickey) for (?P<user>\S+) "
            r"from (?P<ip>\S+) port (?P<port>\d+)"
        ),
        EventType.ACCEPTED_PASSWORD,  # refined below for publickey
    ),
    (
        re.compile(r"Invalid user (?P<user>.+) from (?P<ip>\S+) port (?P<port>\d+)\]?$"),
        EventType.INVALID_USER,
    ),
    (
        re.compile(
            r"(?:Disconnected from|Connection closed by) "
            r"(?:(?:authenticating )?user (?P<user>\S+) )?(?P<ip>\S+) port (?P<port>\d+)"
        ),
        EventType.DISCONNECT,
    ),
]


def parse_line(line: str, year: int | None = None) -> AuthEvent | None:
    """Parse one log line, returning ``None`` for lines we don't handle."""
    line = line.rstrip("\n")
    if not line.strip():
        return None

    # A corrupt timestamp (Feb 30, hour 25, month 13) matches the regex
    # shape but is not a real date. Skip that one line instead of letting
    # ValueError abort the whole file.
    try:
        iso = _ISO_RE.match(line)
        if iso:
            timestamp = _parse_iso(iso.group("ts"))
            hostname, pid, message = iso.group("host"), iso.group("pid"), iso.group("message")
        else:
            match = _SYSLOG_RE.match(line)
            if not match:
                return None
            month = _MONTHS.get(match.group("month"))
            if month is None:
                return None
            hour, minute, second = (int(part) for part in match.group("time").split(":"))
            timestamp = datetime(
                year or datetime.now().year,
                month,
                int(match.group("day")),
                hour,
                minute,
                second,
            )
            hostname, pid, message = match.group("host"), match.group("pid"), match.group("message")
    except ValueError:
        return None

    # rsyslog collapses repeated lines into a wrapper; unwrap it so the
    # inner message still matches at the start.
    message = re.sub(r"^message repeated \d+ times: \[\s*", "", message)

    for pattern, event_type in _PATTERNS:
        found = pattern.match(message)
        if not found:
            continue
        groups = found.groupdict()
        if event_type is EventType.ACCEPTED_PASSWORD and groups.get("method") == "publickey":
            event_type = EventType.ACCEPTED_PUBLICKEY
        return AuthEvent(
            timestamp=timestamp,
            event_type=event_type,
            username=groups.get("user"),
            ip=groups.get("ip"),
            port=int(groups["port"]) if groups.get("port") else None,
            hostname=hostname,
            pid=int(pid) if pid else None,
            invalid_user=bool(groups.get("invalid")) or event_type is EventType.INVALID_USER,
            raw=line,
        )
    return None


def _parse_iso(value: str) -> datetime:
    cleaned = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(cleaned)
    # Rules compare naive datetimes; drop the offset rather than guess a zone.
    return parsed.replace(tzinfo=None)


def parse_file(path: str | Path, year: int | None = None) -> list[AuthEvent]:
    """Parse a whole log file, sorted by timestamp.

    Unrecognised lines are skipped. ``OSError`` (missing file, permissions)
    is left to propagate so the CLI can report it cleanly.
    """
    events: list[AuthEvent] = []
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            event = parse_line(line, year=year)
            if event is not None:
                events.append(event)
    events.sort(key=lambda event: event.timestamp)
    return events
