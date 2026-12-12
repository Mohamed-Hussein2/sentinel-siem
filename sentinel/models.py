"""Data models shared by the parser, detection rules, and reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum


class EventType(str, Enum):
    """Kinds of sshd events sentinel-siem understands."""

    FAILED_PASSWORD = "failed_password"
    ACCEPTED_PASSWORD = "accepted_password"
    ACCEPTED_PUBLICKEY = "accepted_publickey"
    INVALID_USER = "invalid_user"
    DISCONNECT = "disconnect"


class Severity(str, Enum):
    """Alert severity, ordered from least to most serious."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


@dataclass
class AuthEvent:
    """One parsed line from an SSH authentication log."""

    timestamp: datetime
    event_type: EventType
    username: str | None
    ip: str | None
    port: int | None = None
    hostname: str | None = None
    pid: int | None = None
    invalid_user: bool = False
    raw: str = ""

    @property
    def is_failure(self) -> bool:
        return self.event_type in (EventType.FAILED_PASSWORD, EventType.INVALID_USER)

    @property
    def is_success(self) -> bool:
        return self.event_type in (
            EventType.ACCEPTED_PASSWORD,
            EventType.ACCEPTED_PUBLICKEY,
        )


@dataclass
class Alert:
    """A detection raised by one of the rules in :mod:`sentinel.rules`."""

    rule: str
    severity: Severity
    title: str
    description: str
    ip: str | None = None
    username: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    count: int = 1
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        for key in ("first_seen", "last_seen"):
            if data[key] is not None:
                data[key] = data[key].isoformat(sep=" ")
        return data
