"""Rendering of analysis results: terminal text, JSON, and CSV."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter

from .models import Alert, AuthEvent, EventType, Severity

_SEVERITY_LABEL = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH    ",
    Severity.MEDIUM: "MEDIUM  ",
    Severity.LOW: "LOW     ",
}


def summarize(events: list[AuthEvent], alerts: list[Alert],
              suppressed: int = 0) -> dict:
    """Counts used by every output format."""
    by_type = Counter(event.event_type.value for event in events)
    by_severity = Counter(alert.severity.value for alert in alerts)
    return {
        "events_parsed": len(events),
        "failed_logins": by_type.get(EventType.FAILED_PASSWORD.value, 0)
        + by_type.get(EventType.INVALID_USER.value, 0),
        "successful_logins": by_type.get(EventType.ACCEPTED_PASSWORD.value, 0)
        + by_type.get(EventType.ACCEPTED_PUBLICKEY.value, 0),
        "unique_source_ips": len({e.ip for e in events if e.ip}),
        "alerts": len(alerts),
        "suppressed_by_allowlist": suppressed,
        "alerts_by_severity": {
            severity.value: by_severity.get(severity.value, 0) for severity in Severity
        },
    }


def render_text(source: str, events: list[AuthEvent], alerts: list[Alert],
                suppressed: int = 0) -> str:
    """Human-readable report for the terminal."""
    summary = summarize(events, alerts, suppressed)
    lines = [
        f"sentinel-siem report: {source}",
        "=" * 60,
        f"Events parsed:      {summary['events_parsed']}",
        f"Failed logins:      {summary['failed_logins']}",
        f"Successful logins:  {summary['successful_logins']}",
        f"Unique source IPs:  {summary['unique_source_ips']}",
        f"Alerts:             {summary['alerts']}",
    ]
    if suppressed:
        lines.append(f"Suppressed (allowlist): {suppressed}")
    lines.append("")
    if not alerts:
        lines.append("No suspicious activity detected.")
        return "\n".join(lines)

    for alert in alerts:
        when = ""
        if alert.first_seen and alert.last_seen and alert.first_seen != alert.last_seen:
            when = f"  {alert.first_seen:%Y-%m-%d %H:%M} -> {alert.last_seen:%H:%M}"
        elif alert.first_seen:
            when = f"  {alert.first_seen:%Y-%m-%d %H:%M}"
        lines.append(f"[{_SEVERITY_LABEL[alert.severity]}] {alert.title}{when}")
        lines.append(f"           {alert.description}")
        lines.append("")
    return "\n".join(lines).rstrip()


def render_json(source: str, events: list[AuthEvent], alerts: list[Alert],
                suppressed: int = 0) -> str:
    payload = {
        "source": source,
        "summary": summarize(events, alerts, suppressed),
        "alerts": [alert.to_dict() for alert in alerts],
    }
    return json.dumps(payload, indent=2)


def render_csv(alerts: list[Alert]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        ["severity", "rule", "title", "ip", "username", "first_seen", "last_seen", "count"]
    )
    for alert in alerts:
        writer.writerow(
            [
                alert.severity.value,
                alert.rule,
                alert.title,
                alert.ip or "",
                alert.username or "",
                alert.first_seen.isoformat(sep=" ") if alert.first_seen else "",
                alert.last_seen.isoformat(sep=" ") if alert.last_seen else "",
                alert.count,
            ]
        )
    return buffer.getvalue().rstrip("\n")
