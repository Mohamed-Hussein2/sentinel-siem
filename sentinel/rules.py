"""Detection rules over parsed SSH authentication events.

Each rule is a small function taking the event list plus a
:class:`RuleConfig`, and returning alerts. Keeping them independent makes
them easy to test one at a time and easy to extend: write a function,
add it to ``ALL_RULES``.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from .models import Alert, AuthEvent, Severity


@dataclass
class RuleConfig:
    """Tunables for every rule; the CLI exposes these as flags."""

    brute_force_threshold: int = 5        # failures from one IP ...
    brute_force_window_minutes: int = 10  # ... inside this window
    spray_username_threshold: int = 4     # distinct usernames from one IP ...
    spray_window_minutes: int = 60        # ... inside this window
    success_after_failures: int = 3       # failures before a success counts
    success_lookback_minutes: int = 30
    off_hours_start: int = 0              # local hour, inclusive
    off_hours_end: int = 5                # local hour, exclusive


def _bursts(events: list[AuthEvent], window: timedelta, threshold: int):
    """Yield non-overlapping bursts of >= ``threshold`` events in ``window``.

    ``events`` must be time-sorted and already filtered to one actor
    (usually one source IP). After a burst is reported, scanning resumes
    after it, so one long attack produces one alert per burst instead of
    an alert for every sliding window inside it.
    """
    index = 0
    while index < len(events):
        end = index
        while (
            end + 1 < len(events)
            and events[end + 1].timestamp - events[index].timestamp <= window
        ):
            end += 1
        if end - index + 1 >= threshold:
            yield events[index : end + 1]
            index = end + 1
        else:
            index += 1


def _failures_by_ip(events: list[AuthEvent]) -> dict[str, list[AuthEvent]]:
    grouped: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.is_failure and event.ip:
            grouped[event.ip].append(event)
    return grouped


def detect_brute_force(events: list[AuthEvent], config: RuleConfig) -> list[Alert]:
    """Many failed logins from a single IP in a short window."""
    alerts = []
    window = timedelta(minutes=config.brute_force_window_minutes)
    for ip, failures in _failures_by_ip(events).items():
        for burst in _bursts(failures, window, config.brute_force_threshold):
            usernames = sorted({e.username for e in burst if e.username})
            severity = Severity.CRITICAL if len(burst) >= 20 else Severity.HIGH
            alerts.append(
                Alert(
                    rule="ssh_brute_force",
                    severity=severity,
                    title=f"SSH brute force from {ip}",
                    description=(
                        f"{len(burst)} failed logins from {ip} within "
                        f"{config.brute_force_window_minutes} minutes "
                        f"(usernames tried: {', '.join(usernames) or 'unknown'})."
                    ),
                    ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(burst),
                    evidence=[e.raw for e in burst[:3]],
                )
            )
    return alerts


def detect_password_spraying(events: list[AuthEvent], config: RuleConfig) -> list[Alert]:
    """One IP failing against many different usernames.

    Spraying tries a few common passwords across lots of accounts, which
    slips under per-account lockouts that stop classic brute force.
    """
    alerts = []
    window = timedelta(minutes=config.spray_window_minutes)
    for ip, failures in _failures_by_ip(events).items():
        index = 0
        while index < len(failures):
            end = index
            while (
                end + 1 < len(failures)
                and failures[end + 1].timestamp - failures[index].timestamp <= window
            ):
                end += 1
            burst = failures[index : end + 1]
            usernames = sorted({e.username for e in burst if e.username})
            if len(usernames) >= config.spray_username_threshold:
                alerts.append(
                    Alert(
                        rule="password_spraying",
                        severity=Severity.HIGH,
                        title=f"Password spraying from {ip}",
                        description=(
                            f"{ip} failed against {len(usernames)} different "
                            f"usernames within {config.spray_window_minutes} "
                            f"minutes: {', '.join(usernames)}."
                        ),
                        ip=ip,
                        first_seen=burst[0].timestamp,
                        last_seen=burst[-1].timestamp,
                        count=len(burst),
                        evidence=[e.raw for e in burst[:3]],
                    )
                )
                index = end + 1
            else:
                index += 1
    return alerts


def detect_success_after_failures(
    events: list[AuthEvent], config: RuleConfig
) -> list[Alert]:
    """A successful login shortly after repeated failures from the same IP.

    This is the pattern that matters most: it can mean the guessing
    eventually worked and the account is compromised.
    """
    alerts = []
    failures = _failures_by_ip(events)
    lookback = timedelta(minutes=config.success_lookback_minutes)
    for event in events:
        if not event.is_success or not event.ip:
            continue
        prior = [
            failure
            for failure in failures.get(event.ip, [])
            if event.timestamp - lookback <= failure.timestamp < event.timestamp
        ]
        if len(prior) >= config.success_after_failures:
            alerts.append(
                Alert(
                    rule="success_after_failures",
                    severity=Severity.CRITICAL,
                    title=f"Successful login after failures: {event.username} from {event.ip}",
                    description=(
                        f"{event.username} logged in from {event.ip} after "
                        f"{len(prior)} failed attempts from the same IP in the "
                        f"previous {config.success_lookback_minutes} minutes. "
                        "Treat as possible compromise until verified."
                    ),
                    ip=event.ip,
                    username=event.username,
                    first_seen=prior[0].timestamp,
                    last_seen=event.timestamp,
                    count=len(prior),
                    evidence=[prior[0].raw, event.raw],
                )
            )
    return alerts


def detect_new_ip_for_user(events: list[AuthEvent], config: RuleConfig) -> list[Alert]:
    """A user logging in successfully from an IP they have never used before.

    The first IP seen for a user becomes their baseline and is not
    flagged; every later, different IP is. With only one log file this
    is a weak signal on its own, so it is medium severity.
    """
    alerts = []
    known_ips: dict[str, set[str]] = defaultdict(set)
    reported: set[tuple[str, str]] = set()
    for event in events:
        if not event.is_success or not event.username or not event.ip:
            continue
        known = known_ips[event.username]
        if known and event.ip not in known and (event.username, event.ip) not in reported:
            reported.add((event.username, event.ip))
            alerts.append(
                Alert(
                    rule="new_ip_for_user",
                    severity=Severity.MEDIUM,
                    title=f"New source IP for user {event.username}: {event.ip}",
                    description=(
                        f"{event.username} previously logged in from "
                        f"{', '.join(sorted(known))}, now from {event.ip}."
                    ),
                    ip=event.ip,
                    username=event.username,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    evidence=[event.raw],
                )
            )
        known.add(event.ip)
    return alerts


def detect_off_hours_login(events: list[AuthEvent], config: RuleConfig) -> list[Alert]:
    """Successful logins inside the configured off-hours window.

    The window may wrap past midnight (e.g. start=23, end=5).
    """
    alerts = []
    for event in events:
        if not event.is_success:
            continue
        hour = event.timestamp.hour
        if config.off_hours_start <= config.off_hours_end:
            inside = config.off_hours_start <= hour < config.off_hours_end
        else:
            inside = hour >= config.off_hours_start or hour < config.off_hours_end
        if inside:
            alerts.append(
                Alert(
                    rule="off_hours_login",
                    severity=Severity.MEDIUM,
                    title=f"Off-hours login: {event.username} at {event.timestamp:%H:%M}",
                    description=(
                        f"{event.username} logged in from {event.ip} at "
                        f"{event.timestamp:%Y-%m-%d %H:%M}, inside the "
                        f"off-hours window ({config.off_hours_start:02d}:00-"
                        f"{config.off_hours_end:02d}:00)."
                    ),
                    ip=event.ip,
                    username=event.username,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    evidence=[event.raw],
                )
            )
    return alerts


ALL_RULES = [
    detect_brute_force,
    detect_password_spraying,
    detect_success_after_failures,
    detect_new_ip_for_user,
    detect_off_hours_login,
]


def run_all_rules(events: list[AuthEvent], config: RuleConfig | None = None) -> list[Alert]:
    """Run every rule and return alerts sorted by severity, then time."""
    config = config or RuleConfig()
    alerts: list[Alert] = []
    for rule in ALL_RULES:
        alerts.extend(rule(events, config))
    alerts.sort(key=lambda a: (-a.severity.rank, a.first_seen or a.last_seen))
    return alerts
