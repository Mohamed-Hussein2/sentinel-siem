from datetime import datetime, timedelta

from sentinel.models import AuthEvent, EventType, Severity
from sentinel.rules import (
    RuleConfig,
    detect_brute_force,
    detect_new_ip_for_user,
    detect_off_hours_login,
    detect_password_spraying,
    detect_success_after_failures,
    run_all_rules,
)

BASE = datetime(2026, 12, 10, 10, 0, 0)


def failure(minutes=0, ip="185.220.101.4", user="root"):
    return AuthEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        event_type=EventType.FAILED_PASSWORD,
        username=user,
        ip=ip,
        raw=f"failed {user} {ip}",
    )


def success(minutes=0, ip="41.234.10.5", user="mohamed", hour=None):
    when = BASE + timedelta(minutes=minutes)
    if hour is not None:
        when = when.replace(hour=hour)
    return AuthEvent(
        timestamp=when,
        event_type=EventType.ACCEPTED_PASSWORD,
        username=user,
        ip=ip,
        raw=f"accepted {user} {ip}",
    )


def test_brute_force_triggers_at_threshold():
    events = [failure(minutes=i) for i in range(6)]
    alerts = detect_brute_force(events, RuleConfig())
    assert len(alerts) == 1
    assert alerts[0].rule == "ssh_brute_force"
    assert alerts[0].severity is Severity.HIGH
    assert alerts[0].count == 6
    assert alerts[0].ip == "185.220.101.4"


def test_brute_force_ignores_slow_failures():
    # One failure every 5 minutes never reaches 5 inside a 10-minute window.
    events = [failure(minutes=i * 5) for i in range(8)]
    assert detect_brute_force(events, RuleConfig()) == []


def test_brute_force_threshold_is_configurable():
    events = [failure(minutes=i) for i in range(3)]
    assert detect_brute_force(events, RuleConfig()) == []
    alerts = detect_brute_force(events, RuleConfig(brute_force_threshold=3))
    assert len(alerts) == 1


def test_password_spraying_many_usernames():
    users = ["root", "admin", "ubuntu", "oracle", "git"]
    events = [failure(minutes=i * 2, user=user) for i, user in enumerate(users)]
    alerts = detect_password_spraying(events, RuleConfig())
    assert len(alerts) == 1
    assert alerts[0].rule == "password_spraying"
    assert "5 different usernames" in alerts[0].description


def test_password_spraying_not_triggered_by_single_user():
    events = [failure(minutes=i, user="root") for i in range(10)]
    assert detect_password_spraying(events, RuleConfig()) == []


def test_success_after_failures_is_critical():
    events = [failure(minutes=i, ip="91.198.5.77", user="deploy") for i in range(4)]
    events.append(success(minutes=6, ip="91.198.5.77", user="deploy"))
    alerts = detect_success_after_failures(events, RuleConfig())
    assert len(alerts) == 1
    assert alerts[0].severity is Severity.CRITICAL
    assert alerts[0].username == "deploy"
    assert alerts[0].count == 4


def test_success_after_one_typo_is_not_flagged():
    events = [failure(minutes=0), success(minutes=1, ip="185.220.101.4", user="root")]
    assert detect_success_after_failures(events, RuleConfig()) == []


def test_new_ip_for_user():
    events = [
        success(minutes=0, ip="41.234.10.5"),
        success(minutes=60, ip="41.234.10.5"),
        success(minutes=120, ip="91.198.5.77"),
        success(minutes=180, ip="91.198.5.77"),  # same new IP again: no repeat
    ]
    alerts = detect_new_ip_for_user(events, RuleConfig())
    assert len(alerts) == 1
    assert alerts[0].ip == "91.198.5.77"
    assert alerts[0].severity is Severity.MEDIUM


def test_off_hours_login():
    events = [success(hour=2), success(minutes=400, hour=10)]
    alerts = detect_off_hours_login(events, RuleConfig())
    assert len(alerts) == 1
    assert alerts[0].rule == "off_hours_login"


def test_off_hours_window_wrapping_midnight():
    config = RuleConfig(off_hours_start=23, off_hours_end=5)
    events = [success(hour=23), success(minutes=60, hour=12)]
    alerts = detect_off_hours_login(events, config)
    assert len(alerts) == 1


def test_clean_activity_produces_no_alerts():
    events = [
        success(minutes=0),
        failure(minutes=30, ip="41.234.10.5", user="mohamed"),
        success(minutes=31),
        success(minutes=120),
    ]
    assert run_all_rules(events, RuleConfig()) == []
