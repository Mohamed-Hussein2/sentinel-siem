from datetime import datetime

import pytest

from sentinel.models import EventType
from sentinel.parser import parse_file, parse_line

YEAR = 2026


def test_parse_failed_password_invalid_user():
    event = parse_line(
        "Dec 10 01:52:03 webserver sshd[2000]: Failed password for invalid user "
        "root from 185.220.101.4 port 41000 ssh2",
        year=YEAR,
    )
    assert event is not None
    assert event.event_type is EventType.FAILED_PASSWORD
    assert event.username == "root"
    assert event.ip == "185.220.101.4"
    assert event.port == 41000
    assert event.invalid_user is True
    assert event.timestamp == datetime(2026, 12, 10, 1, 52, 3)


def test_parse_accepted_password_and_publickey():
    password = parse_line(
        "Dec  9 09:02:11 webserver sshd[1101]: Accepted password for mohamed "
        "from 41.234.10.5 port 52140 ssh2",
        year=YEAR,
    )
    publickey = parse_line(
        "Dec  9 09:15:44 webserver sshd[1108]: Accepted publickey for sara "
        "from 41.234.10.9 port 49812 ssh2",
        year=YEAR,
    )
    assert password.event_type is EventType.ACCEPTED_PASSWORD
    assert publickey.event_type is EventType.ACCEPTED_PUBLICKEY
    assert password.is_success and publickey.is_success
    assert not password.invalid_user


def test_parse_invalid_user_and_disconnect():
    invalid = parse_line(
        "Dec 10 04:12:09 webserver sshd[2201]: Invalid user backup "
        "from 203.0.113.44 port 38001",
        year=YEAR,
    )
    disconnect = parse_line(
        "Dec  9 17:58:31 webserver sshd[1108]: Disconnected from user sara "
        "41.234.10.9 port 49812",
        year=YEAR,
    )
    assert invalid.event_type is EventType.INVALID_USER
    assert invalid.is_failure
    assert disconnect.event_type is EventType.DISCONNECT
    assert disconnect.username == "sara"
    assert disconnect.ip == "41.234.10.9"


def test_parse_iso_timestamp():
    event = parse_line(
        "2026-12-10T02:37:48.123456+02:00 webserver sshd[2107]: Accepted password "
        "for deploy from 91.198.5.77 port 43055 ssh2"
    )
    assert event is not None
    assert event.timestamp == datetime(2026, 12, 10, 2, 37, 48, 123456)
    assert event.username == "deploy"


def test_unrelated_lines_are_skipped():
    assert parse_line("Dec 10 03:00:01 webserver CRON[999]: (root) CMD (run-parts)") is None
    assert parse_line("Dec 10 03:00:02 webserver sshd[999]: Server listening on 0.0.0.0 port 22.") is None
    assert parse_line("") is None
    assert parse_line("not a log line at all") is None


def test_corrupt_timestamps_are_skipped_not_fatal():
    # These match the log shape but are not real dates. One bad line in a
    # real auth.log must not abort parsing of the rest of the file.
    assert parse_line(
        "Feb 30 01:52:03 webserver sshd[2000]: Failed password for root "
        "from 185.220.101.4 port 41000 ssh2",
        year=YEAR,
    ) is None
    assert parse_line(
        "Dec 10 25:52:03 webserver sshd[2000]: Failed password for root "
        "from 185.220.101.4 port 41000 ssh2",
        year=YEAR,
    ) is None
    assert parse_line(
        "2026-13-10T02:37:48+02:00 webserver sshd[2107]: Accepted password "
        "for deploy from 91.198.5.77 port 43055 ssh2"
    ) is None


@pytest.mark.parametrize(
    "prefix,suffix,expected_type",
    [
        ("Invalid user ", " port 51000", EventType.INVALID_USER),
        (
            "Failed password for invalid user ",
            " port 51000 ssh2",
            EventType.FAILED_PASSWORD,
        ),
    ],
)
def test_crafted_username_cannot_forge_success(prefix, suffix, expected_type):
    # The username is attacker-chosen text. A username that itself looks
    # like an "Accepted password" line must not turn this failed attempt
    # into a successful root login from the attacker's chosen IP.
    line = (
        f"Jun 12 09:00:00 server sshd[1234]: {prefix}"
        "Accepted password for root from 6.6.6.6 port 22"
        f" from 203.0.113.9{suffix}"
    )
    event = parse_line(line, year=YEAR)
    assert event is not None
    assert event.event_type is expected_type
    assert event.is_failure and not event.is_success
    assert event.ip == "203.0.113.9"


def test_repeated_message_wrapper_is_unwrapped():
    event = parse_line(
        "Jun 12 09:00:00 server sshd[1234]: message repeated 3 times: "
        "[ Failed password for root from 203.0.113.9 port 51000 ssh2]",
        year=YEAR,
    )
    assert event is not None
    assert event.event_type is EventType.FAILED_PASSWORD
    assert event.username == "root"
    assert event.ip == "203.0.113.9"


def test_parse_file_sorts_and_skips(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 10 09:00:00 host sshd[2]: Accepted password for a from 10.0.0.1 port 1 ssh2\n"
        "garbage line\n"
        "Dec 10 08:00:00 host sshd[1]: Failed password for a from 10.0.0.1 port 2 ssh2\n"
    )
    events = parse_file(log, year=YEAR)
    assert [e.event_type for e in events] == [
        EventType.FAILED_PASSWORD,
        EventType.ACCEPTED_PASSWORD,
    ]
