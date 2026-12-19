import pytest

from sentinel.allowlist import filter_alerts, is_allowed, load_allowlist
from sentinel.models import Alert, Severity


def write_allowlist(tmp_path, text):
    path = tmp_path / "allowlist.txt"
    path.write_text(text, encoding="utf-8")
    return path


def test_load_single_ip_and_cidr(tmp_path):
    networks = load_allowlist(write_allowlist(tmp_path, "41.234.10.20\n10.0.0.0/8\n"))
    assert is_allowed("41.234.10.20", networks)
    assert is_allowed("10.1.2.3", networks)
    assert not is_allowed("185.220.101.4", networks)


def test_comments_and_blank_lines_are_ignored(tmp_path):
    networks = load_allowlist(
        write_allowlist(tmp_path, "# office\n\n41.234.10.20  # NAT\n")
    )
    assert len(networks) == 1
    assert is_allowed("41.234.10.20", networks)


def test_ipv6_range(tmp_path):
    networks = load_allowlist(write_allowlist(tmp_path, "2001:db8::/32\n"))
    assert is_allowed("2001:db8::1", networks)
    assert not is_allowed("2001:db9::1", networks)


def test_invalid_line_raises_with_line_number(tmp_path):
    path = write_allowlist(tmp_path, "41.234.10.20\nnot-an-ip\n")
    with pytest.raises(ValueError, match=r":2:"):
        load_allowlist(path)


def test_missing_or_bad_ip_is_not_allowed(tmp_path):
    networks = load_allowlist(write_allowlist(tmp_path, "10.0.0.0/8\n"))
    assert not is_allowed(None, networks)
    assert not is_allowed("garbage", networks)


def test_filter_suppresses_allowlisted_but_never_success_after_failures(tmp_path):
    networks = load_allowlist(write_allowlist(tmp_path, "91.198.5.77\n"))
    alerts = [
        Alert(rule="off_hours_login", severity=Severity.MEDIUM,
              title="t", description="d", ip="91.198.5.77"),
        Alert(rule="success_after_failures", severity=Severity.CRITICAL,
              title="t", description="d", ip="91.198.5.77"),
        Alert(rule="ssh_brute_force", severity=Severity.HIGH,
              title="t", description="d", ip="185.220.101.4"),
    ]
    kept, suppressed = filter_alerts(alerts, networks)
    assert suppressed == 1
    assert [a.rule for a in kept] == ["success_after_failures", "ssh_brute_force"]
