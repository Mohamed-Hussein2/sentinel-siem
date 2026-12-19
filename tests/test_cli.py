import json
from pathlib import Path

from sentinel.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_cli_text_report_on_sample(capsys):
    assert main(["analyze", str(EXAMPLES / "auth_sample.log"), "--year", "2026"]) == 0
    out = capsys.readouterr().out
    assert "SSH brute force from 185.220.101.4" in out
    assert "Successful login after failures: deploy" in out
    assert "Password spraying" in out


def test_cli_clean_log_has_no_alerts(capsys):
    assert main(["analyze", str(EXAMPLES / "auth_clean.log"), "--year", "2026"]) == 0
    assert "No suspicious activity detected." in capsys.readouterr().out


def test_cli_json_output(capsys):
    assert main(
        ["analyze", str(EXAMPLES / "auth_sample.log"), "--year", "2026", "--format", "json"]
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["alerts"] >= 5
    rules = {alert["rule"] for alert in payload["alerts"]}
    assert rules == {
        "ssh_brute_force",
        "password_spraying",
        "success_after_failures",
        "new_ip_for_user",
        "off_hours_login",
    }


def test_cli_writes_json_and_csv_files(tmp_path, capsys):
    json_path = tmp_path / "report.json"
    csv_path = tmp_path / "alerts.csv"
    assert main(
        [
            "analyze", str(EXAMPLES / "auth_sample.log"), "--year", "2026",
            "--json", str(json_path), "--csv", str(csv_path),
        ]
    ) == 0
    capsys.readouterr()
    assert json.loads(json_path.read_text())["summary"]["alerts"] >= 5
    csv_lines = csv_path.read_text().strip().splitlines()
    assert csv_lines[0].startswith("severity,rule,title")
    assert len(csv_lines) >= 6


def test_cli_missing_file_returns_error(capsys):
    assert main(["analyze", "/nonexistent/auth.log"]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_allowlist_suppresses_known_ip_but_keeps_compromise(tmp_path, capsys):
    allowlist = tmp_path / "allowlist.txt"
    # 185.220.101.4 is the brute-force/spraying source in the sample;
    # 91.198.5.77 is the deploy compromise, which must stay visible.
    allowlist.write_text("185.220.101.4\n91.198.5.77\n", encoding="utf-8")
    assert main(
        [
            "analyze", str(EXAMPLES / "auth_sample.log"), "--year", "2026",
            "--allowlist", str(allowlist), "--format", "json",
        ]
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    rules = {alert["rule"] for alert in payload["alerts"]}
    assert "ssh_brute_force" not in rules
    assert "password_spraying" not in rules
    assert "success_after_failures" in rules
    assert payload["summary"]["suppressed_by_allowlist"] >= 3


def test_cli_bad_allowlist_returns_error(tmp_path, capsys):
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("not-an-ip\n", encoding="utf-8")
    assert main(
        [
            "analyze", str(EXAMPLES / "auth_sample.log"), "--year", "2026",
            "--allowlist", str(allowlist),
        ]
    ) == 2
    assert "not an IP address" in capsys.readouterr().err
