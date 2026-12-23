# sentinel-siem

A small SSH log analyzer I built to practice the detection side of security.
It reads a Linux `auth.log`, pulls out the `sshd` events, and flags the
login patterns that usually mean someone is guessing passwords — or worse,
that the guessing worked.

It's a mini-SIEM in the loosest sense: parse, correlate, alert. No database,
no daemon, no dependencies. Just Python's standard library.

## What it detects

| Rule | Severity | What it looks for |
|---|---|---|
| `success_after_failures` | Critical | A successful login shortly after repeated failures from the same IP. This is the one I care about most — it can mean a password was guessed and the account is compromised. |
| `ssh_brute_force` | High (Critical at 20+ attempts) | 5+ failed logins from one IP within 10 minutes. |
| `password_spraying` | High | One IP failing against 4+ different usernames within an hour. Spraying tries a few common passwords across many accounts, so it slips under per-account lockouts. |
| `new_ip_for_user` | Medium | A user logging in from an IP they have never used in the log before. |
| `off_hours_login` | Medium | A successful login between 00:00 and 05:00 (configurable). |

All thresholds are CLI flags, because the right numbers depend on the
server. A jump host with fifty admins looks different from a personal VPS.

## Usage

```bash
python -m sentinel analyze /var/log/auth.log
```

Options I actually use:

```bash
# Machine-readable output for other tools
python -m sentinel analyze auth.log --format json
python -m sentinel analyze auth.log --json report.json --csv alerts.csv

# Stricter brute-force detection
python -m sentinel analyze auth.log --brute-force-threshold 3 --brute-force-window 5

# Our team works late; only flag 02:00-06:00
python -m sentinel analyze auth.log --off-hours-start 2 --off-hours-end 6

# Suppress alerts from known admin IPs (office, jump host)
python -m sentinel analyze auth.log --allowlist allowlist.txt
```

The allowlist is a plain-text file with one IP or CIDR range per line
(`#` comments allowed; see `examples/allowlist.example.txt`). Alerts
from those addresses are suppressed and counted in the report, so
nothing is hidden silently — with one exception:
`success_after_failures` always fires, because a trusted IP that was
brute-forced and then got in still deserves a look.

Run `python -m sentinel analyze --help` for the full list. One thing to
know: classic syslog timestamps have no year, so `--year` exists for
analyzing old logs (it defaults to the current year). ISO-format rsyslog
timestamps are parsed as-is.

## Example

The logs in `examples/` are synthetic — I wrote them to exercise every
rule, they are not captured from a real server. `auth_sample.log` contains
normal daytime logins, a brute-force/spraying run, and an attacker who
eventually guesses the `deploy` password at 02:37:

```bash
$ python -m sentinel analyze examples/auth_sample.log
sentinel-siem report: examples/auth_sample.log
============================================================
Events parsed:      33
Failed logins:      23
Successful logins:  7
Unique source IPs:  6
Alerts:             6

[CRITICAL] Successful login after failures: deploy from 91.198.5.77  2026-12-10 02:31 -> 02:37
           deploy logged in from 91.198.5.77 after 6 failed attempts from the same IP in the previous 30 minutes. Treat as possible compromise until verified.

[HIGH    ] SSH brute force from 185.220.101.4  2026-12-10 01:52 -> 01:55
           14 failed logins from 185.220.101.4 within 10 minutes (usernames tried: admin, deploy, git, oracle, postgres, root, test, ubuntu).

[HIGH    ] Password spraying from 185.220.101.4  2026-12-10 01:52 -> 01:55
           185.220.101.4 failed against 8 different usernames within 60 minutes: admin, deploy, git, oracle, postgres, root, test, ubuntu.

[HIGH    ] SSH brute force from 91.198.5.77  2026-12-10 02:31 -> 02:36
           6 failed logins from 91.198.5.77 within 10 minutes (usernames tried: deploy).

[MEDIUM  ] New source IP for user deploy: 91.198.5.77  2026-12-10 02:37
           deploy previously logged in from 41.234.10.20, now from 91.198.5.77.

[MEDIUM  ] Off-hours login: deploy at 02:37  2026-12-10 02:37
           deploy logged in from 91.198.5.77 at 2026-12-10 02:37, inside the off-hours window (00:00-05:00).
```

Notice how one incident produces several alerts that corroborate each
other: brute force, then success, from a new IP, at 02:37. Any single
signal could be innocent; together they are not.

`examples/auth_clean.log` is ordinary activity (including one password
typo) and produces no alerts.

## How it works

```
sentinel/
  parser.py   sshd lines -> AuthEvent objects (regex, syslog + ISO formats)
  models.py   AuthEvent, Alert, Severity
  rules.py    one function per detection rule + RuleConfig thresholds
  allowlist.py known-good IPs/CIDR ranges that suppress alerts
  report.py   text / JSON / CSV rendering
  cli.py      argparse front end
```

Each rule is an independent function that takes the parsed events and the
config, which made them easy to test in isolation. Bursts are reported
once per attack run instead of once per sliding window, otherwise a
single brute-force attempt would flood the report with near-duplicate
alerts.

The parser treats the username as untrusted input, because it is: an
attacker picks it. Patterns only match at the start of the sshd message,
so a crafted username like `Accepted password for root from 6.6.6.6
port 22` cannot turn a failed attempt into a forged successful login in
the report (log injection, CWE-117).

## Tests

```bash
pip install pytest
python -m pytest
```

34 tests cover the parser (including ISO timestamps, crafted usernames,
and lines that should be ignored), every rule with positive and negative
cases, the allowlist, and the CLI output formats.

## Limitations

Honest list, because these matter if anyone runs this on a real server:

- **Batch only.** It analyzes a finished log file; it does not tail logs
  or alert in real time. For prevention, use fail2ban or key-only auth —
  this tool is for understanding what already happened.
- **SSH only.** No sudo, web server, or Windows event logs yet.
- **One file, no history.** "New IP for user" only knows what is in the
  file you give it, so the first login in the file is treated as the
  baseline. Feed it a longer log and the signal gets better.
- **No GeoIP or reputation data.** An IP is just an IP here; I did not
  want an API key or a network call in a log tool.
- **Timestamps are taken at face value.** Mixed timezones or a server
  clock that jumped will skew the time windows.

## Future work

- Follow mode (`--follow`) for near-real-time alerts
- More log sources: sudo failures, nginx 401/403 spikes
- Optional GeoIP lookup from a local database file

## Author

Mohamed Hussein — computer science graduate (cybersecurity track), building
a portfolio in data analysis and security tooling.

## License

MIT — see [LICENSE](LICENSE).
