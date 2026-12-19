"""Command-line interface: ``python -m sentinel analyze <logfile>``."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from .allowlist import filter_alerts, load_allowlist
from .parser import parse_file
from .report import render_csv, render_json, render_text
from .rules import RuleConfig, run_all_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Analyze SSH auth logs and flag suspicious login activity.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="Analyze an auth log file")
    analyze.add_argument("logfile", help="Path to auth.log (or similar sshd log)")
    analyze.add_argument(
        "--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Report format written to stdout (default: text)",
    )
    analyze.add_argument("--json", metavar="PATH", help="Also write a JSON report to PATH")
    analyze.add_argument("--csv", metavar="PATH", help="Also write alerts as CSV to PATH")
    analyze.add_argument(
        "--year",
        type=int,
        default=datetime.now().year,
        help="Year for syslog timestamps, which carry none (default: current year)",
    )
    analyze.add_argument("--brute-force-threshold", type=int, default=5,
                         help="Failures from one IP that count as brute force (default: 5)")
    analyze.add_argument("--brute-force-window", type=int, default=10,
                         help="Brute-force window in minutes (default: 10)")
    analyze.add_argument("--spray-threshold", type=int, default=4,
                         help="Distinct usernames from one IP that count as spraying (default: 4)")
    analyze.add_argument("--spray-window", type=int, default=60,
                         help="Password-spraying window in minutes (default: 60)")
    analyze.add_argument("--success-after-failures", type=int, default=3,
                         help="Failures before a success that raise a critical alert (default: 3)")
    analyze.add_argument("--off-hours-start", type=int, default=0,
                         help="Off-hours window start hour, 0-23 (default: 0)")
    analyze.add_argument("--off-hours-end", type=int, default=5,
                         help="Off-hours window end hour, exclusive (default: 5)")
    analyze.add_argument(
        "--allowlist",
        metavar="PATH",
        help="File of known-good IPs/CIDR ranges (one per line); alerts from "
             "them are suppressed, except success_after_failures",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "analyze":
        try:
            events = parse_file(args.logfile, year=args.year)
        except OSError as error:
            print(f"error: cannot read {args.logfile}: {error.strerror or error}",
                  file=sys.stderr)
            return 2

        config = RuleConfig(
            brute_force_threshold=args.brute_force_threshold,
            brute_force_window_minutes=args.brute_force_window,
            spray_username_threshold=args.spray_threshold,
            spray_window_minutes=args.spray_window,
            success_after_failures=args.success_after_failures,
            off_hours_start=args.off_hours_start,
            off_hours_end=args.off_hours_end,
        )
        alerts = run_all_rules(events, config)

        suppressed = 0
        if args.allowlist:
            try:
                networks = load_allowlist(args.allowlist)
            except OSError as error:
                print(f"error: cannot read {args.allowlist}: {error.strerror or error}",
                      file=sys.stderr)
                return 2
            except ValueError as error:
                print(f"error: {error}", file=sys.stderr)
                return 2
            alerts, suppressed = filter_alerts(alerts, networks)

        if args.format == "json":
            print(render_json(args.logfile, events, alerts, suppressed))
        elif args.format == "csv":
            print(render_csv(alerts))
        else:
            print(render_text(args.logfile, events, alerts, suppressed))

        if args.json:
            Path(args.json).write_text(
                render_json(args.logfile, events, alerts, suppressed) + "\n",
                encoding="utf-8",
            )
        if args.csv:
            Path(args.csv).write_text(render_csv(alerts) + "\n", encoding="utf-8")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
