"""Allowlist of known-good source IPs (office, jump host, admins).

The file is plain text: one IP address or CIDR range per line, with
``#`` comments and blank lines ignored, e.g.::

    # Office NAT
    41.234.10.20
    10.0.0.0/8          # internal network
    2001:db8::/32       # IPv6 range

Alerts from an allowlisted IP are suppressed so a real admin logging
in from the office at 2am does not page anyone. One exception:
``success_after_failures`` is never suppressed — a trusted IP that was
brute-forced and then got in still deserves a look.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from .models import Alert

# Rules that fire even for allowlisted IPs; see module docstring.
NEVER_SUPPRESSED = {"success_after_failures"}


def load_allowlist(path: str | Path) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse an allowlist file into a list of networks.

    Raises ``ValueError`` naming the offending line, so a typo fails
    loudly instead of silently allowlisting nothing.
    """
    networks = []
    for number, raw_line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        entry = raw_line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            raise ValueError(
                f"{path}:{number}: not an IP address or CIDR range: {entry!r}"
            ) from None
    return networks


def is_allowed(ip: str | None, networks) -> bool:
    """True if ``ip`` falls inside any allowlisted network."""
    if not ip:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def filter_alerts(alerts: list[Alert], networks) -> tuple[list[Alert], int]:
    """Split alerts into (kept, suppressed_count) using the allowlist."""
    kept = []
    suppressed = 0
    for alert in alerts:
        if alert.rule not in NEVER_SUPPRESSED and is_allowed(alert.ip, networks):
            suppressed += 1
        else:
            kept.append(alert)
    return kept, suppressed
