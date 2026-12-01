#!/usr/bin/env python3
"""Active IPS: block attacker IPs at the host firewall based on honeypot behaviour.

An IP is blocked when it crosses a failed-login threshold OR tries to download a payload.
Blocks go into a dedicated iptables chain (HONEYPOT-IPS) that setup.sh hooks into both
INPUT and DOCKER-USER, so they apply to the host and to Docker-published ports.

Dry run by default: prints the rules it would add. Pass --apply to change the firewall
(needs root). Designed to be run from cron every few minutes, see scripts/setup.sh.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from log_parser import build_sessions, read_events  # noqa: E402

CHAIN = "HONEYPOT-IPS"


def load_whitelist(path: Path | None) -> list[ipaddress._BaseNetwork]:
    nets = []
    if path and path.exists():
        for line in path.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                nets.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                # A typo must not stop the whole IPS; report it and carry on.
                print(f"whitelist: ignoring invalid entry {line!r}", file=sys.stderr)
    return nets


# Never block internal ranges (Docker bridge, VPC, loopback). Listed explicitly because
# ipaddress.is_private also covers the documentation ranges used in the test data.
INTERNAL = [ipaddress.ip_network(n) for n in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10")]


def is_whitelisted(ip: str, whitelist) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in INTERNAL + list(whitelist) if addr.version == net.version)


def select_offenders(sessions: pd.DataFrame, max_failed: int, whitelist) -> dict[str, str]:
    """Return {ip: reason} for IPs that should be blocked."""
    if sessions.empty:
        return {}
    per_ip = sessions.groupby("src_ip").agg(
        failed=("failed_logins", "sum"),
        downloads=("download_urls", lambda s: sum(len(x) for x in s)),
        wget_cmds=("commands", lambda s: sum(any(k in c for k in ("wget", "curl", "tftp")) for cs in s for c in cs)),
    )
    offenders = {}
    for ip, row in per_ip.iterrows():
        try:
            if ipaddress.ip_address(str(ip)).version != 4 or is_whitelisted(str(ip), whitelist):
                continue  # iptables is IPv4-only; the honeypot is published on IPv4
        except ValueError:
            continue  # not a valid IP, never pass it to iptables
        if row["downloads"] or row["wget_cmds"]:
            offenders[str(ip)] = "payload_download"
        elif row["failed"] >= max_failed:
            offenders[str(ip)] = f"failed_logins>={max_failed}"
    return offenders


def load_state(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


def block(ip: str, apply: bool) -> bool:
    cmd = ["iptables", "-w", "-A", CHAIN, "-s", ip, "-j", "DROP"]
    if not apply:
        print("DRY RUN:", " ".join(cmd))
        return True
    check = ["iptables", "-w", "-C", CHAIN, "-s", ip, "-j", "DROP"]
    if subprocess.run(check, capture_output=True).returncode == 0:
        return True  # already blocked
    return subprocess.run(cmd).returncode == 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input", nargs="+", required=True, type=Path, help="cowrie.json file(s)")
    ap.add_argument("--max-failed", type=int, default=5, help="failed logins before a block")
    ap.add_argument("--whitelist", type=Path, default=Path("config/whitelist.txt"))
    ap.add_argument("--state", type=Path, default=Path("data/blocked.json"))
    ap.add_argument("--apply", action="store_true", help="actually run iptables (root)")
    args = ap.parse_args(argv)

    sessions = build_sessions(read_events(args.input))
    offenders = select_offenders(sessions, args.max_failed, load_whitelist(args.whitelist))
    state = load_state(args.state)

    if args.apply:
        # Re-assert earlier blocks: iptables rules don't survive a reboot, but the state file does.
        for ip in state:
            block(ip, apply=True)

    new = 0
    for ip, reason in sorted(offenders.items()):
        if ip in state:
            continue
        if block(ip, args.apply):
            state[ip] = {"reason": reason, "blocked_at": datetime.now(timezone.utc).isoformat()}
            new += 1

    if args.apply:  # don't record dry runs as real blocks
        args.state.parent.mkdir(parents=True, exist_ok=True)
        args.state.write_text(json.dumps(state, indent=2))
    print(f"{len(offenders)} offending IPs, {new} newly {'blocked' if args.apply else 'flagged (dry run)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
