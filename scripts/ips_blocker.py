#!/usr/bin/env python3
"""Active IPS: block attacker IPs at the host firewall based on honeypot behaviour.

An IP is blocked when it crosses a failed-login threshold OR tries to download a payload.
Blocks go into a dedicated iptables chain (HONEYPOT-IPS) that setup.sh hooks into both
INPUT and DOCKER-USER, so they apply to the host and to Docker-published ports.

Dry run by default: prints the rules it would add. Pass --apply to change the firewall
(needs root). Designed to be run from cron every few minutes, see scripts/setup.sh.

State lives next to --state:
  blocked.json   {ip: {"reason", "blocked_at"}}  currently blocked IPs
  released.json  {ip: released_at}               IPs unblocked by --unblock or --expire-days.
                 Only activity *after* that time can get them blocked again, so an old
                 log line doesn't undo an unblock on the next cron run.

Examples:
  ips_blocker.py --input cowrie.json                     # dry run
  ips_blocker.py --input cowrie.json --apply --expire-days 30
  ips_blocker.py --list
  ips_blocker.py --unblock 198.51.100.20 --apply
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from log_parser import build_sessions, read_events  # noqa: E402

CHAIN = "HONEYPOT-IPS"
# A command that fetches a remote payload. Word boundaries, so "securl" or "wgetrc" don't count.
FETCH_RE = re.compile(r"\b(?:wget|curl|tftp|ftpget)\b", re.IGNORECASE)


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


def select_offenders(sessions: pd.DataFrame, max_failed: int, whitelist,
                     released: dict[str, str] | None = None) -> dict[str, str]:
    """Return {ip: reason} for IPs that should be blocked.

    `released` maps IPs that were unblocked to the time they were released; only their
    sessions that started after that time are considered.
    """
    if sessions.empty:
        return {}
    if released:
        start = pd.to_datetime(sessions["start"], utc=True, errors="coerce")
        cutoff = pd.to_datetime(sessions["src_ip"].map(released), utc=True, errors="coerce")
        sessions = sessions[cutoff.isna() | (start > cutoff)]
        if sessions.empty:
            return {}
    per_ip = sessions.groupby("src_ip").agg(
        failed=("failed_logins", "sum"),
        downloads=("download_urls", lambda s: sum(len(x) for x in s)),
        fetch_cmds=("commands", lambda s: sum(bool(FETCH_RE.search(c)) for cs in s for c in cs)),
    )
    offenders = {}
    for ip, row in per_ip.iterrows():
        try:
            if ipaddress.ip_address(str(ip)).version != 4 or is_whitelisted(str(ip), whitelist):
                continue  # iptables is IPv4-only; the honeypot is published on IPv4
        except ValueError:
            continue  # not a valid IP, never pass it to iptables
        if row["downloads"] or row["fetch_cmds"]:
            offenders[str(ip)] = "payload_download"
        elif row["failed"] >= max_failed:
            offenders[str(ip)] = f"failed_logins>={max_failed}"
    return offenders


def load_state(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


def save_state(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    tmp.replace(path)  # atomic, so the dashboard never reads a half-written file


def released_path(state: Path) -> Path:
    return state.with_name("released.json")


def _rule(action: str, ip: str) -> list[str]:
    return ["iptables", "-w", action, CHAIN, "-s", ip, "-j", "DROP"]


def block(ip: str, apply: bool) -> bool:
    if not apply:
        print("DRY RUN:", " ".join(_rule("-A", ip)))
        return True
    if subprocess.run(_rule("-C", ip), capture_output=True, check=False).returncode == 0:
        return True  # already blocked
    return subprocess.run(_rule("-A", ip), check=False).returncode == 0


def unblock(ip: str, apply: bool) -> bool:
    if not apply:
        print("DRY RUN:", " ".join(_rule("-D", ip)))
        return True
    # Remove every copy of the rule; a missing rule is fine (e.g. after a reboot).
    while subprocess.run(_rule("-C", ip), capture_output=True, check=False).returncode == 0:
        if subprocess.run(_rule("-D", ip), check=False).returncode != 0:
            return False
    return True


def expired(state: dict, days: float, now: datetime) -> list[str]:
    limit = now - timedelta(days=days)
    out = []
    for ip, entry in state.items():
        try:
            when = datetime.fromisoformat(entry["blocked_at"])
        except (KeyError, TypeError, ValueError):
            continue  # unknown age: keep it rather than guess
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        if when <= limit:
            out.append(ip)
    return out


def release(ips: list[str], state: dict, released: dict, apply: bool, now: datetime) -> int:
    n = 0
    for ip in ips:
        if unblock(ip, apply) and apply:
            state.pop(ip, None)
            released[ip] = now.isoformat()
            n += 1
    return n


def print_state(state: dict) -> None:
    if not state:
        print("no IPs blocked")
        return
    print(f"{'IP':<18} {'REASON':<20} BLOCKED AT")
    for ip, e in sorted(state.items(), key=lambda kv: str(kv[1].get("blocked_at", ""))):
        print(f"{ip:<18} {e.get('reason', '?'):<20} {e.get('blocked_at', '?')}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="\n".join(__doc__.splitlines()[9:]))
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--input", nargs="+", type=Path, help="cowrie.json file(s) to evaluate")
    mode.add_argument("--unblock", nargs="+", metavar="IP", help="remove these IPs from the blocklist")
    mode.add_argument("--list", action="store_true", help="show currently blocked IPs and exit")
    ap.add_argument("--max-failed", type=int, default=5, help="failed logins before a block")
    ap.add_argument("--expire-days", type=float, help="unblock IPs blocked longer than this")
    ap.add_argument("--whitelist", type=Path, default=Path("config/whitelist.txt"))
    ap.add_argument("--state", type=Path, default=Path("data/blocked.json"))
    ap.add_argument("--apply", action="store_true", help="actually run iptables (root)")
    args = ap.parse_args(argv)

    state = load_state(args.state)
    if args.list:
        print_state(state)
        return 0

    rel_path = released_path(args.state)
    released = load_state(rel_path)
    now = datetime.now(timezone.utc)

    if args.unblock:
        bad = []
        for ip in args.unblock:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                bad.append(ip)
        if bad:
            ap.error(f"not an IP address: {', '.join(bad)}")
        n = release(args.unblock, state, released, args.apply, now)
        if args.apply:
            save_state(args.state, state)
            save_state(rel_path, released)
        print(f"{n} unblocked" if args.apply else "dry run, nothing changed (add --apply)")
        return 0

    if args.apply:
        # Re-assert earlier blocks: iptables rules don't survive a reboot, but the state file does.
        for ip in state:
            block(ip, apply=True)

    n_expired = 0
    if args.expire_days is not None:
        old = expired(state, args.expire_days, now)
        n_expired = release(old, state, released, args.apply, now) if args.apply else len(old)
        if not args.apply:
            for ip in old:
                unblock(ip, apply=False)

    sessions = build_sessions(read_events(args.input))
    offenders = select_offenders(sessions, args.max_failed, load_whitelist(args.whitelist), released)

    new = 0
    for ip, reason in sorted(offenders.items()):
        if ip in state:
            continue
        if block(ip, args.apply):
            if args.apply:
                state[ip] = {"reason": reason, "blocked_at": now.isoformat()}
                released.pop(ip, None)
            new += 1

    if args.apply:  # don't record dry runs as real blocks
        save_state(args.state, state)
        if released or rel_path.exists():
            save_state(rel_path, released)
    verb = "blocked" if args.apply else "flagged (dry run)"
    msg = f"{len(offenders)} offending IPs, {new} newly {verb}"
    if args.expire_days is not None:
        msg += f", {n_expired} expired"
    print(f"{now:%Y-%m-%dT%H:%M:%SZ} {msg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
