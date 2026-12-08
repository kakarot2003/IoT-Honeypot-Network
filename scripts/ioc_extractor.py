#!/usr/bin/env python3
"""Extract Indicators of Compromise from parsed sessions and tag MITRE ATT&CK techniques.

Reads the session table written by log_parser.py and writes data/iocs.json with:
  - attacker IPs (with session / login counts)
  - credential pairs tried, ranked
  - malware download URLs, their hosts, and SHA-256 hashes
  - commands executed, ranked
  - ATT&CK technique counts, based on simple, documented rules below
  - a timeline of sessions (hourly for short captures, daily for long ones)

With --feed it also writes a flat CSV (type,value,count,first_seen,last_seen) that can be
imported into a SIEM, a threat-intel platform, or turned into a blocklist.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from log_parser import load_sessions  # noqa: E402

URL_RE = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\";|&]+", re.IGNORECASE)

# (technique id, name, regex over a single command). Kept small and explainable on purpose.
COMMAND_RULES = [
    ("T1082", "System Information Discovery", r"\b(uname|cat /proc/cpuinfo|lscpu|nproc|free -m)\b"),
    # Only when the command itself is whoami/id/w, so "--id" or a file named "w" don't match
    ("T1033", "System Owner/User Discovery", r"(?:^|[;&|]\s*)(?:whoami|id|w)(?:\s|$)"),
    ("T1105", "Ingress Tool Transfer", r"\b(wget|curl|tftp|ftpget|scp)\b"),
    ("T1222.002", "Linux File Permissions Modification", r"\bchmod\b"),
    ("T1053.003", "Scheduled Task/Job: Cron", r"\bcrontab\b|/etc/cron"),
    ("T1098.004", "Account Manipulation: SSH Authorized Keys", r"authorized_keys"),
    ("T1070.004", "Indicator Removal: File Deletion", r"\brm\s+-[a-z]*f"),
    ("T1496", "Resource Hijacking (cryptomining)", r"xmrig|minerd|stratum\+tcp|cryptonight"),
    ("T1562.004", "Impair Defenses: Disable Firewall", r"\b(iptables\s+-F|ufw disable|systemctl stop firewalld)\b"),
]
COMPILED_RULES = [(tid, name, re.compile(rx, re.IGNORECASE)) for tid, name, rx in COMMAND_RULES]


def techniques_for_session(row: pd.Series) -> set[str]:
    found: set[str] = set()
    if row["failed_logins"] >= 1:
        found.add("T1110.001")  # Brute Force: Password Guessing
    if row["successful_login"]:
        found.add("T1078")  # Valid Accounts (default credentials)
    if row["commands"]:
        found.add("T1059.004")  # Command and Scripting Interpreter: Unix Shell
    for cmd in row["commands"]:
        for tid, _, rx in COMPILED_RULES:
            if rx.search(cmd):
                found.add(tid)
    return found


TECHNIQUE_NAMES = {
    "T1110.001": "Brute Force: Password Guessing",
    "T1078": "Valid Accounts",
    "T1059.004": "Unix Shell",
    **{tid: name for tid, name, _ in COMMAND_RULES},
}


def build_timeline(start: pd.Series) -> list[dict]:
    """Sessions per hour, or per day if the capture spans more than three days."""
    ts = pd.to_datetime(start, utc=True, errors="coerce").dropna()
    if ts.empty:
        return []
    freq = "D" if ts.max() - ts.min() > pd.Timedelta(days=3) else "h"
    counts = ts.dt.floor(freq).value_counts().sort_index()
    counts = counts.reindex(pd.date_range(counts.index.min(), counts.index.max(), freq=freq), fill_value=0)
    return [{"time": t.isoformat(), "sessions": int(n)} for t, n in counts.items()]


EMPTY = {"summary": {"sessions": 0}, "ips": [], "credentials": [], "commands": [], "urls": [],
         "url_hosts": [], "sha256": [], "attack_techniques": [], "by_country": [], "timeline": []}


def extract_iocs(sessions: pd.DataFrame, top: int = 25) -> dict:
    if sessions.empty:
        return json.loads(json.dumps(EMPTY))  # fresh copy

    sessions = sessions.copy()
    sessions["techniques"] = sessions.apply(techniques_for_session, axis=1)

    ip_stats = (sessions.groupby("src_ip")
                .agg(sessions=("session", "count"),
                     failed_logins=("failed_logins", "sum"),
                     successful_logins=("successful_login", "sum"),
                     downloads=("download_urls", lambda s: sum(len(x) for x in s)),
                     country=("country", "first"), asn=("asn", "first"),
                     first_seen=("start", "min"), last_seen=("end", "max"))
                .sort_values("sessions", ascending=False)
                .reset_index())

    creds = Counter(c for cs in sessions["credentials"] for c in cs)
    commands = Counter(c.strip() for cs in sessions["commands"] for c in cs if c.strip())

    urls = {u for us in sessions["download_urls"] for u in us}
    for cs in sessions["commands"]:
        for c in cs:
            urls.update(m.rstrip(".,)") for m in URL_RE.findall(c))
    url_hosts = Counter(urlparse(u).hostname for u in urls if urlparse(u).hostname)
    hashes = sorted({h for hs in sessions["download_sha256"] for h in hs})

    tech_counts = Counter(t for ts in sessions["techniques"] for t in ts)
    by_country = sessions.groupby("country")["session"].count().sort_values(ascending=False)

    return {
        "summary": {
            "sessions": len(sessions),
            "unique_ips": int(sessions["src_ip"].nunique()),
            "failed_logins": int(sessions["failed_logins"].sum()),
            "successful_logins": int(sessions["successful_login"].sum()),
            "sessions_with_commands": int((sessions["commands"].str.len() > 0).sum()),
            "unique_payload_hashes": len(hashes),
            "first_event": str(sessions["start"].min()),
            "last_event": str(sessions["end"].max()),
        },
        "ips": json.loads(ip_stats.to_json(orient="records", date_format="iso")),
        "credentials": [{"credential": k, "count": v} for k, v in creds.most_common(top)],
        "commands": [{"command": k, "count": v} for k, v in commands.most_common(top)],
        "urls": sorted(urls),
        "url_hosts": [{"host": k, "count": v} for k, v in url_hosts.most_common(top)],
        "sha256": hashes,
        "attack_techniques": [{"id": t, "name": TECHNIQUE_NAMES.get(t, t), "sessions": n}
                              for t, n in tech_counts.most_common()],
        "by_country": [{"country": k, "sessions": int(v)} for k, v in by_country.items()],
        "timeline": build_timeline(sessions["start"]),
    }


FEED_FIELDS = ["type", "value", "count", "first_seen", "last_seen"]


def write_feed(iocs: dict, out: Path) -> int:
    """Flatten the IoCs into one CSV row per indicator. Returns the number of rows."""
    rows = [{"type": "ipv4" if ":" not in str(r["src_ip"]) else "ipv6", "value": r["src_ip"],
             "count": r["sessions"], "first_seen": r["first_seen"], "last_seen": r["last_seen"]}
            for r in iocs["ips"]]
    rows += [{"type": "url", "value": u} for u in iocs["urls"]]
    rows += [{"type": "domain" if not _is_ip(h["host"]) else "ip", "value": h["host"], "count": h["count"]}
             for h in iocs["url_hosts"]]
    rows += [{"type": "sha256", "value": h} for h in iocs["sha256"]]
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, FEED_FIELDS)
        w.writeheader()
        w.writerows(rows)
    return len(rows)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sessions", type=Path, default=Path("data/sessions.csv"))
    ap.add_argument("--out", type=Path, default=Path("data/iocs.json"))
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--feed", type=Path, nargs="?", const=Path("data/ioc_feed.csv"),
                    help="also write a flat IoC CSV (default path: data/ioc_feed.csv)")
    args = ap.parse_args(argv)

    iocs = extract_iocs(load_sessions(args.sessions), args.top)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(iocs, indent=2))
    s = iocs["summary"]
    print(f"{s['sessions']} sessions, {s.get('unique_ips', 0)} IPs, "
          f"{len(iocs['urls'])} URLs, {len(iocs['sha256'])} hashes, "
          f"{len(iocs['attack_techniques'])} ATT&CK techniques -> {args.out}")
    if args.feed:
        print(f"{write_feed(iocs, args.feed)} indicators -> {args.feed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
