#!/usr/bin/env python3
"""Write a Markdown threat report from the pipeline output.

Reads data/iocs.json (from ioc_extractor.py) and data/blocked.json (from ips_blocker.py)
and writes a self-contained report you can commit, attach to a ticket or share.

Usage:
    python3 scripts/report.py --out data/report.md
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ioc_extractor import URL_RE  # noqa: E402

ATTACK_URL = "https://attack.mitre.org/techniques/{}/"


def _md(value) -> str:
    """Make a value safe inside a Markdown table cell / inline code span."""
    return str(value).replace("|", "\\|").replace("`", "'").replace("\n", " ")


def _table(header: list[str], rows: list[list]) -> str:
    if not rows:
        return "_None observed._\n"
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(lines) + "\n"


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "n/a"


def render(iocs: dict, blocked: dict, title: str, top: int = 10, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    s = iocs.get("summary", {})
    n = s.get("sessions", 0)
    ok, cmds = s.get("successful_logins", 0), s.get("sessions_with_commands", 0)
    out = [f"# {title}", "", f"_Generated {now:%Y-%m-%d %H:%M} UTC._", ""]

    if not n:
        out += ["No sessions recorded yet.", ""]
        return "\n".join(out)

    out += [
        "## Summary", "",
        f"Between **{s.get('first_event', '?')}** and **{s.get('last_event', '?')}** the honeypot recorded "
        f"**{n} sessions** from **{s.get('unique_ips', 0)} unique IPs**.", "",
        _table(["Metric", "Value"], [
            ["Sessions", n],
            ["Unique source IPs", s.get("unique_ips", 0)],
            ["Failed logins", s.get("failed_logins", 0)],
            ["Successful logins", f"{ok} ({_pct(ok, n)} of sessions)"],
            ["Sessions that ran commands", f"{cmds} ({_pct(cmds, n)})"],
            ["Payload URLs", len(iocs.get("urls", []))],
            ["Unique payload hashes", s.get("unique_payload_hashes", 0)],
            ["IPs blocked by the IPS", len(blocked)],
        ]),
    ]

    timeline = iocs.get("timeline", [])
    if timeline:
        peak = max(timeline, key=lambda t: t["sessions"])
        out += [f"Busiest interval: **{peak['time']}** with {peak['sessions']} sessions.", ""]

    out += ["## MITRE ATT&CK techniques", "",
            _table(["Technique", "Name", "Sessions", "Share"],
                   [[f"[{t['id']}]({ATTACK_URL.format(t['id'].replace('.', '/'))})", _md(t["name"]),
                     t["sessions"], _pct(t["sessions"], n)] for t in iocs.get("attack_techniques", [])])]

    out += ["## Top attacker IPs", "",
            _table(["IP", "Country", "ASN", "Sessions", "Failed logins", "Downloads"],
                   [[f"`{_md(r['src_ip'])}`", _md(r.get("country", "")), _md(r.get("asn", "")),
                     r["sessions"], r["failed_logins"], r["downloads"]]
                    for r in iocs.get("ips", [])[:top]])]

    out += ["## Sessions by country", "",
            _table(["Country", "Sessions"],
                   [[_md(c["country"]), c["sessions"]] for c in iocs.get("by_country", [])[:top]])]

    out += ["## Top credentials tried", "",
            _table(["Username:password", "Attempts"],
                   [[f"`{_md(c['credential'])}`", c["count"]] for c in iocs.get("credentials", [])[:top]])]

    out += ["## Top commands", "",
            _table(["Command", "Count"],
                   [[f"`{_md(defang_text(c['command']))}`", c["count"]] for c in iocs.get("commands", [])[:top]])]

    out += ["## Payload indicators", "",
            "Treat these as live malware infrastructure. URLs in this report are defanged (`hxxp`, `[.]`).", "",
            _table(["URL"], [[f"`{_md(defang(u))}`"] for u in iocs.get("urls", [])]),
            _table(["SHA-256"], [[f"`{h}`"] for h in iocs.get("sha256", [])])]

    if blocked:
        out += ["## Blocked IPs", "",
                _table(["IP", "Reason", "Blocked at"],
                       [[f"`{_md(ip)}`", _md(b.get("reason", "")), _md(b.get("blocked_at", ""))]
                        for ip, b in sorted(blocked.items())])]
    return "\n".join(out)


def defang(url: str) -> str:
    """hxxp://1.2.3[.]4/x so the report can't be clicked by accident."""
    scheme, sep, rest = url.partition("://")
    if not sep:
        return url.replace(".", "[.]")
    host, slash, path = rest.partition("/")
    return f"{scheme.replace('http', 'hxxp').replace('ftp', 'fxp')}://{host.replace('.', '[.]')}{slash}{path}"


def defang_text(text: str) -> str:
    """Defang every URL inside free text such as a shell command."""
    return URL_RE.sub(lambda m: defang(m.group(0)), text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--iocs", type=Path, default=Path("data/iocs.json"))
    ap.add_argument("--blocked", type=Path, default=Path("data/blocked.json"))
    ap.add_argument("--out", type=Path, default=Path("data/report.md"))
    ap.add_argument("--title", default="IoT Honeypot Threat Report")
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args(argv)

    if not args.iocs.exists():
        ap.error(f"{args.iocs} not found; run log_parser.py and ioc_extractor.py first")
    iocs = json.loads(args.iocs.read_text())
    blocked = json.loads(args.blocked.read_text()) if args.blocked.exists() else {}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(iocs, blocked, args.title, args.top))
    print(f"report -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
