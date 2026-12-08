#!/usr/bin/env python3
"""Normalize Cowrie JSON logs into one row per attacker session.

Cowrie writes one JSON event per line (cowrie.session.connect, cowrie.login.failed,
cowrie.command.input, ...). This script groups those events by session ID and
writes a flat table that the IoC extractor, IPS and dashboard all read.

Usage:
    python3 scripts/log_parser.py --input honeypot/var/log/cowrie/cowrie.json --out data/sessions.csv
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from geolocation import GeoResolver  # noqa: E402

SESSION_COLUMNS = [
    "session", "src_ip", "protocol", "dst_port", "start", "end", "duration",
    "client_version", "failed_logins", "successful_login", "credentials",
    "commands", "download_urls", "download_sha256", "country", "asn",
]


def read_events(paths: list[Path]) -> pd.DataFrame:
    """Load Cowrie JSON-lines files, skipping lines that are not valid JSON."""
    rows = []
    for path in paths:
        if not path.is_file():
            # e.g. a fresh install where Cowrie hasn't logged yet, or an unmatched cron glob
            print(f"warning: {path} not found, skipping", file=sys.stderr)
            continue
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "eventid" in event and "session" in event:
                    rows.append(event)
    df = pd.DataFrame(rows)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    return df


def _duration(closed: pd.DataFrame) -> float | None:
    """Session length in seconds. Cowrie 2.x logs `duration` (s); newer releases log `duration_ms`."""
    if closed.empty:
        return None
    row = closed.iloc[0]
    for col, scale in (("duration", 1.0), ("duration_ms", 1000.0)):
        value = pd.to_numeric(row.get(col), errors="coerce")
        if pd.notna(value):
            return float(value) / scale
    return None


def build_sessions(events: pd.DataFrame, geo: GeoResolver | None = None) -> pd.DataFrame:
    """Collapse raw events into one record per session."""
    if events.empty:
        return pd.DataFrame(columns=SESSION_COLUMNS)

    geo = geo or GeoResolver()
    records = []
    for session_id, ev in events.sort_values("timestamp").groupby("session", sort=False):
        by_type = dict(list(ev.groupby("eventid")))
        empty = ev.iloc[0:0]

        def of(eventid: str, by_type=by_type, empty=empty) -> pd.DataFrame:
            return by_type.get(eventid, empty)

        connect = of("cowrie.session.connect")
        first = connect.iloc[0] if not connect.empty else ev.iloc[0]
        src_ip = first.get("src_ip")
        failed = of("cowrie.login.failed")
        success = of("cowrie.login.success")
        logins = ev[ev["eventid"].isin(["cowrie.login.failed", "cowrie.login.success"])]  # in time order
        downloads = of("cowrie.session.file_download")
        closed = of("cowrie.session.closed")
        version = of("cowrie.client.version")

        country, asn = geo.lookup(src_ip)
        records.append({
            "session": session_id,
            "src_ip": src_ip,
            "protocol": first.get("protocol", "unknown"),
            "dst_port": first.get("dst_port"),
            "start": ev["timestamp"].min(),
            "end": ev["timestamp"].max(),
            "duration": _duration(closed),
            "client_version": version["version"].iloc[0] if "version" in version and not version.empty else None,
            "failed_logins": len(failed),
            "successful_login": not success.empty,
            "credentials": [f"{r.get('username')}:{r.get('password')}" for _, r in logins.iterrows()],
            "commands": of("cowrie.command.input")["input"].tolist() if "input" in ev else [],
            "download_urls": downloads["url"].dropna().tolist() if "url" in downloads else [],
            "download_sha256": downloads["shasum"].dropna().tolist() if "shasum" in downloads else [],
            "country": country,
            "asn": asn,
        })
    return pd.DataFrame(records, columns=SESSION_COLUMNS)


def save_sessions(sessions: pd.DataFrame, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix == ".json":
        sessions.to_json(out, orient="records", date_format="iso", indent=2)
    else:
        # Lists are stored as JSON strings so the CSV round-trips cleanly.
        flat = sessions.copy()
        for col in ("credentials", "commands", "download_urls", "download_sha256"):
            flat[col] = flat[col].apply(json.dumps)
        flat.to_csv(out, index=False)


def load_sessions(path: Path) -> pd.DataFrame:
    if path.suffix == ".json":
        df = pd.read_json(path, orient="records", convert_dates=False)
    else:
        df = pd.read_csv(path)
        for col in ("credentials", "commands", "download_urls", "download_sha256"):
            df[col] = df[col].apply(json.loads)
    if df.empty:
        return pd.DataFrame(columns=SESSION_COLUMNS)
    for col in ("start", "end"):
        df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")
    return df


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input", nargs="+", required=True, type=Path, help="cowrie.json file(s)")
    ap.add_argument("--out", type=Path, default=Path("data/sessions.csv"))
    ap.add_argument("--geoip-db", type=Path, help="GeoLite2-City.mmdb (optional)")
    ap.add_argument("--asn-db", type=Path, help="GeoLite2-ASN.mmdb (optional)")
    args = ap.parse_args(argv)

    events = read_events(args.input)
    sessions = build_sessions(events, GeoResolver(args.geoip_db, args.asn_db))
    save_sessions(sessions, args.out)
    print(f"{len(events)} events -> {len(sessions)} sessions "
          f"from {sessions['src_ip'].nunique() if not sessions.empty else 0} unique IPs -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
