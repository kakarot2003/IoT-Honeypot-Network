# Healthcare IoT Honeypot & Active IPS

[![tests](https://github.com/kakarot2003/IoT-Honeypot-Network/actions/workflows/tests.yml/badge.svg)](https://github.com/kakarot2003/IoT-Honeypot-Network/actions/workflows/tests.yml)

An SSH/Telnet honeypot that poses as an exposed hospital telemetry gateway, logs automated botnet attacks, extracts Indicators of Compromise (IoCs), maps attacker behaviour to MITRE ATT&CK, and automatically blocks repeat offenders at the host firewall.

I built it to study how opportunistic scanners and IoT botnets (Mirai-style) break into poorly secured embedded devices, and to test automated containment rules without risking production infrastructure.

## Results from a live deployment

Deployed on AWS EC2 (Sydney) for **12.5 days** in December 2026:

- **7,407 attack sessions from 1,141 unique IPs**, the first within 2 minutes of going online; the busiest day saw 699.
- **36% of sessions logged in with a factory-default password**: no exploit needed.
- Captured a complete **Mirai-style HiSilicon probe**: shell escape (`enable`/`system`/`sh`), `/bin/busybox HISILICON`, a hunt for writable and executable directories, then a CPU check.
- **16 malware download URLs** and **15 unique payload hashes** captured.
- The IPS **blocked 210 IPs** automatically (brute force or malware download), each within 5 minutes.
- **Containment verified** on the live host: SSH out and the cloud metadata service blocked from the honeypot.

The write-up, with the ATT&CK breakdown, indicators and lessons learned (including what the IPS missed and a false indicator), is in **[docs/FINDINGS.md](docs/FINDINGS.md)**.

![Dashboard, rendered from the synthetic sample data](docs/img/dashboard.png)
<sub>Dashboard shown with the synthetic sample data from `sample_data/`, not the live capture.</sub>

## How it works

```text
Internet / botnet scanners
        │  SSH :22  /  Telnet :23
        ▼
┌───────────────────────────────────────────────┐
│ AWS EC2 · Docker (read-only, no capabilities) │
│  Cowrie — "medgw-icu-03", ARM kernel, dropbear│
│  banner, default IoT credentials accepted     │
│  → logs every login, command and download     │
└──────────────────────┬────────────────────────┘
                       │ cowrie.json
                       ▼
┌───────────────────────────────────────────────┐
│ Python pipeline (scripts/, run by cron)       │
│  log_parser.py    events → sessions (pandas)  │
│  geolocation.py   country / ASN (GeoLite2)    │
│  ioc_extractor.py IPs, creds, URLs, SHA-256,  │
│                   ATT&CK technique tagging    │
│  ips_blocker.py   iptables DROP, every 5 min  │
│  report.py        Markdown threat report      │
└──────────────────────┬────────────────────────┘
                       ▼
   Flask + D3.js dashboard (localhost) · IoC CSV feed
```

- **Deception:** Cowrie runs in a hardened container (read-only filesystem, all capabilities dropped, memory/PID limits). The hostname, kernel string, `armv7l` architecture and dropbear SSH banner imitate an embedded medical gateway. Common default IoT passwords are accepted, so attackers get a fake shell and reveal what they run.
- **Parsing:** `log_parser.py` groups Cowrie's JSON events into one row per session: source IP, protocol, credentials tried, commands, downloads, duration and client version.
- **IoCs and ATT&CK:** `ioc_extractor.py` ranks attacker IPs, credential pairs and commands. It collects payload URLs, including ones inside `curl … | sh`, plus SHA-256 hashes of downloaded files. Each session is tagged with ATT&CK techniques using small, readable regex rules (for example T1110.001 brute force, T1105 tool transfer, T1098.004 SSH key persistence).
- **Active IPS:** `ips_blocker.py` blocks an IP after 5 failed logins (configurable) or straight away if it tries to fetch a payload (`wget`, `curl`, `tftp`, `ftpget`). Blocks go into a dedicated `HONEYPOT-IPS` iptables chain, hooked into both `INPUT` and `DOCKER-USER`. Docker-published ports skip `INPUT`, so that second hook is needed. Internal ranges and `config/whitelist.txt` are never blocked. It handles IPv4 only, since the honeypot is published on IPv4. It does a dry run unless `--apply` is passed.
- **Block lifecycle:** blocks expire after 30 days by default (`--expire-days`), and `--unblock IP` / `--list` manage them by hand. A released IP is only blocked again for activity *after* its release, so old log lines can't undo an unblock.
- **Reporting:** `ioc_extractor.py --feed` writes a flat IoC CSV (IPs, URLs, hosts, hashes) for a SIEM or blocklist, and `report.py` writes a Markdown threat report with ATT&CK links. URLs are defanged (`hxxp://…[.]…`) in the report and the dashboard so nobody clicks live malware links. See [docs/SAMPLE_REPORT.md](docs/SAMPLE_REPORT.md).
- **Egress control:** `setup.sh` stops the honeypot subnet from opening new outbound connections, except DNS and rate-limited HTTP/S (needed so Cowrie can fetch and hash payloads). The cloud metadata service and private ranges are always blocked. That way a compromised container can't be used to attack anyone else; `check_isolation.sh` verifies it.

## Repo layout

```text
honeypot/        docker-compose.yml, Cowrie config (etc/cowrie.cfg, etc/userdb.txt)
scripts/         log_parser.py, geolocation.py, ioc_extractor.py, ips_blocker.py, report.py,
                 setup.sh, check_isolation.sh
dashboard/       Flask app + D3.js page (D3 vendored in static/, no CDN)
config/          whitelist.txt (IPs the IPS must never block)
sample_data/     synthetic Cowrie events for tests and demos (not real attacks)
tests/           pytest suite
docs/            architecture, deployment notes, findings from the live run, sample report
```

## Try it locally (no server needed)

```bash
make dev          # pip install -r requirements-dev.txt
make demo         # sessions, IoCs, IoC feed, report and an IPS dry run, all in data/
make dashboard    # http://127.0.0.1:5000
make test lint
```

Or step by step:

```bash
python3 scripts/log_parser.py --input sample_data/cowrie_sample.json   # -> data/sessions.csv
python3 scripts/ioc_extractor.py --feed                                # -> data/iocs.json, data/ioc_feed.csv
python3 scripts/report.py                                              # -> data/report.md
python3 scripts/ips_blocker.py --input sample_data/cowrie_sample.json  # dry run, prints iptables rules
python3 dashboard/app.py
```

The sample file is **synthetic**. It's generated by `sample_data/make_sample.py` using the RFC 5737 documentation IP ranges, so you can test the pipeline without real attack data.

## Deploying on EC2

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). In short: move your real SSH daemon to another port, whitelist your IP, run `sudo ./scripts/setup.sh`, then `docker compose -f honeypot/docker-compose.yml up -d`.

## Safety

- Run it only on a dedicated, disposable VM with nothing else on it.
- Keep admin SSH on a separate port, open only to your IP in the security group.
- The dashboard binds to `127.0.0.1`. Reach it with `ssh -L 5000:127.0.0.1:5000 …` and never expose it publicly.
- Treat anything in `honeypot/var/lib/cowrie/downloads/` as live malware: don't run it, and don't commit it.

## License

MIT, see [LICENSE](LICENSE).
