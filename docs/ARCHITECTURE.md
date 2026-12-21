# Architecture

## Data flow

1. **Cowrie** (container) writes one JSON object per event to `honeypot/var/log/cowrie/cowrie.json`. The pipeline uses these event types:
   `cowrie.session.connect`, `cowrie.client.version`, `cowrie.login.failed`, `cowrie.login.success`,
   `cowrie.command.input`, `cowrie.session.file_download`, `cowrie.session.closed`.
2. **`log_parser.py`** groups events by `session` into one row each and writes `data/sessions.csv`. List fields are stored as JSON strings.
3. **`ioc_extractor.py`** reads the sessions and writes `data/iocs.json`: summary counts, per-IP stats, top credentials and commands, URLs and their hosts, payload hashes, ATT&CK technique counts, sessions by country, and a timeline (hourly, or daily for captures longer than three days). With `--feed` it also writes `data/ioc_feed.csv` (`type,value,count,first_seen,last_seen`).
4. **`report.py`** turns `iocs.json` + `blocked.json` into `data/report.md`, with URLs defanged.
5. **`ips_blocker.py`** reads the raw log directly, so it doesn't depend on the other jobs, and adds `DROP` rules for offenders. State is kept in `data/blocked.json` (current blocks) and `data/released.json` (IPs unblocked by `--unblock` or `--expire-days`, and when).
6. **`dashboard/app.py`** serves `iocs.json` and `blocked.json` as JSON APIs (503 if a file is unreadable). The D3 page renders them and refreshes every minute. D3 is served from `dashboard/static/`, so the page loads no third-party code.

Missing input files are skipped with a warning, so the cron jobs run cleanly before Cowrie has logged anything.

## IPS decisions

| Condition (per IP, IPv4 only) | Action |
|---|---|
| internal range or in `config/whitelist.txt` | never blocked |
| any `cowrie.session.file_download`, or a command running `wget` / `curl` / `tftp` / `ftpget` | block, reason `payload_download` |
| failed logins ≥ `--max-failed` (default 5) | block, reason `failed_logins>=N` |
| blocked longer than `--expire-days` | unblock, record in `released.json` |
| in `released.json` | only sessions that started after the release count |

Each run with `--apply` also re-adds every rule in `blocked.json`, because iptables rules don't survive a reboot.

## ATT&CK tagging

| Technique | Rule |
|---|---|
| T1110.001 Password Guessing | any failed login in the session |
| T1078 Valid Accounts | login succeeded (with a default credential) |
| T1059.004 Unix Shell | any command executed |
| T1082 System Information Discovery | `uname`, `/proc/cpuinfo`, `lscpu`, `nproc`, `free -m` |
| T1033 System Owner/User Discovery | `whoami`, `id`, `w` |
| T1105 Ingress Tool Transfer | `wget`, `curl`, `tftp`, `ftpget`, `scp` |
| T1222.002 Linux File Permissions Modification | `chmod` |
| T1053.003 Cron | `crontab`, `/etc/cron` |
| T1098.004 SSH Authorized Keys | `authorized_keys` |
| T1070.004 File Deletion | `rm -f` / `rm -rf` |
| T1496 Resource Hijacking | `xmrig`, `minerd`, `stratum+tcp` |
| T1562.004 Disable or Modify System Firewall | `iptables -F`, `ufw disable` |

These are keyword rules, so they're easy to read and explain but can produce false positives. They're meant for triage, not attribution.

## Firewall layout

```text
INPUT       ─┐
DOCKER-USER ─┴─► HONEYPOT-IPS  (one DROP rule per blocked IP)
DOCKER-USER ──► egress rules for 172.30.0.0/24:
                ESTABLISHED → allow,
                169.254.0.0/16 (cloud metadata) and private ranges → DROP,
                DNS → allow, HTTP/S (rate-limited) → allow, everything else → DROP
```

`scripts/check_isolation.sh` checks this from inside the honeypot network: SSH out and the metadata service must be blocked, and HTTP out allowed (blocked when `ALLOW_DOWNLOADS=0`).
One known gap: traffic from the container to the host itself (for example the admin sshd on 22022) goes through `INPUT`, not `DOCKER-USER`, so these rules don't cover it. The admin sshd only accepts keys.
