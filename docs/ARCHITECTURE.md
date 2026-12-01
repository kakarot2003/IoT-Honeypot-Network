# Architecture

## Data flow

1. **Cowrie** (container) writes one JSON object per event to `honeypot/var/log/cowrie/cowrie.json`. The pipeline uses these event types:
   `cowrie.session.connect`, `cowrie.client.version`, `cowrie.login.failed`, `cowrie.login.success`,
   `cowrie.command.input`, `cowrie.session.file_download`, `cowrie.session.closed`.
2. **`log_parser.py`** groups events by `session` into one row each and writes `data/sessions.csv`. List fields are stored as JSON strings.
3. **`ioc_extractor.py`** reads the sessions and writes `data/iocs.json`: summary counts, per-IP stats, top credentials and commands, URLs and their hosts, payload hashes, ATT&CK technique counts, and sessions by country.
4. **`ips_blocker.py`** reads the raw log directly, so it doesn't depend on the other jobs, and adds `DROP` rules for offenders. State is kept in `data/blocked.json`.
5. **`dashboard/app.py`** serves `iocs.json` and `blocked.json` as JSON APIs. The D3 page renders them.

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
                ESTABLISHED → allow, DNS → allow, HTTP/S (rate-limited) → allow, everything else → DROP
```
