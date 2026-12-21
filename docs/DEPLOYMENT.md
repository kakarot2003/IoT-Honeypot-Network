# Deployment (AWS EC2, Ubuntu 22.04/24.04)

1. **Launch a small instance** (t3.micro is enough) on its own security group:
   - inbound 22/tcp and 23/tcp from `0.0.0.0/0` (these are the honeypot)
   - inbound 22022/tcp from **your IP only** (real admin SSH)

2. **Move the real SSH daemon** before anything else:
   ```bash
   sudo sed -i 's/^#\?Port .*/Port 22022/' /etc/ssh/sshd_config
   sudo systemctl restart ssh
   # reconnect with: ssh -p 22022 ubuntu@<host>
   ```
   On Ubuntu 24.04, sshd is socket-activated. Also run `sudo systemctl disable --now ssh.socket && sudo systemctl enable --now ssh`.

3. **Clone and whitelist yourself:**
   ```bash
   git clone https://github.com/kakarot2003/IoT-Honeypot-Network.git && cd IoT-Honeypot-Network
   echo "<your.public.ip>/32" >> config/whitelist.txt
   ```

4. **Run setup** (packages, venv, iptables chain + egress rules, cron jobs, logrotate):
   ```bash
   sudo ./scripts/setup.sh
   ```
   Options, as environment variables: `BLOCK_DAYS=30` (how long IPS blocks last, `0` = forever) and `ALLOW_DOWNLOADS=1` (let Cowrie fetch payloads over HTTP/S so they can be hashed; `0` blocks all egress except DNS). For example `sudo BLOCK_DAYS=7 ./scripts/setup.sh`.

5. **Start the honeypot:**
   ```bash
   docker compose -f honeypot/docker-compose.yml up -d
   tail -f honeypot/var/log/cowrie/cowrie.json
   ```

   Then check the container can't be used to attack anything else (expects `[+] Containment OK`):
   ```bash
   sudo ./scripts/check_isolation.sh
   ```

6. **Optional GeoIP:** download `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` from MaxMind (free account) and put them in `data/`. The cron job picks them up automatically; without them countries show as `unknown`.

7. **View the dashboard** from your laptop:
   ```bash
   ssh -p 22022 -L 5000:127.0.0.1:5000 ubuntu@<host> \
     'cd IoT-Honeypot-Network && .venv/bin/python dashboard/app.py'
   ```

## Outputs

Every 15 minutes the pipeline refreshes, in `data/`:

| File | What |
|---|---|
| `sessions.csv` | one row per attacker session |
| `iocs.json` | everything the dashboard shows |
| `ioc_feed.csv` | flat indicator list for a SIEM / blocklist |
| `report.md` | Markdown threat report ([example](SAMPLE_REPORT.md)) |
| `pipeline.log`, `ips.log` | job output, rotated weekly |

## Managing the IPS

```bash
sudo .venv/bin/python scripts/ips_blocker.py --list                         # why and when each IP was blocked
sudo .venv/bin/python scripts/ips_blocker.py --unblock 198.51.100.20 --apply  # remove a block
sudo iptables -L HONEYPOT-IPS -n --line-numbers                            # what the kernel has
tail data/ips.log
```

An unblocked IP is recorded in `data/released.json` and is only blocked again if it attacks *after* that point. If you lock yourself out of the honeypot ports, add your IP to `config/whitelist.txt` and unblock it.

## Tearing down

```bash
docker compose -f honeypot/docker-compose.yml down
sudo rm /etc/cron.d/honeypot /etc/logrotate.d/honeypot
```

Terminate the instance when you're done. A honeypot VM shouldn't be reused for anything else.
