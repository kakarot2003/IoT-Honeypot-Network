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

4. **Run setup** (packages, venv, iptables chain + egress rules, cron jobs):
   ```bash
   sudo ./scripts/setup.sh
   ```

5. **Start the honeypot:**
   ```bash
   docker compose -f honeypot/docker-compose.yml up -d
   tail -f honeypot/var/log/cowrie/cowrie.json
   ```

6. **Optional GeoIP:** download `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` from MaxMind (free account), then pass `--geoip-db` / `--asn-db` to `log_parser.py`.

7. **View the dashboard** from your laptop:
   ```bash
   ssh -p 22022 -L 5000:127.0.0.1:5000 ubuntu@<host> \
     'cd IoT-Honeypot-Network && .venv/bin/python dashboard/app.py'
   ```

## Checking the IPS

```bash
sudo iptables -L HONEYPOT-IPS -n --line-numbers   # current blocks
cat data/blocked.json                            # why and when each IP was blocked
tail data/ips.log
```

To unblock an IP: `sudo iptables -D HONEYPOT-IPS -s <ip> -j DROP` and remove it from `data/blocked.json`.

## Tearing down

```bash
docker compose -f honeypot/docker-compose.yml down
sudo rm /etc/cron.d/honeypot
```

Terminate the instance when you're done. A honeypot VM shouldn't be reused for anything else.
