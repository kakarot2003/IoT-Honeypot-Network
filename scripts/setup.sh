#!/usr/bin/env bash
# Host setup for the honeypot (Ubuntu on AWS EC2). Run as root from the repo root:
#   sudo ./scripts/setup.sh
# Before running: move your real sshd off port 22 (e.g. Port 22022 in /etc/ssh/sshd_config),
# open 22022 only to your IP in the EC2 security group, and add your IP to config/whitelist.txt.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
CHAIN="HONEYPOT-IPS"
HONEYNET="172.30.0.0/24"
ALLOW_DOWNLOADS="${ALLOW_DOWNLOADS:-1}"   # 1 = let Cowrie fetch payloads over HTTP/S so we can hash them

if [[ $EUID -ne 0 ]]; then echo "run as root" >&2; exit 1; fi
# iptables-persistent otherwise stops at an interactive "save current rules?" prompt
export DEBIAN_FRONTEND=noninteractive

echo "[*] Installing packages"
apt-get update -qq
apt-get install -y -qq docker.io docker-compose-v2 python3-venv iptables-persistent >/dev/null

echo "[*] Python environment"
python3 -m venv "$REPO/.venv"
"$REPO/.venv/bin/pip" install -q -r "$REPO/requirements.txt"

echo "[*] Log directories (Cowrie runs as uid 999 in the container)"
mkdir -p "$REPO/honeypot/var/log/cowrie" "$REPO/honeypot/var/lib/cowrie/tty" \
         "$REPO/honeypot/var/lib/cowrie/downloads" "$REPO/honeypot/var/run" "$REPO/data"
chown -R 999:999 "$REPO/honeypot/var"

echo "[*] Firewall: IPS chain, hooked into INPUT and DOCKER-USER"
iptables -w -N "$CHAIN" 2>/dev/null || true
iptables -w -C INPUT -j "$CHAIN" 2>/dev/null || iptables -w -I INPUT 1 -j "$CHAIN"
iptables -w -N DOCKER-USER 2>/dev/null || true
iptables -w -C DOCKER-USER -j "$CHAIN" 2>/dev/null || iptables -w -I DOCKER-USER 1 -j "$CHAIN"

echo "[*] Firewall: egress control for the honeypot subnet"
# Replies to attackers are always allowed; new outbound connections are not, except DNS
# and (optionally) HTTP/S so Cowrie can download and hash malware samples.
# Rules are inserted at fixed positions (after the IPS jump) because Docker may end
# DOCKER-USER with a RETURN, which would make appended rules dead. -C keeps reruns idempotent.
pos=2
add_rule() {
  iptables -w -C DOCKER-USER "$@" 2>/dev/null || iptables -w -I DOCKER-USER "$pos" "$@"
  pos=$((pos + 1))
}
add_rule -s "$HONEYNET" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
add_rule -s "$HONEYNET" -p udp --dport 53 -j RETURN
if [[ "$ALLOW_DOWNLOADS" == "1" ]]; then
  add_rule -s "$HONEYNET" -p tcp -m multiport --dports 80,443 -m limit --limit 20/min -j RETURN
fi
add_rule -s "$HONEYNET" -j DROP
netfilter-persistent save >/dev/null

echo "[*] Cron: run the IPS every 5 minutes, refresh IoCs every 15 (all rotated logs)"
cat > /etc/cron.d/honeypot <<EOF
*/5 * * * * root cd $REPO && .venv/bin/python scripts/ips_blocker.py --input honeypot/var/log/cowrie/cowrie.json --apply >> data/ips.log 2>&1
*/15 * * * * root cd $REPO && { .venv/bin/python scripts/log_parser.py --input honeypot/var/log/cowrie/cowrie.json* && .venv/bin/python scripts/ioc_extractor.py; } >> data/pipeline.log 2>&1
EOF

echo "[+] Done. Start the honeypot with: docker compose -f honeypot/docker-compose.yml up -d"
