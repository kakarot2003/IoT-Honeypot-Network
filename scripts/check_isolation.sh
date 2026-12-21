#!/usr/bin/env bash
# Verify the honeypot's network containment from inside its Docker network.
# Run as root on the honeypot host, after setup.sh and with the honeypot running:
#   sudo ./scripts/check_isolation.sh
# A throwaway busybox container joins the honeypot network and tries the connections
# a compromised honeypot would. Nothing is sent to the honeypot itself.
set -uo pipefail

NET="${HONEYPOT_NET:-honeypot_honeynet}"
ALLOW_DOWNLOADS="${ALLOW_DOWNLOADS:-1}"

if [[ $EUID -ne 0 ]]; then echo "run as root" >&2; exit 1; fi
if ! docker network inspect "$NET" >/dev/null 2>&1; then
  echo "docker network $NET not found; start the honeypot first" >&2; exit 1
fi

fail=0
probe() {  # probe <description> <expect: blocked|allowed> <shell test that succeeds if reachable>
  local desc="$1" expect="$2" test="$3" got
  if docker run --rm --network "$NET" busybox:stable sh -c "$test" >/dev/null 2>&1; then got=allowed; else got=blocked; fi
  if [[ "$got" == "$expect" ]]; then
    printf 'PASS  %-46s %s\n' "$desc" "$got"
  else
    printf 'FAIL  %-46s %s (expected %s)\n' "$desc" "$got" "$expect"; fail=1
  fi
}

# A host that answers on both 22 and 80, so "blocked" can only mean our firewall.
TARGET="github.com"

echo "Egress checks from network $NET:"
probe "SSH out to the internet (tcp/22)" blocked \
  "timeout 8 nc -w 5 $TARGET 22 </dev/null | head -c 3 | grep -q SSH"
# Any HTTP reply counts as reachable: IMDSv2 answers an unauthenticated GET with 401.
probe "AWS metadata service (169.254.169.254:80)" blocked \
  "printf 'GET /latest/meta-data/ HTTP/1.0\r\n\r\n' | timeout 8 nc -w 5 169.254.169.254 80 | head -1 | grep -q HTTP"
if [[ "$ALLOW_DOWNLOADS" == "1" ]]; then
  probe "HTTP out (tcp/80, allowed for payload capture)" allowed \
    "printf 'HEAD / HTTP/1.0\r\nHost: $TARGET\r\n\r\n' | timeout 8 nc -w 5 $TARGET 80 | head -1 | grep -q HTTP"
else
  probe "HTTP out (tcp/80, ALLOW_DOWNLOADS=0)" blocked \
    "printf 'HEAD / HTTP/1.0\r\nHost: $TARGET\r\n\r\n' | timeout 8 nc -w 5 $TARGET 80 | head -1 | grep -q HTTP"
fi

echo
if [[ $fail -eq 0 ]]; then echo "[+] Containment OK"; else echo "[!] Containment check failed: rerun setup.sh and check iptables -L DOCKER-USER -n"; fi
exit $fail
