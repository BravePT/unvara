#!/usr/bin/env bash
# ┌─────────────────────────────────────────────────────────────────┐
# │  ⚠️  DEVELOPMENT RESET SCRIPT                                   │
# │  ⚠️  DO NOT RUN ON PRODUCTION NODES                             │
# │                                                                 │
# │  Wipes all Unvara state so you can run install.sh fresh.        │
# │  Requires root — sudo bash reset.sh                             │
# └─────────────────────────────────────────────────────────────────┘
set -euo pipefail

RESET="\033[0m"
BOLD="\033[1m"
RED="\033[0;31m"
YELLOW="\033[0;33m"
GREEN="\033[0;32m"
CYAN="\033[0;36m"
DIM="\033[2m"

step() { echo -e "  ${BOLD}${CYAN}→${RESET}  $*"; }
ok()   { echo -e "  ${GREEN}✓${RESET}  $*"; }
warn() { echo -e "  ${YELLOW}!${RESET}  $*"; }
die()  { echo -e "  ${RED}✗${RESET}  ${BOLD}$*${RESET}" >&2; exit 1; }

# ── root check ─────────────────────────────────────────────────────────────────

[[ "$EUID" -eq 0 ]] || die "Must be run as root. Try: sudo bash reset.sh"

# ── warning prompt ─────────────────────────────────────────────────────────────

echo
echo -e "  ${RED}${BOLD}⚠️  DEVELOPMENT RESET SCRIPT${RESET}"
echo -e "  ${RED}${BOLD}⚠️  DO NOT RUN ON PRODUCTION NODES${RESET}"
echo
echo -e "  ${DIM}This will permanently destroy all Unvara data on this machine:${RESET}"
echo -e "  ${DIM}  • All Unvara services${RESET}"
echo -e "  ${DIM}  • The unvara_basehub database and the unvara PostgreSQL user${RESET}"
echo -e "  ${DIM}  • The unvara system user${RESET}"
echo -e "  ${DIM}  • /opt/unvara/ and everything in it${RESET}"
echo
echo -ne "  ${BOLD}Type YES to continue:${RESET} "
read -r confirm
[[ "$confirm" == "YES" ]] || { echo -e "  ${DIM}Aborted.${RESET}"; exit 0; }
echo

# ── 1. stop and disable services ───────────────────────────────────────────────

step "Stopping Unvara services..."
for unit in $(systemctl list-units --plain --no-legend 'unvara-*.service' 2>/dev/null | awk '{print $1}'); do
    systemctl stop    "$unit" 2>/dev/null || true
    systemctl disable "$unit" 2>/dev/null || true
    ok "Stopped and disabled: $unit"
done

# ── 2. remove service files ────────────────────────────────────────────────────

step "Removing service files..."
rm -f /etc/systemd/system/unvara-*.service
systemctl daemon-reload
ok "Service files removed"

# ── 3. drop database ───────────────────────────────────────────────────────────

step "Dropping database 'unvara_basehub'..."
if command -v psql &>/dev/null; then
    sudo -u postgres psql -c "DROP DATABASE IF EXISTS unvara_basehub;" 2>/dev/null || \
        warn "Could not drop database (PostgreSQL may not be running)"
    ok "Database dropped"
else
    warn "psql not found — skipping database drop"
fi

# ── 4. drop db user ────────────────────────────────────────────────────────────

step "Dropping PostgreSQL role 'unvara'..."
if command -v psql &>/dev/null; then
    sudo -u postgres psql -c "DROP ROLE IF EXISTS unvara;" 2>/dev/null || \
        warn "Could not drop role (PostgreSQL may not be running)"
    ok "Role dropped"
else
    warn "psql not found — skipping role drop"
fi

# ── 5. remove system user ──────────────────────────────────────────────────────

step "Removing system user 'unvara'..."
userdel -r unvara 2>/dev/null || true
ok "System user removed"

# ── 6. remove install directory ────────────────────────────────────────────────

step "Cleaning up SSH known_hosts..."

# read known node IPs from config.json before wiping it
if [ -f /opt/unvara/config.json ]; then
    NODE_IPS=$(python3 -c "
import json
with open('/opt/unvara/config.json') as f:
    c = json.load(f)
for n in c.get('known_nodes', []):
    if n.get('ip'):
        print(n['ip'])
" 2>/dev/null)

    for ip in $NODE_IPS; do
        ssh-keygen -f "/root/.ssh/known_hosts" -R "$ip" 2>/dev/null || true
        ok "Removed known_hosts entry for $ip"
    done
fi

# also clean WireGuard IPs
for wg_ip in $(seq 2 20); do
    ssh-keygen -f "/root/.ssh/known_hosts" \
      -R "10.99.0.${wg_ip}" 2>/dev/null || true
done

ok "SSH known_hosts cleaned"

step "Removing /opt/unvara/..."
rm -rf /opt/unvara/
ok "/opt/unvara/ removed"

# ── 7. reset firewall ─────────────────────────────────────────────────────────

step "Resetting firewall..."
ufw --force reset
ufw --force disable
ok "Firewall reset"

# ── 8. remove WireGuard ────────────────────────────────────────────────────────

step "Removing WireGuard..."
systemctl stop wg-quick@wg0 2>/dev/null || true
systemctl disable wg-quick@wg0 2>/dev/null || true
rm -f /etc/wireguard/wg0.conf
rm -rf /etc/wireguard/
rm -f /etc/sudoers.d/unvara-wg
ok "WireGuard removed"

# ── 9. remove /etc/hosts entry ─────────────────────────────────────────────────

step "Cleaning up /etc/hosts..."
# remove any line added by install.sh: "127.0.1.1  <nodename>"
# install.sh appends lines matching: 127.0.1.1  <word>
sed -i '/^127\.0\.1\.1[[:space:]]/d' /etc/hosts
ok "/etc/hosts cleaned"

# ── 10. reset hostname ─────────────────────────────────────────────────────────

step "Resetting hostname to 'RCPC'..."
hostnamectl set-hostname RCPC
ok "Hostname reset to 'RCPC'"

# ── done ───────────────────────────────────────────────────────────────────────

echo
echo -e "  ${DIM}────────────────────────────────────────${RESET}"
echo
echo -e "  ${GREEN}${BOLD}Unvara reset complete — ready for fresh install${RESET}"
echo
echo -e "  ${DIM}Run: sudo bash install.sh${RESET}"
echo
