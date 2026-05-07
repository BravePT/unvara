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
echo -e "  ${RED}${BOLD}⚠  DEVELOPMENT RESET SCRIPT${RESET}"
echo -e "  ${RED}${BOLD}⚠  DO NOT RUN ON PRODUCTION NODES${RESET}"
echo
echo -e "  ${DIM}This will permanently destroy all Unvara data on this machine:${RESET}"
echo -e "  ${DIM}  • All Unvara services (BaseHub + emergency sshd)${RESET}"
echo -e "  ${DIM}  • nginx (if installed by Unvara for HTTPS)${RESET}"
echo -e "  ${DIM}  • The unvara_basehub database and unvara PostgreSQL user${RESET}"
echo -e "  ${DIM}  • The unvara system user${RESET}"
echo -e "  ${DIM}  • /opt/unvara/ and everything in it${RESET}"
echo -e "  ${DIM}  • WireGuard interface wg0${RESET}"
echo -e "  ${DIM}  • All Unvara sudoers rules${RESET}"
echo
echo -ne "  ${BOLD}Type YES to continue:${RESET} "
read -r confirm
[[ "$confirm" == "YES" ]] || { echo -e "  ${DIM}Aborted.${RESET}"; exit 0; }
echo

# ── 1. stop and disable unvara services ───────────────────────────────────────

step "Stopping Unvara services..."
for unit in $(systemctl list-units --plain --no-legend 'unvara-*.service' 2>/dev/null | awk '{print $1}'); do
    systemctl stop    "$unit" 2>/dev/null || true
    systemctl disable "$unit" 2>/dev/null || true
    ok "  stopped: $unit"
done

# ── 2. stop nginx (if installed by Unvara for HTTPS) ──────────────────────────

step "Stopping nginx (if present)..."
if systemctl is-active --quiet nginx 2>/dev/null; then
    systemctl stop nginx
    systemctl disable nginx 2>/dev/null || true
    ok "nginx stopped and disabled"
else
    ok "nginx not running — skipped"
fi

# remove Unvara nginx site config and all three certbot hooks
rm -f /etc/nginx/sites-enabled/unvara
rm -f /etc/nginx/sites-available/unvara
rm -f /etc/letsencrypt/renewal-hooks/pre/unvara-stop-nginx.sh
rm -f /etc/letsencrypt/renewal-hooks/deploy/unvara-nginx.sh
rm -f /etc/letsencrypt/renewal-hooks/post/unvara-start-nginx.sh
ok "nginx Unvara config and certbot hooks removed"

# ── 3. remove service files ────────────────────────────────────────────────────

step "Removing service files..."
rm -f /etc/systemd/system/unvara-*.service
rm -f /etc/systemd/system/unvara-emergency-sshd.service
systemctl daemon-reload
ok "Service files removed"

# ── 4. remove emergency sshd config ───────────────────────────────────────────

step "Removing emergency sshd config..."
rm -f /etc/ssh/sshd_emergency.conf
ok "Emergency sshd config removed"

# ── 5. clean sshd_config ──────────────────────────────────────────────────────

step "Cleaning sshd_config..."
if grep -q '/opt/unvara/data/authorized_keys' /etc/ssh/sshd_config 2>/dev/null; then
    sed -i 's|AuthorizedKeysFile .ssh/authorized_keys /opt/unvara/data/authorized_keys|AuthorizedKeysFile .ssh/authorized_keys|' /etc/ssh/sshd_config
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    ok "sshd_config AuthorizedKeysFile restored"
else
    ok "sshd_config — no changes needed"
fi

# ── 6. remove sudoers rules ────────────────────────────────────────────────────

step "Removing Unvara sudoers rules..."
rm -f /etc/sudoers.d/unvara-wg
rm -f /etc/sudoers.d/unvara-emergency
rm -f /etc/sudoers.d/unvara-https
ok "Sudoers rules removed"

# ── 7. drop database ───────────────────────────────────────────────────────────

step "Dropping database 'unvara_basehub'..."
if command -v psql &>/dev/null; then
    sudo -u postgres psql -c "DROP DATABASE IF EXISTS unvara_basehub;" 2>/dev/null || \
        warn "Could not drop database (PostgreSQL may not be running)"
    ok "Database dropped"
else
    warn "psql not found — skipping database drop"
fi

# ── 8. drop db user ────────────────────────────────────────────────────────────

step "Dropping PostgreSQL role 'unvara'..."
if command -v psql &>/dev/null; then
    sudo -u postgres psql -c "DROP ROLE IF EXISTS unvara;" 2>/dev/null || \
        warn "Could not drop role (PostgreSQL may not be running)"
    ok "Role dropped"
else
    warn "psql not found — skipping role drop"
fi

# ── 9. remove system user ──────────────────────────────────────────────────────

step "Removing system user 'unvara'..."
userdel -r unvara 2>/dev/null || true
ok "System user removed"

# ── 10. clean SSH known_hosts ─────────────────────────────────────────────────

step "Cleaning SSH known_hosts..."
for wg_ip in $(seq 2 20); do
    ssh-keygen -f "/root/.ssh/known_hosts" -R "10.99.0.${wg_ip}" 2>/dev/null || true
done
ok "SSH known_hosts cleaned"

# ── 11. remove install directory ──────────────────────────────────────────────

step "Removing /opt/unvara/..."
rm -rf /opt/unvara/
ok "/opt/unvara/ removed"

# ── 12. reset firewall ────────────────────────────────────────────────────────

step "Resetting firewall..."
ufw --force reset
ufw --force disable
ok "Firewall reset"

# ── 13. remove WireGuard ──────────────────────────────────────────────────────

step "Removing WireGuard..."
systemctl stop wg-quick@wg0 2>/dev/null || true
systemctl disable wg-quick@wg0 2>/dev/null || true
ip link delete wg0 2>/dev/null || true   # safety net if wg-quick down failed
rm -f /etc/wireguard/wg0.conf
rm -rf /etc/wireguard/
ok "WireGuard removed"

# ── 14. clean /etc/hosts ──────────────────────────────────────────────────────

step "Cleaning /etc/hosts..."
sed -i '/^127\.0\.1\.1[[:space:]]/d' /etc/hosts
ok "/etc/hosts cleaned"

# ── 15. reset hostname ────────────────────────────────────────────────────────

step "Resetting hostname..."
hostnamectl set-hostname "localhost"
ok "Hostname reset"

# ── done ──────────────────────────────────────────────────────────────────────

echo
echo -e "  ${DIM}────────────────────────────────────────${RESET}"
echo
echo -e "  ${GREEN}${BOLD}✓ Unvara reset complete — ready for fresh install${RESET}"
echo
echo -e "  ${DIM}Run: sudo bash install.sh${RESET}"
echo
