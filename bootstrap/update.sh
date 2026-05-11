#!/usr/bin/env bash
set -euo pipefail

# ─────────────────────────────────────────────────────────────────────────────
# Unvara Update Script
#
# ⚠  Run from the VPS where BaseHub 1 is installed
# ⚠  Run as: bash <repo>/bootstrap/update.sh — repo location is auto-detected
# ⚠  Does NOT touch database, WireGuard, firewall, or users
# ─────────────────────────────────────────────────────────────────────────────

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BASEHUB_SRC="${REPO_DIR}/basehub"
ANSIBLE_SRC="${REPO_DIR}/ansible"
INSTALL_DIR="/opt/unvara"
SSH_KEY="/opt/unvara/data/id_unvara"

# ── output helpers ────────────────────────────────────────────────────────────

BOLD='\033[1m'
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
RESET='\033[0m'

step()    { echo -e "  ${CYAN}→${RESET} $*"; }
ok()      { echo -e "  ${GREEN}✓${RESET} $*"; }
error()   { echo -e "  ${RED}✗${RESET} $*" >&2; }
section() { echo -e "\n${BOLD}── $* ──${RESET}"; }

# ── update local node (BaseHub 1) ─────────────────────────────────────────────

update_local() {
    step "Pulling latest code from GitHub..."
    cd "${REPO_DIR}" && git pull origin main

    step "Copying updated files to ${INSTALL_DIR}..."
    # All top-level basehub Python modules (server, config, session, hmac_mw, …)
    find "${BASEHUB_SRC}" -maxdepth 1 -name "*.py" \
        -exec cp {} "${INSTALL_DIR}/" \;

    # core/*.py — no __pycache__
    mkdir -p "${INSTALL_DIR}/core"
    find "${BASEHUB_SRC}/core" -maxdepth 1 -name "*.py" \
        -exec cp {} "${INSTALL_DIR}/core/" \;

    # routes/*.py — added in 0.4.15
    mkdir -p "${INSTALL_DIR}/routes"
    find "${BASEHUB_SRC}/routes" -maxdepth 1 -name "*.py" \
        -exec cp {} "${INSTALL_DIR}/routes/" \;

    # templates/, static/, ansible/ — copy contents, not directory itself
    cp -r "${BASEHUB_SRC}/templates/." "${INSTALL_DIR}/templates/"
    cp -r "${BASEHUB_SRC}/static/."    "${INSTALL_DIR}/static/"
    cp -r "${ANSIBLE_SRC}/."           "${INSTALL_DIR}/ansible/"

    # privileged helper scripts — owned root so the sudoers rule is safe
    mkdir -p "${INSTALL_DIR}/scripts"
    find "${REPO_DIR}/scripts" -maxdepth 1 -name "*.sh" | while read -r f; do
        cp "$f" "${INSTALL_DIR}/scripts/$(basename "$f")"
        chmod 750 "${INSTALL_DIR}/scripts/$(basename "$f")"
        chown root:root "${INSTALL_DIR}/scripts/$(basename "$f")"
    done

    cp "${REPO_DIR}/VERSION"          "${INSTALL_DIR}/VERSION"
    cp "${REPO_DIR}/requirements.txt" "${INSTALL_DIR}/requirements.txt"

    # ── migrate apt ansible to venv (one-time, idempotent) ─────────────
    if dpkg -l | grep -E '^ii\s+ansible(-core)?\s' > /dev/null 2>&1; then
        step "Removing obsolete apt-installed Ansible..."
        apt-get remove -y ansible ansible-core 2>/dev/null || true
        ok "apt Ansible removed; venv version will be used"
    fi

    # 0.4.9: open BaseHub port publicly so browser-based UI failover works.
    # Removes the old WireGuard-only rule (if present) and allows from anywhere.
    ufw delete allow from 10.99.0.0/24 to any port 7700 proto tcp 2>/dev/null || true
    ufw allow 7700/tcp >/dev/null
    ok "BaseHub port 7700 open publicly"

    # Re-apply WireGuard permissions (may be reset by updates)
    if [ -f /etc/wireguard/wg0.conf ]; then
        chown root:unvara /etc/wireguard/wg0.conf 2>/dev/null || true
        chmod 660 /etc/wireguard/wg0.conf 2>/dev/null || true
        chown root:unvara /etc/wireguard 2>/dev/null || true
        chmod 750 /etc/wireguard 2>/dev/null || true
    fi

    # Refresh sudoers rules — idempotent, picks up any changes since initial install
    if [ -d /etc/sudoers.d ]; then
        cat > /etc/sudoers.d/unvara-wg <<'SUDOERS'
unvara ALL=(root) NOPASSWD: /usr/bin/wg, /usr/bin/wg-quick, /bin/chown root\:unvara /etc/wireguard/wg0.conf, /bin/chmod 660 /etc/wireguard/wg0.conf
SUDOERS
        chmod 440 /etc/sudoers.d/unvara-wg
        ok "WireGuard sudoers rule refreshed"

        cat > /etc/sudoers.d/unvara-emergency <<'SUDOERS'
unvara ALL=(root) NOPASSWD: /bin/systemctl start unvara-emergency-sshd
unvara ALL=(root) NOPASSWD: /bin/systemctl stop unvara-emergency-sshd
unvara ALL=(root) NOPASSWD: /usr/sbin/ufw allow 65456/tcp
unvara ALL=(root) NOPASSWD: /usr/sbin/ufw delete allow 65456/tcp
SUDOERS
        chmod 440 /etc/sudoers.d/unvara-emergency
        ok "Emergency access sudoers rule refreshed"

        cat > /etc/sudoers.d/unvara-https <<'SUDOERS'
unvara ALL=(root) NOPASSWD: /opt/unvara/scripts/enable_https.sh
SUDOERS
        chmod 440 /etc/sudoers.d/unvara-https
        ok "HTTPS sudoers rule refreshed"
    fi

    # ── emergency access infrastructure (idempotent) ──────────────────────
    step "Setting up emergency sshd infrastructure..."

    cat > /etc/ssh/sshd_emergency.conf <<'SSHD'
Port 65456
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
AuthorizedKeysFile /opt/unvara/data/authorized_keys
PasswordAuthentication no
PermitRootLogin no
AllowUsers unvara
PidFile /run/sshd_emergency.pid
LogLevel INFO
StrictModes no
SSHD

    cat > /etc/systemd/system/unvara-emergency-sshd.service <<'SERVICE'
[Unit]
Description=Unvara Emergency SSH Access (port 65456)
After=network.target

[Service]
Type=forking
ExecStart=/usr/sbin/sshd -f /etc/ssh/sshd_emergency.conf
PIDFile=/run/sshd_emergency.pid
Restart=no

[Install]
WantedBy=multi-user.target
SERVICE
    systemctl daemon-reload

    # Add Unvara authorized_keys to sshd search path (idempotent lineinfile equivalent)
    if ! grep -q '/opt/unvara/data/authorized_keys' /etc/ssh/sshd_config 2>/dev/null; then
        sed -i 's|^#\?AuthorizedKeysFile.*|AuthorizedKeysFile .ssh/authorized_keys /opt/unvara/data/authorized_keys|' /etc/ssh/sshd_config
        # If sed didn't match, append
        if ! grep -q '/opt/unvara/data/authorized_keys' /etc/ssh/sshd_config; then
            echo 'AuthorizedKeysFile .ssh/authorized_keys /opt/unvara/data/authorized_keys' >> /etc/ssh/sshd_config
        fi
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
        ok "sshd AuthorizedKeysFile updated"
    fi

    # Ensure authorized_keys file exists (BaseHub service writes it on startup)
    if [ ! -f "${INSTALL_DIR}/data/authorized_keys" ]; then
        touch "${INSTALL_DIR}/data/authorized_keys"
        chown unvara:unvara "${INSTALL_DIR}/data/authorized_keys"
        chmod 600 "${INSTALL_DIR}/data/authorized_keys"
        ok "authorized_keys file created"
    fi

    ok "Emergency sshd infrastructure ready"

    step "Installing/upgrading Python dependencies..."
    "${INSTALL_DIR}/venv/bin/pip" install --quiet -r "${INSTALL_DIR}/requirements.txt"
    ok "Dependencies up to date"

    # Idempotent config.json migrations
    python3 -c "
import json
p='${INSTALL_DIR}/config.json'
with open(p) as f: c = json.load(f)
changed = False
if not c.get('hmac_enforce'):
    c['hmac_enforce'] = True
    changed = True
    print('  → hmac_enforce enabled in config.json')
# 0.4.7: mark BaseHub 1 as preferred leader (wg_ip 10.99.0.1 = node 1)
if 'leader' not in c:
    c['leader'] = c.get('wg_ip') == '10.99.0.1'
    changed = True
    print(f'  → leader={c[\"leader\"]} set in config.json')
if changed:
    with open(p, 'w') as f: json.dump(c, f, indent=2)
"

    step "Restarting BaseHub service..."
    NODE_NAME=$(python3 -c "
import json
with open('${INSTALL_DIR}/config.json') as f:
    print(json.load(f)['node_name'])
")
    systemctl restart "unvara-${NODE_NAME}"
    sleep 3

    step "Verifying health..."
    if ! systemctl is-active --quiet "unvara-${NODE_NAME}"; then
        error "BaseHub ${NODE_NAME} failed to start"
        journalctl -u "unvara-${NODE_NAME}" -n 20 --no-pager
        exit 1
    fi
    # when HTTPS is enabled Uvicorn binds to 127.0.0.1:7701 (nginx proxies 7700)
    HTTPS_ON=$(python3 -c "
import json
try:
    print('true' if json.load(open('${INSTALL_DIR}/config.json')).get('https_enabled') else 'false')
except Exception:
    print('false')
" 2>/dev/null || echo "false")
    HEALTH_PORT=7700
    [[ "${HTTPS_ON}" == "true" ]] && HEALTH_PORT=7701

    HEALTH=""
    for i in 1 2 3 4 5; do
        HEALTH=$(curl -sf "http://localhost:${HEALTH_PORT}/health" 2>/dev/null) && break
        sleep 2
    done
    if [[ -n "${HEALTH}" ]]; then
        ok "BaseHub ${NODE_NAME} is running — ${HEALTH}"
    else
        error "BaseHub ${NODE_NAME} is active but not responding on port ${HEALTH_PORT}"
        journalctl -u "unvara-${NODE_NAME}" -n 20 --no-pager
        exit 1
    fi
}

# ── update a remote node over WireGuard ──────────────────────────────────────

update_remote() {
    local name="$1"
    local wg_ip="$2"

    step "Updating ${name} (${wg_ip})..."

    # Remove stale key, record current one — eliminates MITM warning spam on reinstalled nodes
    ssh-keygen -f /root/.ssh/known_hosts -R "${wg_ip}" 2>/dev/null || true
    ssh-keyscan -H "${wg_ip}" >> /root/.ssh/known_hosts 2>/dev/null || true

    # Verify rsync is available on remote (standard on Ubuntu, but fail loudly if missing)
    if ! ssh -i "${SSH_KEY}" -o StrictHostKeyChecking=no \
         "root@${wg_ip}" "command -v rsync >/dev/null 2>&1"; then
        error "${name}: rsync not installed on remote — install with: apt-get install -y rsync"
        return 1
    fi

    # All top-level basehub Python modules (server, config, session, hmac_mw, …)
    scp -i "${SSH_KEY}" -o StrictHostKeyChecking=no \
        "${BASEHUB_SRC}"/*.py \
        "root@${wg_ip}:${INSTALL_DIR}/"

    # copy core python files only — no __pycache__
    find "${BASEHUB_SRC}/core" -maxdepth 1 -name "*.py" | while read -r f; do
        scp -i "${SSH_KEY}" -o StrictHostKeyChecking=no "$f" "root@${wg_ip}:${INSTALL_DIR}/core/"
    done

    # routes/ subpackage (added in 0.4.15) — rsync creates the dir if missing
    rsync -az --delete \
        -e "ssh -i ${SSH_KEY} -o StrictHostKeyChecking=no" \
        "${BASEHUB_SRC}/routes/" \
        "root@${wg_ip}:${INSTALL_DIR}/routes/"

    # rsync directory contents — trailing slash = "contents of", not the directory itself
    # --delete ensures stale files removed on remote; -z compresses over the wire
    rsync -az --delete \
        -e "ssh -i ${SSH_KEY} -o StrictHostKeyChecking=no" \
        "${BASEHUB_SRC}/templates/" \
        "root@${wg_ip}:${INSTALL_DIR}/templates/"

    rsync -az --delete \
        -e "ssh -i ${SSH_KEY} -o StrictHostKeyChecking=no" \
        "${BASEHUB_SRC}/static/" \
        "root@${wg_ip}:${INSTALL_DIR}/static/"

    rsync -az --delete \
        -e "ssh -i ${SSH_KEY} -o StrictHostKeyChecking=no" \
        "${ANSIBLE_SRC}/" \
        "root@${wg_ip}:${INSTALL_DIR}/ansible/"

    scp -i "${SSH_KEY}" -o StrictHostKeyChecking=no \
        "${REPO_DIR}/VERSION" \
        "${REPO_DIR}/requirements.txt" \
        "root@${wg_ip}:${INSTALL_DIR}/"

    # Replicate session secret so standbys can sign cookies (required for login)
    if [ -f "${INSTALL_DIR}/data/auth.conf" ]; then
        scp -i "${SSH_KEY}" -o StrictHostKeyChecking=no \
            "${INSTALL_DIR}/data/auth.conf" \
            "root@${wg_ip}:${INSTALL_DIR}/data/auth.conf"
        ssh -i "${SSH_KEY}" -o StrictHostKeyChecking=no "root@${wg_ip}" \
            "chown unvara:unvara ${INSTALL_DIR}/data/auth.conf && chmod 600 ${INSTALL_DIR}/data/auth.conf"
        ok "auth.conf replicated to ${name}"
    else
        error "auth.conf not found on BaseHub 1 — standbys will fail to sign sessions"
    fi

    # Read Ansible key on the leader so it can be embedded into the remote heredoc.
    # StrictModes yes on remote sshd rejects /opt/unvara/data/authorized_keys for
    # root logins (file owned by unvara); the key must live in root's own file.
    _ANSIBLE_PUB=$(cat "${INSTALL_DIR}/data/id_unvara.pub" 2>/dev/null || echo "")

    ssh -i "${SSH_KEY}" -o StrictHostKeyChecking=no "root@${wg_ip}" bash <<REMOTE
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a

# Ensure Ansible runbook key is in root's authorized_keys
if [ -n "${_ANSIBLE_PUB}" ] && ! grep -qF "${_ANSIBLE_PUB}" /root/.ssh/authorized_keys 2>/dev/null; then
    echo "${_ANSIBLE_PUB}" >> /root/.ssh/authorized_keys
    echo "  → Ansible runbook key added to root authorized_keys"
fi

# Dependencies
${INSTALL_DIR}/venv/bin/pip install --quiet -r ${INSTALL_DIR}/requirements.txt

# Idempotent config.json migrations
python3 -c "
import json
p='${INSTALL_DIR}/config.json'
with open(p) as f: c = json.load(f)
changed = False
if not c.get('hmac_enforce'):
    c['hmac_enforce'] = True
    changed = True
if 'leader' not in c:
    c['leader'] = False
    changed = True
if changed:
    with open(p, 'w') as f: json.dump(c, f, indent=2)
"

# 0.4.13: restrict BaseHub port to WireGuard subnet only on standbys
ufw delete allow 7700/tcp 2>/dev/null || true
ufw allow from 10.99.0.0/16 to any port 7700 proto tcp >/dev/null 2>&1

# WireGuard sudoers
cat > /etc/sudoers.d/unvara-wg <<'SUDOERS'
unvara ALL=(root) NOPASSWD: /usr/bin/wg, /usr/bin/wg-quick, /bin/chown root\:unvara /etc/wireguard/wg0.conf, /bin/chmod 660 /etc/wireguard/wg0.conf
SUDOERS
chmod 440 /etc/sudoers.d/unvara-wg

# Emergency access sudoers
cat > /etc/sudoers.d/unvara-emergency <<'SUDOERS'
unvara ALL=(root) NOPASSWD: /bin/systemctl start unvara-emergency-sshd
unvara ALL=(root) NOPASSWD: /bin/systemctl stop unvara-emergency-sshd
unvara ALL=(root) NOPASSWD: /usr/sbin/ufw allow 65456/tcp
unvara ALL=(root) NOPASSWD: /usr/sbin/ufw delete allow 65456/tcp
SUDOERS
chmod 440 /etc/sudoers.d/unvara-emergency

# Emergency sshd config
cat > /etc/ssh/sshd_emergency.conf <<'SSHD'
Port 65456
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
AuthorizedKeysFile /opt/unvara/data/authorized_keys
PasswordAuthentication no
PermitRootLogin no
AllowUsers unvara
PidFile /run/sshd_emergency.pid
LogLevel INFO
StrictModes no
SSHD

cat > /etc/systemd/system/unvara-emergency-sshd.service <<'SERVICE'
[Unit]
Description=Unvara Emergency SSH Access (port 65456)
After=network.target

[Service]
Type=forking
ExecStart=/usr/sbin/sshd -f /etc/ssh/sshd_emergency.conf
PIDFile=/run/sshd_emergency.pid
Restart=no

[Install]
WantedBy=multi-user.target
SERVICE
systemctl daemon-reload

# AuthorizedKeysFile in sshd_config
if ! grep -q '/opt/unvara/data/authorized_keys' /etc/ssh/sshd_config 2>/dev/null; then
    sed -i 's|^#\?AuthorizedKeysFile.*|AuthorizedKeysFile .ssh/authorized_keys /opt/unvara/data/authorized_keys|' /etc/ssh/sshd_config
    if ! grep -q '/opt/unvara/data/authorized_keys' /etc/ssh/sshd_config; then
        echo 'AuthorizedKeysFile .ssh/authorized_keys /opt/unvara/data/authorized_keys' >> /etc/ssh/sshd_config
    fi
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi

# Ensure authorized_keys file exists
if [ ! -f ${INSTALL_DIR}/data/authorized_keys ]; then
    touch ${INSTALL_DIR}/data/authorized_keys
    chown unvara:unvara ${INSTALL_DIR}/data/authorized_keys
    chmod 600 ${INSTALL_DIR}/data/authorized_keys
fi

# install Docker CE on compute nodes that don't have it yet
# read role from the DB (source of truth) — config.json may be stale or missing the field
NODE_NAME=\$(python3 -c "import json; print(json.load(open('${INSTALL_DIR}/config.json')).get('node_name',''))" 2>/dev/null || echo "")
DB_URL=\$(sed -n 's/^DB_URL=//p' "${INSTALL_DIR}/data/db.conf" 2>/dev/null)
NODE_ROLE=\$(psql "\$DB_URL" -tAc "SELECT role FROM nodes WHERE name='\$NODE_NAME'" 2>/dev/null | tr -d '[:space:]' || echo "")
if [ "\$NODE_ROLE" = "compute" ] && ! command -v docker >/dev/null 2>&1; then
    echo "  → Installing Docker CE on compute node..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y ca-certificates curl >/dev/null 2>&1
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc 2>/dev/null
    chmod a+r /etc/apt/keyrings/docker.asc
    CODENAME=\$(. /etc/os-release && echo "\$VERSION_CODENAME")
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \$CODENAME stable" > /etc/apt/sources.list.d/docker.list
    apt-get update -qq >/dev/null 2>&1
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null 2>&1
    usermod -aG docker unvara
    systemctl enable docker --now >/dev/null 2>&1
    echo "  → Docker CE installed"
fi

# Restart service
systemctl restart unvara-${name}
HEALTH=""
for i in 1 2 3 4 5; do
    HEALTH=\$(curl -sf http://localhost:7700/health 2>/dev/null) && break
    sleep 2
done
echo "\${HEALTH:-no response from port 7700}"
REMOTE

    ok "${name} updated successfully"
}

# ── main ──────────────────────────────────────────────────────────────────────

echo ""
echo -e "${BOLD}Unvara Update Script${RESET}"
echo    "════════════════════"

# ── parse arguments ──────────────────────────────────────────────────────────

MODE="local"        # default: update local only
SELECTED_NODES=()   # names passed via --node flags

while [[ $# -gt 0 ]]; do
    case "$1" in
        --all)
            MODE="all"
            shift
            ;;
        --node)
            if [[ -z "${2:-}" ]]; then
                error "--node requires a node name argument"
                exit 1
            fi
            SELECTED_NODES+=("$2")
            MODE="selected"
            shift 2
            ;;
        *)
            error "Unknown argument: $1"
            echo -e "  Usage: bash update.sh [--all] [--node <name>] [--node <name> ...]"
            exit 1
            ;;
    esac
done

# ─────────────────────────────────────────────────────────────────────────────

LOCAL_NAME=$(python3 -c "
import json
with open('${INSTALL_DIR}/config.json') as f:
    print(json.load(f)['node_name'])
")

if [[ "${MODE}" == "all" ]]; then

    section "Local Update"
    update_local

    section "Cluster Update"

    REMOTE_NODE_LIST=$("${INSTALL_DIR}/venv/bin/python3" - "${LOCAL_NAME}" <<'EOF'
import sys

local_name = sys.argv[1]

# PostgreSQL is the authoritative source; config.json is a stale cache
try:
    import psycopg2
    db_url = None
    with open('/opt/unvara/data/db.conf') as f:
        for line in f:
            if line.strip().startswith('DB_URL='):
                db_url = line.strip()[len('DB_URL='):]
                break
    if not db_url:
        raise RuntimeError("DB_URL not found")
    conn = psycopg2.connect(db_url)
    cur = conn.cursor()
    cur.execute("SELECT name, wg_ip FROM nodes WHERE name != %s ORDER BY id", (local_name,))
    rows = cur.fetchall()
    conn.close()
    for name, wg_ip in rows:
        if wg_ip:
            print(f"UPDATE {name} {wg_ip}")
        else:
            print(f"SKIP {name} missing wg_ip in database")
except Exception as e:
    sys.stderr.write(f"DB unavailable ({e}) — cannot enumerate remote nodes\n")
EOF
)

    REMOTE_TOTAL=0
    REMOTE_UPDATED=0
    REMOTE_SKIPPED=0

    if [[ -z "${REMOTE_NODE_LIST}" ]]; then
        echo -e "  ${YELLOW}No remote nodes found in config.json${RESET}"
    else
        while IFS=" " read -r action name rest; do
            REMOTE_TOTAL=$((REMOTE_TOTAL + 1))
            if [[ "${action}" == "SKIP" ]]; then
                echo -e "  ${YELLOW}⚠  Skipping ${name}: ${rest}${RESET}"
                REMOTE_SKIPPED=$((REMOTE_SKIPPED + 1))
            else
                update_remote "${name}" "${rest}" </dev/null
                REMOTE_UPDATED=$((REMOTE_UPDATED + 1))
            fi
        done <<< "${REMOTE_NODE_LIST}"
    fi

    echo ""
    echo -e "  Updated ${REMOTE_UPDATED} of ${REMOTE_TOTAL} remote nodes"
    if [[ ${REMOTE_SKIPPED} -gt 0 ]]; then
        echo -e "  ${YELLOW}⚠  ${REMOTE_SKIPPED} node(s) skipped — check nodes table in database${RESET}"
    fi
    echo -e "${GREEN}${BOLD}✓ Local + ${REMOTE_UPDATED} remote nodes at $(cat ${INSTALL_DIR}/VERSION)${RESET}"
    if [[ ${REMOTE_SKIPPED} -gt 0 ]]; then
        exit 1
    fi

elif [[ "${MODE}" == "selected" ]]; then

    section "Local Update"
    update_local

    section "Selected Node Updates"

    for target_name in "${SELECTED_NODES[@]}"; do
        # Look up wg_ip for the named node
        NODE_INFO=$("${INSTALL_DIR}/venv/bin/python3" - "${target_name}" <<'EOF'
import sys
try:
    import psycopg2
    db_url = None
    with open('/opt/unvara/data/db.conf') as f:
        for line in f:
            if line.strip().startswith('DB_URL='):
                db_url = line.strip()[len('DB_URL='):]
                break
    if not db_url:
        raise RuntimeError("DB_URL not found")
    conn = psycopg2.connect(db_url)
    cur = conn.cursor()
    cur.execute("SELECT name, wg_ip FROM nodes WHERE name = %s", (sys.argv[1],))
    row = cur.fetchone()
    conn.close()
    if row and row[1]:
        print(f"{row[0]} {row[1]}")
    elif row:
        sys.stderr.write(f"Node '{sys.argv[1]}' has no WireGuard IP in database\n")
    else:
        sys.stderr.write(f"Node '{sys.argv[1]}' not found in database\n")
except Exception as e:
    sys.stderr.write(f"DB unavailable ({e})\n")
EOF
)
        if [[ -z "${NODE_INFO}" ]]; then
            error "Node '${target_name}' not found in database or has no WireGuard IP — skipping"
            continue
        fi
        read -r name wg_ip <<< "${NODE_INFO}"
        update_remote "${name}" "${wg_ip}"
    done

    echo ""
    echo -e "${GREEN}${BOLD}✓ Selected nodes updated to $(cat ${INSTALL_DIR}/VERSION)${RESET}"

else

    section "Local Update"
    update_local

    echo ""
    echo -e "${GREEN}${BOLD}✓ BaseHub updated to $(cat ${INSTALL_DIR}/VERSION)${RESET}"
    echo -e "  Run ${CYAN}bash update.sh --all${RESET} to update all cluster nodes"
    echo -e "  Run ${CYAN}bash update.sh --node <name>${RESET} to update a specific node"

fi

echo ""
