#!/usr/bin/env bash
set -euo pipefail

# ── colors ─────────────────────────────────────────────────────────────────────

RESET="\033[0m"
BOLD="\033[1m"
GREEN="\033[0;32m"
CYAN="\033[0;36m"
YELLOW="\033[0;33m"
RED="\033[0;31m"
DIM="\033[2m"

# ── constants ──────────────────────────────────────────────────────────────────

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${SCRIPT_DIR}/.."
REPO_BASEHUB="${SCRIPT_DIR}/../basehub"

PYTHON_BIN="python3"
REQUIRED_MAJOR=3
REQUIRED_MINOR=10
BASEHUB_USER="unvara"
BASEHUB_INSTALL_DIR="/opt/unvara"
VENV_DIR="${BASEHUB_INSTALL_DIR}/venv"
VENV_PYTHON="${VENV_DIR}/bin/python"
VENV_PIP="${VENV_DIR}/bin/pip"
# NODE_NAME, BASEHUB_SERVICE, SERVICE_FILE, IS_FIRST_NODE, and BASEHUB1_IP
# are all set at runtime. Intentionally not initialised here.
NODE_NAME=""
BASEHUB_SERVICE=""
SERVICE_FILE=""
IS_FIRST_NODE=""
BASEHUB1_IP=""

_LOG_FILE="/tmp/unvara-install-$(date +%s).log"

# ── environment ─────────────────────────────────────────────────────────────────
# Suppress interactive apt prompts and the Ubuntu 24.04 needrestart dialog.
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a

# ── output helpers ─────────────────────────────────────────────────────────────

banner() {
    echo -e "${CYAN}${BOLD}"
    echo "  ██╗   ██╗███╗   ██╗██╗   ██╗ █████╗ ██████╗  █████╗ "
    echo "  ██║   ██║████╗  ██║██║   ██║██╔══██╗██╔══██╗██╔══██╗"
    echo "  ██║   ██║██╔██╗ ██║██║   ██║███████║██████╔╝███████║"
    echo "  ██║   ██║██║╚██╗██║╚██╗ ██╔╝██╔══██║██╔══██╗██╔══██║"
    echo "  ╚██████╔╝██║ ╚████║ ╚████╔╝ ██║  ██║██║  ██╗██║  ██║"
    echo "   ╚═════╝ ╚═╝  ╚═══╝  ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝"
    echo -e "${RESET}"
    echo -e "  ${DIM}Alpha Installer${RESET}"
    echo -e "  ${DIM}Log: ${_LOG_FILE}${RESET}"
    echo
}

# ── progress tracking ──────────────────────────────────────────────────────────

_LOG=()           # all messages buffered for final log
_PROG=0           # current automated section counter
_PROG_TOTAL=9     # Python Tools Users Database Keys Files Service Firewall WireGuard
_AUTO=false       # true after interactive setup completes
_CUR_LABEL=""     # section label currently shown on the bar
_DIED=false       # set by die() so the EXIT trap doesn't double-print

_log_file() {
    # strip ANSI escape codes and write clean text to the log file
    printf '%s\n' "$*" | sed 's/\x1b\[[0-9;]*[a-zA-Z]//g' >> "$_LOG_FILE" 2>/dev/null || true
}

_redraw_bar() {
    local label="${1:-}"
    local pct=$(( _PROG * 20 / _PROG_TOTAL ))
    [[ $pct -gt 20 ]] && pct=20
    local bar=''
    for (( i=0; i<pct; i++ )); do bar+='█'; done
    for (( i=pct; i<20; i++ )); do bar+='░'; done
    printf "\r  ${CYAN}${bar}${RESET}  ${DIM}%2d/%-2d${RESET}  %-42s" \
           "$_PROG" "$_PROG_TOTAL" "$label"
}

_run_with_spinner() {
    # Usage: _run_with_spinner "label" cmd [args...]
    # In AUTO mode: runs cmd in background, animates the bar label, redirects all
    # output to the log file. In verbose mode: runs cmd directly.
    local label="$1"
    shift
    if [[ "$_AUTO" == "false" ]]; then
        "$@"
        return $?
    fi
    "$@" >> "$_LOG_FILE" 2>&1 &
    local pid=$!
    local frames='/-\|'
    local i=0
    while kill -0 "$pid" 2>/dev/null; do
        _redraw_bar "${frames:$((i % 4)):1}  ${label}"
        sleep 0.15
        i=$(( i + 1 ))
    done
    wait "$pid"
    return $?
}

_flush_log() {
    printf "\n\n"
    echo -e "  ${DIM}── Install log ──────────────────────────────────────────${RESET}"
    local line
    for line in "${_LOG[@]}"; do
        echo -e "$line"
    done
    echo
    echo -e "  ${DIM}Full log saved to: ${_LOG_FILE}${RESET}"
    echo
}

_trap_exit() {
    local code=$?
    [[ $code -eq 0 ]] && return
    # die() already printed the error — just flush the log and exit
    if [[ "$_DIED" == "true" ]]; then
        _flush_log
        return
    fi
    # set -e fired without die() — print context then flush
    if [[ "$_AUTO" == "true" ]]; then
        printf "\n\n  ${RED}✗${RESET}  ${BOLD}Install failed in: ${_CUR_LABEL:-unknown}  (exit ${code})${RESET}\n\n"
    else
        printf "\n\n  ${RED}✗${RESET}  ${BOLD}Install failed (exit ${code})${RESET}\n\n"
    fi
    printf "  ${DIM}Full log: ${_LOG_FILE}${RESET}\n\n"
    _flush_log
}
trap '_trap_exit' EXIT
trap 'kill $(jobs -p) 2>/dev/null; exit 130' INT TERM

step() {
    _LOG+=("  ${BOLD}${CYAN}→${RESET}  $*")
    _log_file "  →  $*"
    if [[ "$_AUTO" == "false" ]]; then echo -e "  ${BOLD}${CYAN}→${RESET}  $*"; fi
}

ok() {
    _LOG+=("  ${GREEN}✓${RESET}  $*")
    _log_file "  ✓  $*"
    if [[ "$_AUTO" == "false" ]]; then echo -e "  ${GREEN}✓${RESET}  $*"; fi
}

warn() {
    _LOG+=("  ${YELLOW}!${RESET}  $*")
    _log_file "  !  $*"
    if [[ "$_AUTO" == "true" ]]; then
        printf "\n  ${YELLOW}!${RESET}  $*\n"
        _redraw_bar "$_CUR_LABEL"
    else
        echo -e "  ${YELLOW}!${RESET}  $*"
    fi
}

die() {
    _DIED=true
    _log_file "  ✗  $*"
    if [[ "$_AUTO" == "true" ]]; then printf "\n"; fi
    echo -e "  ${RED}✗${RESET}  ${BOLD}$*${RESET}" >&2
    exit 1
}

section() {
    _LOG+=("" "  ${BOLD}── $* ${RESET}${DIM}──────────────────────────────────────${RESET}")
    _log_file ""
    _log_file "  ── $* ──"
    if [[ "$_AUTO" == "true" ]]; then
        _PROG=$(( _PROG + 1 ))
        _CUR_LABEL="$*"
        _redraw_bar "$*"
    else
        echo
        echo -e "  ${DIM}────────────────────────────────────────${RESET}"
        echo -e "  ${BOLD}$*${RESET}"
        echo
    fi
}

# ── node name ──────────────────────────────────────────────────────────────────

ask_cluster_position() {
    local answer
    echo -ne "  ${BOLD}Is this the first node in the cluster?${RESET} ${DIM}(y/n):${RESET} "
    read -r answer

    if [[ "$answer" =~ ^[Yy]$ ]]; then
        IS_FIRST_NODE="true"
        ok "First node — name uniqueness check skipped"
    else
        IS_FIRST_NODE="false"
        if ! command -v curl &>/dev/null; then
            step "Installing curl..."
            apt-get install -y curl -qq >> "$_LOG_FILE" 2>&1 \
                || die "Failed to install curl — see ${_LOG_FILE}"
            ok "curl installed"
        fi
        echo -ne "  ${BOLD}BaseHub 1 IP address:${RESET} "
        read -r BASEHUB1_IP
        [[ "$BASEHUB1_IP" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] \
            || die "Invalid IP address: ${BASEHUB1_IP}"
        ok "Will verify name against BaseHub 1 at ${BASEHUB1_IP}"
    fi
}

check_name_availability() {
    local name="$1"
    local url="http://${BASEHUB1_IP}:7700/nodes/check-name?name=${name}"
    local response

    step "Checking '${name}' against BaseHub 1 at ${BASEHUB1_IP}..."

    if ! response=$(curl --silent --fail --max-time 5 "$url" 2>/dev/null); then
        warn "Cannot reach BaseHub 1 at ${BASEHUB1_IP}."
        echo -ne "  ${BOLD}Proceed without verification?${RESET} ${DIM}(y/n):${RESET} "
        local confirm
        read -r confirm
        [[ "$confirm" =~ ^[Yy]$ ]] && return 0 || return 1
    fi

    if echo "$response" | grep -q '"available":true'; then
        ok "Name '${name}' is available"
        return 0
    fi

    local reason
    reason=$(echo "$response" | grep -o '"reason":"[^"]*"' | cut -d'"' -f4)
    warn "Name '${name}' is not available: ${reason:-name already taken}"
    return 1
}

prompt_node_name() {
    local input
    local default="node1"
    local pattern='^[a-z][a-z0-9-]{0,10}[a-z0-9]$'

    echo -e "  ${DIM}Name this node. Rules: starts with a-z, only a-z / 0-9 / hyphens, 2–12 chars.${RESET}"
    echo

    while true; do
        echo -ne "  ${BOLD}Node name${RESET} ${DIM}[${default}]:${RESET} "
        read -r input
        [[ -z "$input" ]] && input="$default"

        if [[ ! "$input" =~ $pattern ]]; then
            warn "'${input}' is invalid. Must match: a-z start, a-z/0-9/- only, 2–12 chars."
            continue
        fi

        if [[ "$IS_FIRST_NODE" == "false" ]]; then
            check_name_availability "$input" || continue
        fi

        break
    done

    NODE_NAME="$input"
    BASEHUB_SERVICE="unvara-${NODE_NAME}"
    SERVICE_FILE="/etc/systemd/system/${BASEHUB_SERVICE}.service"

    ok "Node name set to '${NODE_NAME}'  (service: ${BASEHUB_SERVICE})"
}

# ── preflight ──────────────────────────────────────────────────────────────────

check_root() {
    [[ "$EUID" -eq 0 ]] || die "This installer must be run as root. Try: sudo bash install.sh"
}

check_apt() {
    command -v apt-get &>/dev/null || die "apt-get not found. Ubuntu/Debian is required."
}

check_disk_space() {
    local avail_mb
    avail_mb=$(df -m / | awk 'NR==2 {print $4}')
    [[ "$avail_mb" -ge 2048 ]] \
        || die "Not enough disk space — need 2 GB free, have ${avail_mb} MB. Free up space and retry."
    ok "Disk: ${avail_mb} MB available"
}

is_private_ip() {
    local ip="$1"
    [[ "$ip" =~ ^10\. ]] && return 0
    [[ "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]] && return 0
    [[ "$ip" =~ ^192\.168\. ]] && return 0
    return 1
}

detect_system() {
    OS="$(uname -s)"
    ARCH="$(uname -m)"
    SERVER_IP="$(ip route get 1.1.1.1 2>/dev/null | awk '{print $7; exit}')" \
        || SERVER_IP="$(hostname -I | awk '{print $1}')"

    if is_private_ip "$SERVER_IP"; then
        warn "Detected private IP: ${SERVER_IP}"
        echo -e "   Nodes on external networks won't reach this machine."
        echo

        local PUBLIC_IP
        PUBLIC_IP=$(curl -s --max-time 5 https://api.ipify.org \
                    || curl -s --max-time 5 https://icanhazip.com \
                    || echo "")

        if [[ -n "$PUBLIC_IP" ]]; then
            echo -e "   Detected public IP: ${PUBLIC_IP}"
            echo -ne "   Use public IP? (recommended) [Y/n]: "
            local answer
            read -r answer
            if [[ -z "$answer" || "$answer" =~ ^[Yy]$ ]]; then
                SERVER_IP="$PUBLIC_IP"
            fi
        else
            echo -e "   Could not detect public IP automatically."
            echo -ne "   Enter your public IP (or Enter to keep ${SERVER_IP}): "
            local USER_IP
            read -r USER_IP
            [[ -n "$USER_IP" ]] && SERVER_IP="$USER_IP"
        fi
    fi

    ok "Using IP: ${SERVER_IP}"
}

# ── python ─────────────────────────────────────────────────────────────────────

python_version_ok() {
    command -v "$PYTHON_BIN" &>/dev/null || return 1
    local version major minor
    version="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
    major="${version%%.*}"
    minor="${version##*.}"
    [[ "$major" -gt "$REQUIRED_MAJOR" ]] || \
        { [[ "$major" -eq "$REQUIRED_MAJOR" ]] && [[ "$minor" -ge "$REQUIRED_MINOR" ]]; }
}

install_python() {
    step "Installing Python 3..."
    _run_with_spinner "Updating package cache…" apt-get update -qq
    _run_with_spinner "Installing python3…" apt-get install -y python3 -qq \
        || die "Failed to install Python 3 — see ${_LOG_FILE}"
    ok "Python $(python3 --version) installed"
}

ensure_python() {
    if python_version_ok; then
        ok "Python $("$PYTHON_BIN" --version) found"
    else
        install_python
        python_version_ok || die "Python installation failed. Cannot continue."
    fi
}

# ── virtualenv and dependencies ────────────────────────────────────────────────

setup_venv() {
    local pyver
    pyver="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"

    step "Updating package cache..."
    _run_with_spinner "Updating package cache…" apt-get update -qq
    ok "Package cache updated"

    step "Installing python${pyver}-venv..."
    _run_with_spinner "Installing python${pyver}-venv…" \
        apt-get install -y "python${pyver}-venv" -qq \
        || die "Failed to install python${pyver}-venv — see ${_LOG_FILE}"
    ok "python${pyver}-venv installed"

    step "Creating virtualenv at ${VENV_DIR}..."
    mkdir -p "$BASEHUB_INSTALL_DIR"
    "$PYTHON_BIN" -m venv "$VENV_DIR"
    ok "Virtualenv created"

    step "Installing Python dependencies from requirements.txt..."
    _run_with_spinner "Upgrading pip…" \
        "$VENV_PIP" install --upgrade pip \
        || die "pip upgrade failed — see ${_LOG_FILE}"
    _run_with_spinner "Installing dependencies…" \
        "$VENV_PIP" install -r "${REPO_DIR}/requirements.txt" \
        || die "Dependency install failed — see ${_LOG_FILE}"
    ok "Dependencies installed from requirements.txt"
}

# ── tools ──────────────────────────────────────────────────────────────────────

install_tools() {
    step "Removing any apt-installed Ansible (will use venv version)..."
    _run_with_spinner "Removing apt Ansible…" \
        apt-get remove -y ansible ansible-core || true
    ok "apt Ansible removed (if any)"

    step "Installing sshpass..."
    _run_with_spinner "Installing sshpass…" \
        apt-get install -y sshpass -qq \
        || die "Failed to install sshpass — see ${_LOG_FILE}"
    ok "sshpass installed"

    step "Verifying Ansible installation..."
    if ! "${BASEHUB_INSTALL_DIR}/venv/bin/ansible-playbook" --version >> "$_LOG_FILE" 2>&1; then
        die "Ansible not installed correctly in venv — see ${_LOG_FILE}"
    fi
    ok "Ansible $(${BASEHUB_INSTALL_DIR}/venv/bin/ansible --version | head -1 | awk '{print $2}' | tr -d '[]') ready"
}

# ── postgresql ─────────────────────────────────────────────────────────────────

setup_postgres() {
    step "Installing PostgreSQL..."
    _run_with_spinner "Installing PostgreSQL…" \
        apt-get install -y postgresql postgresql-contrib -qq \
        || die "Failed to install PostgreSQL — see ${_LOG_FILE}"
    ok "PostgreSQL installed"

    step "Starting and enabling PostgreSQL..."
    systemctl enable postgresql --quiet >> "$_LOG_FILE" 2>&1
    systemctl start postgresql >> "$_LOG_FILE" 2>&1
    ok "PostgreSQL running"

    local db_password
    db_password="$(head -c 48 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 32)"

    step "Creating database user 'unvara'..."
    sudo -u postgres psql >> "$_LOG_FILE" 2>&1 -c "
        DO \$\$
        BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'unvara') THEN
                CREATE ROLE unvara WITH LOGIN PASSWORD '${db_password}';
            ELSE
                ALTER ROLE unvara WITH PASSWORD '${db_password}';
            END IF;
        END
        \$\$;" \
        || die "Failed to create database user — see ${_LOG_FILE}"
    ok "Database user 'unvara' ready"

    step "Creating database 'unvara_basehub'..."
    if sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='unvara_basehub'" 2>>"$_LOG_FILE" | grep -q 1; then
        ok "Database 'unvara_basehub' already exists"
    else
        sudo -u postgres psql -c "CREATE DATABASE unvara_basehub OWNER unvara;" >> "$_LOG_FILE" 2>&1 \
            || die "Failed to create database — see ${_LOG_FILE}"
        ok "Database 'unvara_basehub' created"
    fi

    step "Writing /opt/unvara/data/db.conf..."
    mkdir -p "${BASEHUB_INSTALL_DIR}/data"
    cat > "${BASEHUB_INSTALL_DIR}/data/db.conf" <<EOF
DB_URL=postgresql://unvara:${db_password}@localhost/unvara_basehub
EOF
    chmod 600 "${BASEHUB_INSTALL_DIR}/data/db.conf"
    chown "${BASEHUB_USER}:${BASEHUB_USER}" "${BASEHUB_INSTALL_DIR}/data/db.conf"
    ok "db.conf written"
}

# ── session secret ─────────────────────────────────────────────────────────────

generate_session_secret() {
    step "Generating session secret..."
    local secret
    secret="$(head -c 48 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 48)"
    mkdir -p "${BASEHUB_INSTALL_DIR}/data"
    cat > "${BASEHUB_INSTALL_DIR}/data/auth.conf" <<EOF
SESSION_SECRET=${secret}
EOF
    chmod 600 "${BASEHUB_INSTALL_DIR}/data/auth.conf"
    chown "${BASEHUB_USER}:${BASEHUB_USER}" "${BASEHUB_INSTALL_DIR}/data/auth.conf"
    ok "Session secret generated"
}

# ── ansible SSH key ────────────────────────────────────────────────────────────

generate_ansible_key() {
    local key_path="${BASEHUB_INSTALL_DIR}/data/id_unvara"
    if [[ -f "${key_path}" ]]; then
        ok "Ansible SSH key already exists"
        return
    fi
    step "Generating Ansible SSH key at ${key_path}..."
    mkdir -p "${BASEHUB_INSTALL_DIR}/data"
    ssh-keygen -t ed25519 -N "" -C "unvara-ansible" -f "${key_path}" >/dev/null
    chmod 600 "${key_path}"
    chmod 644 "${key_path}.pub"
    chown "${BASEHUB_USER}:${BASEHUB_USER}" "${key_path}" "${key_path}.pub"
    ok "Ansible SSH key generated"
}

# ── copy files ─────────────────────────────────────────────────────────────────

copy_files() {
    step "Copying BaseHub files to ${BASEHUB_INSTALL_DIR}..."

    mkdir -p \
        "${BASEHUB_INSTALL_DIR}/core" \
        "${BASEHUB_INSTALL_DIR}/routes" \
        "${BASEHUB_INSTALL_DIR}/templates" \
        "${BASEHUB_INSTALL_DIR}/static" \
        "${BASEHUB_INSTALL_DIR}/ansible" \
        "${BASEHUB_INSTALL_DIR}/logs"
    chmod 750 "${BASEHUB_INSTALL_DIR}/logs"

    cp "${REPO_DIR}/VERSION"               "${BASEHUB_INSTALL_DIR}/VERSION"
    cp "${REPO_DIR}/requirements.txt"      "${BASEHUB_INSTALL_DIR}/requirements.txt"

    # All top-level basehub Python modules (server, config, session, hmac_mw, …)
    find "${REPO_BASEHUB}" -maxdepth 1 -name "*.py" | while read -r f; do
        cp "$f" "${BASEHUB_INSTALL_DIR}/$(basename "$f")"
    done

    find "${REPO_BASEHUB}/core" -maxdepth 1 -name "*.py" | while read -r f; do
        cp "$f" "${BASEHUB_INSTALL_DIR}/core/$(basename "$f")"
    done

    # routes/*.py — added in 0.4.15
    find "${REPO_BASEHUB}/routes" -maxdepth 1 -name "*.py" | while read -r f; do
        cp "$f" "${BASEHUB_INSTALL_DIR}/routes/$(basename "$f")"
    done

    cp -r "${REPO_BASEHUB}/templates/."   "${BASEHUB_INSTALL_DIR}/templates/"
    cp -r "${REPO_BASEHUB}/static/."      "${BASEHUB_INSTALL_DIR}/static/"
    cp -r "${REPO_DIR}/ansible/."         "${BASEHUB_INSTALL_DIR}/ansible/"

    # privileged helper scripts (owned root, not unvara)
    mkdir -p "${BASEHUB_INSTALL_DIR}/scripts"
    find "${REPO_DIR}/scripts" -maxdepth 1 -name "*.sh" | while read -r f; do
        cp "$f" "${BASEHUB_INSTALL_DIR}/scripts/$(basename "$f")"
        chmod 750 "${BASEHUB_INSTALL_DIR}/scripts/$(basename "$f")"
        chown root:root "${BASEHUB_INSTALL_DIR}/scripts/$(basename "$f")"
    done

    chown -R "${BASEHUB_USER}:${BASEHUB_USER}" "${BASEHUB_INSTALL_DIR}"

    local file_count
    file_count=$(find "${BASEHUB_INSTALL_DIR}" \
        -not -path "${VENV_DIR}/*" \
        -not -name "config.json" \
        -type f | wc -l)
    ok "${file_count} files deployed to ${BASEHUB_INSTALL_DIR}"

    test -f "${BASEHUB_INSTALL_DIR}/server.py"           || die "server.py missing after copy"
    test -f "${BASEHUB_INSTALL_DIR}/config.py"           || die "config.py missing after copy"
    test -f "${BASEHUB_INSTALL_DIR}/core/onboarding.py" || die "onboarding.py missing after copy"
    test -f "${BASEHUB_INSTALL_DIR}/routes/__init__.py" || die "routes/__init__.py missing after copy"
    test -f "${BASEHUB_INSTALL_DIR}/requirements.txt"   || die "requirements.txt missing after copy"
    ok "Key files verified"
}

write_config() {
    step "Writing config to ${BASEHUB_INSTALL_DIR}/config.json..."
    cat > "${BASEHUB_INSTALL_DIR}/config.json" <<EOF
{
  "node_name": "${NODE_NAME}",
  "node_id": 1,
  "node_ip": "${SERVER_IP}",
  "wg_ip": "10.99.0.1",
  "role": "basehub",
  "leader": true,
  "hmac_enforce": true
}
EOF
    chmod 600 "${BASEHUB_INSTALL_DIR}/config.json"
    chown "${BASEHUB_USER}:${BASEHUB_USER}" "${BASEHUB_INSTALL_DIR}/config.json"
    ok "Config written"
}

# ── wireguard ──────────────────────────────────────────────────────────────────

setup_wireguard() {
    step "Installing WireGuard..."
    _run_with_spinner "Installing wireguard-tools…" \
        apt-get install -y wireguard-tools -qq \
        || die "Failed to install wireguard-tools — see ${_LOG_FILE}"
    ok "WireGuard installed"

    step "Generating WireGuard keypair..."
    mkdir -p /opt/unvara/data/wg
    chmod 700 /opt/unvara/data/wg

    (umask 077; wg genkey > /opt/unvara/data/wg/private.key)
    chmod 600 /opt/unvara/data/wg/private.key
    wg pubkey < /opt/unvara/data/wg/private.key \
        > /opt/unvara/data/wg/public.key
    chown -R "${BASEHUB_USER}:${BASEHUB_USER}" /opt/unvara/data/wg/
    ok "WireGuard keypair generated"

    local WG_IP="10.99.0.1"
    local WG_PRIVKEY
    WG_PRIVKEY=$(cat /opt/unvara/data/wg/private.key)

    step "Creating WireGuard interface wg0..."
    mkdir -p /etc/wireguard
    chmod 700 /etc/wireguard
    cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
PrivateKey = ${WG_PRIVKEY}
Address = ${WG_IP}/24
ListenPort = 51820
EOF
    chmod 600 /etc/wireguard/wg0.conf
    # allow unvara user to append peers and reload
    chown root:"${BASEHUB_USER}" /etc/wireguard/wg0.conf
    chmod 660 /etc/wireguard/wg0.conf
    chown root:"${BASEHUB_USER}" /etc/wireguard
    chmod 750 /etc/wireguard

    systemctl enable wg-quick@wg0 --quiet >> "$_LOG_FILE" 2>&1
    systemctl start wg-quick@wg0 >> "$_LOG_FILE" 2>&1
    ok "WireGuard interface wg0 up at ${WG_IP}"
}

# ── firewall ───────────────────────────────────────────────────────────────────

setup_firewall() {
    step "Configuring firewall..."

    _run_with_spinner "Installing ufw…" \
        apt-get install -y ufw -qq \
        || die "Failed to install ufw — see ${_LOG_FILE}"

    # reset to clean state
    ufw --force reset         >> "$_LOG_FILE" 2>&1

    # default policies
    ufw default deny incoming  >> "$_LOG_FILE" 2>&1
    ufw default allow outgoing >> "$_LOG_FILE" 2>&1

    # allow WireGuard from anywhere (needed for mesh)
    ufw allow 51820/udp        >> "$_LOG_FILE" 2>&1

    # allow BaseHub UI from anywhere
    ufw allow 7700/tcp         >> "$_LOG_FILE" 2>&1

    # allow SSH from anywhere (owner manages their own access)
    ufw allow 22/tcp           >> "$_LOG_FILE" 2>&1

    # enable
    ufw --force enable         >> "$_LOG_FILE" 2>&1

    ok "Firewall configured — ports 22, 7700, 51820 open"
}

# ── wireguard sudoers (written before service start so ExecStartPre succeeds) ──

write_wg_sudoers() {
    step "Writing WireGuard sudoers rule..."
    cat > /etc/sudoers.d/unvara-wg <<'SUDOERS'
unvara ALL=(root) NOPASSWD: /usr/bin/wg, /usr/bin/wg-quick, /bin/chown root\:unvara /etc/wireguard/wg0.conf, /bin/chmod 660 /etc/wireguard/wg0.conf
SUDOERS
    chmod 440 /etc/sudoers.d/unvara-wg
    ok "WireGuard sudoers rule written"
}

# ── systemd service ────────────────────────────────────────────────────────────

stop_existing_services() {
    step "Stopping any existing Unvara / BaseHub services..."
    systemctl stop basehub 2>/dev/null || true
    systemctl disable basehub 2>/dev/null || true
    systemctl stop "unvara-*.service" 2>/dev/null || true
    rm -f /etc/systemd/system/basehub.service
    systemctl daemon-reload
    ok "Old services stopped and removed"
}

set_hostname() {
    step "Setting hostname to '${NODE_NAME}'..."
    hostnamectl set-hostname "$NODE_NAME"
    ok "Hostname set to '${NODE_NAME}'"
}

create_system_user() {
    if ! id "$BASEHUB_USER" &>/dev/null; then
        step "Creating system user '${BASEHUB_USER}'..."
        useradd -r -m -d "${BASEHUB_INSTALL_DIR}/home" -s /bin/bash "$BASEHUB_USER"
        ok "User '${BASEHUB_USER}' created with home ${BASEHUB_INSTALL_DIR}/home"
    else
        ok "User '${BASEHUB_USER}' already exists"
    fi
}

write_service_file() {
    step "Writing systemd service file..."
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Unvara BaseHub Agent
Documentation=https://unvara.io/docs
After=network.target
Wants=network.target

[Service]
Type=simple
User=${BASEHUB_USER}
WorkingDirectory=${BASEHUB_INSTALL_DIR}
ExecStartPre=-/usr/bin/sudo /bin/chown root:unvara /etc/wireguard/wg0.conf
ExecStartPre=-/usr/bin/sudo /bin/chmod 660 /etc/wireguard/wg0.conf
ExecStart=${VENV_PYTHON} ${BASEHUB_INSTALL_DIR}/server.py
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=basehub

[Install]
WantedBy=multi-user.target
EOF
    ok "Service file written to ${SERVICE_FILE}"
}

enable_service() {
    step "Enabling and starting ${BASEHUB_SERVICE}..."
    systemctl daemon-reload
    systemctl enable "$BASEHUB_SERVICE" --quiet
    systemctl start "$BASEHUB_SERVICE"
    ok "Service started"

    local i=0
    while [[ $i -lt 30 ]]; do
        if curl -sf "http://localhost:7700/health" >/dev/null 2>&1; then
            ok "Health check passed"
            return 0
        fi
        if [[ "$_AUTO" == "true" ]]; then
            _redraw_bar "Service  (waiting ${i}s…)"
        else
            [[ $i -eq 0 ]] && printf "  ${DIM}Waiting for BaseHub to come up"
            printf "."
        fi
        sleep 1
        i=$((i + 1))
    done
    [[ "$_AUTO" == "false" ]] && echo -e "${RESET}"
    warn "BaseHub did not respond on port 7700 within 30s"
    _LOG+=("" "  ${DIM}── Service logs ──────────────────────────────────────${RESET}")
    local journal_out
    journal_out=$(journalctl -u "$BASEHUB_SERVICE" -n 30 --no-pager 2>/dev/null || true)
    _LOG+=("$journal_out")
    _log_file "$journal_out"
    [[ "$_AUTO" == "false" ]] && {
        echo
        echo -e "  ${DIM}── Service logs ──────────────────────────────────────${RESET}"
        echo "$journal_out"
        echo
    }
}

# ── success ────────────────────────────────────────────────────────────────────

print_success() {
    local HEALTH
    HEALTH=$(curl -sf "http://localhost:7700/health" 2>/dev/null || echo "")

    # Complete the progress bar at 100% then flush the install log
    if [[ "$_AUTO" == "true" ]]; then
        _PROG=$_PROG_TOTAL
        _redraw_bar "Done"
    fi
    _flush_log

    # Append startup journal to log output
    echo -e "  ${DIM}── Startup logs ──────────────────────────────────────${RESET}"
    journalctl -u "$BASEHUB_SERVICE" -n 25 --no-pager 2>/dev/null | tee -a "$_LOG_FILE" || true

    echo
    echo -e "  ${DIM}────────────────────────────────────────${RESET}"
    echo
    if [[ -n "${HEALTH}" ]]; then
        echo -e "  ${GREEN}${BOLD}✓ Unvara [${NODE_NAME}] is up and healthy${RESET}"
    else
        echo -e "  ${YELLOW}${BOLD}⚠ Unvara [${NODE_NAME}] started — check logs above for errors${RESET}"
    fi
    echo
    echo -e "  ${BOLD}URL     :${RESET}  http://${SERVER_IP}:7700"
    echo -e "  ${BOLD}Node    :${RESET}  ${NODE_NAME}"
    echo -e "  ${BOLD}WG IP   :${RESET}  10.99.0.1"
    echo -e "  ${BOLD}Service :${RESET}  ${BASEHUB_SERVICE}"
    echo
    echo -e "  ${CYAN}Visit the URL above to create your admin account.${RESET}"
    echo
    echo -e "  ${DIM}Tail logs  :  journalctl -u ${BASEHUB_SERVICE} -f --no-pager${RESET}"
    echo -e "  ${DIM}Status     :  systemctl status ${BASEHUB_SERVICE}${RESET}"
    echo -e "  ${DIM}Install log:  ${_LOG_FILE}${RESET}"
    echo
}

# ── main ───────────────────────────────────────────────────────────────────────

main() {
    # write log header
    printf "Unvara install log — %s\n" "$(date)" >> "$_LOG_FILE"
    printf "Host: %s\n\n" "$(hostname)" >> "$_LOG_FILE"

    banner

    section "Preflight"
    check_root
    check_apt
    check_disk_space
    detect_system
    ok "OS: ${OS}  Arch: ${ARCH}"

    section "Setup"
    ask_cluster_position
    prompt_node_name

    # ── switch to progress bar mode for all automated steps ────────────────────
    echo
    echo -e "  ${DIM}────────────────────────────────────────${RESET}"
    echo -e "  ${BOLD}Installing${RESET}  ${DIM}(9 steps)${RESET}"
    echo
    _redraw_bar "Starting…"
    _AUTO=true

    section "Python"
    ensure_python
    setup_venv

    section "Tools"
    install_tools

    section "Users"
    create_system_user

    section "Database"
    setup_postgres

    section "Keys"
    generate_session_secret
    generate_ansible_key

    section "Files"
    copy_files
    write_config

    section "Service"
    stop_existing_services
    set_hostname
    write_wg_sudoers
    write_service_file
    enable_service

    section "Firewall"
    setup_firewall

    section "WireGuard"
    setup_wireguard

    step "Writing HTTPS helper sudoers rule..."
    cat > /etc/sudoers.d/unvara-https <<'SUDOERS'
unvara ALL=(root) NOPASSWD: /opt/unvara/scripts/enable_https.sh
SUDOERS
    chmod 440 /etc/sudoers.d/unvara-https
    ok "HTTPS sudoers rule written"
    WG_PUBKEY=$(cat /opt/unvara/data/wg/public.key)
    "$VENV_PYTHON" -c "
import json
with open('/opt/unvara/config.json') as f:
    c = json.load(f)
c['wg_public_key'] = '${WG_PUBKEY}'
c['wg_ip'] = '10.99.0.1'
with open('/opt/unvara/config.json', 'w') as f:
    json.dump(c, f, indent=2)
"
    ok "WireGuard public key saved to config.json"

    print_success
}

main "$@"
