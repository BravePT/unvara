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
REPO_BASEHUB="${SCRIPT_DIR}/../basehub"

PYTHON_BIN="python3.10"
REQUIRED_MAJOR=3
REQUIRED_MINOR=10
UNVARA_VERSION="0.1.0"
BASEHUB_USER="unvara"
BASEHUB_INSTALL_DIR="/opt/unvara"
VENV_DIR="${BASEHUB_INSTALL_DIR}/venv"
VENV_PYTHON="${VENV_DIR}/bin/python"
VENV_PIP="${VENV_DIR}/bin/pip"
# NODE_NAME, BASEHUB_SERVICE, SERVICE_FILE, IS_FIRST_NODE, and BASEHUB1_IP are
# all set at runtime during the Setup prompts. Intentionally not initialised here.
NODE_NAME=""
BASEHUB_SERVICE=""
SERVICE_FILE=""
IS_FIRST_NODE=""
BASEHUB1_IP=""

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
    echo -e "  ${DIM}Bootstrap Installer  v${UNVARA_VERSION}${RESET}"
    echo
}

step()    { echo -e "  ${BOLD}${CYAN}→${RESET}  $*"; }
ok()      { echo -e "  ${GREEN}✓${RESET}  $*"; }
warn()    { echo -e "  ${YELLOW}!${RESET}  $*"; }
die()     { echo -e "  ${RED}✗${RESET}  ${BOLD}$*${RESET}" >&2; exit 1; }
section() { echo; echo -e "  ${DIM}────────────────────────────────────────${RESET}"; echo -e "  ${BOLD}$*${RESET}"; echo; }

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
            apt-get install -y curl -qq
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

detect_system() {
    OS="$(uname -s)"
    ARCH="$(uname -m)"
    SERVER_IP="$(ip route get 1.1.1.1 2>/dev/null | awk '{print $7; exit}')" \
        || SERVER_IP="$(hostname -I | awk '{print $1}')"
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
    step "Installing Python ${REQUIRED_MAJOR}.${REQUIRED_MINOR}..."
    apt-get update -qq
    apt-get install -y python3.10 python3.10-venv python3.10-distutils -qq
    ok "Python ${REQUIRED_MAJOR}.${REQUIRED_MINOR} installed"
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
    step "Installing python3.10-venv..."
    apt-get install -y python3.10-venv -qq
    ok "python3.10-venv installed"

    step "Creating virtualenv at ${VENV_DIR}..."
    mkdir -p "$BASEHUB_INSTALL_DIR"
    "$PYTHON_BIN" -m venv "$VENV_DIR"
    ok "Virtualenv created"

    step "Installing Python dependencies..."
    "$VENV_PIP" install --quiet --upgrade pip
    "$VENV_PIP" install --quiet psutil fastapi uvicorn python-multipart jinja2
    ok "psutil, fastapi, uvicorn, python-multipart, jinja2 installed into venv"
}

# ── copy files ─────────────────────────────────────────────────────────────────

copy_files() {
    step "Copying BaseHub files to ${BASEHUB_INSTALL_DIR}..."

    mkdir -p \
        "${BASEHUB_INSTALL_DIR}/core" \
        "${BASEHUB_INSTALL_DIR}/templates" \
        "${BASEHUB_INSTALL_DIR}/static"

    cp "${REPO_BASEHUB}/server.py"         "${BASEHUB_INSTALL_DIR}/server.py"
    cp "${REPO_BASEHUB}/__init__.py"       "${BASEHUB_INSTALL_DIR}/__init__.py"

    cp "${REPO_BASEHUB}/core/heartbeat.py" "${BASEHUB_INSTALL_DIR}/core/heartbeat.py"
    cp "${REPO_BASEHUB}/core/__init__.py"  "${BASEHUB_INSTALL_DIR}/core/__init__.py"

    cp -r "${REPO_BASEHUB}/templates/."   "${BASEHUB_INSTALL_DIR}/templates/"
    cp -r "${REPO_BASEHUB}/static/."      "${BASEHUB_INSTALL_DIR}/static/"

    echo
    echo -e "  ${DIM}Copied:${RESET}"
    find "${BASEHUB_INSTALL_DIR}" \
        -not -path "${VENV_DIR}/*" \
        -not -name "config.json" \
        -type f \
        | sort \
        | while read -r f; do
            echo -e "    ${DIM}${f}${RESET}"
          done
    echo

    ok "All files copied"
}

write_config() {
    step "Writing config to ${BASEHUB_INSTALL_DIR}/config.json..."
    cat > "${BASEHUB_INSTALL_DIR}/config.json" <<EOF
{
  "node_name": "${NODE_NAME}",
  "node_id": 1,
  "node_ip": "${SERVER_IP}",
  "known_nodes": [
    {"name": "${NODE_NAME}", "id": 1, "ip": "${SERVER_IP}"}
  ]
}
EOF
    chmod 600 "${BASEHUB_INSTALL_DIR}/config.json"
    chown "${BASEHUB_USER}:${BASEHUB_USER}" "${BASEHUB_INSTALL_DIR}/config.json"
    ok "Config written"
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
        useradd --system --no-create-home --shell /usr/sbin/nologin "$BASEHUB_USER"
        ok "User '${BASEHUB_USER}' created"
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
    step "Enabling and starting basehub service..."
    systemctl daemon-reload
    systemctl enable "$BASEHUB_SERVICE" --quiet
    systemctl start "$BASEHUB_SERVICE"
    ok "basehub service enabled and started"
}

# ── success ────────────────────────────────────────────────────────────────────

print_success() {
    echo
    echo -e "  ${DIM}────────────────────────────────────────${RESET}"
    echo
    echo -e "  ${GREEN}${BOLD}Unvara [${NODE_NAME}] is ready${RESET}  ${DIM}→${RESET}  ${BOLD}http://${SERVER_IP}:7700${RESET}"
    echo
    echo -e "  ${DIM}Service status :  systemctl status ${BASEHUB_SERVICE}${RESET}"
    echo -e "  ${DIM}Logs           :  journalctl -u ${BASEHUB_SERVICE} -f${RESET}"
    echo
}

# ── main ───────────────────────────────────────────────────────────────────────

main() {
    banner

    section "Preflight"
    check_root
    check_apt
    detect_system
    ok "OS: ${OS}  Arch: ${ARCH}  IP: ${SERVER_IP}"

    section "Setup"
    ask_cluster_position
    prompt_node_name

    section "Python"
    ensure_python
    setup_venv

    section "Files"
    copy_files
    write_config

    section "Service"
    stop_existing_services
    set_hostname
    create_system_user
    write_service_file
    enable_service

    print_success
}

main "$@"
