#!/usr/bin/env bash
# Privileged HTTPS helper — run via sudo from the unvara service.
# Reads domain, https_email, and https_action from config.json.
# Do not call directly.
set -euo pipefail

INSTALL_DIR="/opt/unvara"
CONFIG="${INSTALL_DIR}/config.json"

_cfg() { python3 -c "import json; print(json.load(open('${CONFIG}')).get('$1',''))" 2>/dev/null; }

ACTION=$(_cfg https_action)
DOMAIN=$(_cfg domain)
EMAIL=$(_cfg https_email)
NODE_NAME=$(_cfg node_name)
SERVICE="unvara-${NODE_NAME}"

_patch_config() {
    python3 - "$1" "$2" <<'PY'
import json, sys
key, val = sys.argv[1], sys.argv[2]
p = '/opt/unvara/config.json'
with open(p) as f: c = json.load(f)
if val == '__remove__':
    c.pop(key, None)
else:
    c[key] = (val == 'true')
with open(p, 'w') as f: json.dump(c, f, indent=2)
PY
}

_schedule_restart() {
    systemd-run --no-block --quiet bash -c "sleep 2 && systemctl restart ${SERVICE}" 2>/dev/null || \
        (sleep 2 && systemctl restart "${SERVICE}") &
}

# ── disable ────────────────────────────────────────────────────────────────────

if [[ "${ACTION}" == "disable" ]]; then
    echo "Stopping nginx..."
    systemctl stop nginx 2>/dev/null || true
    systemctl disable nginx 2>/dev/null || true

    echo "Closing port 80..."
    ufw delete allow 80/tcp 2>/dev/null || true

    echo "Removing certbot renewal hooks..."
    rm -f /etc/letsencrypt/renewal-hooks/pre/unvara-stop-nginx.sh
    rm -f /etc/letsencrypt/renewal-hooks/deploy/unvara-nginx.sh
    rm -f /etc/letsencrypt/renewal-hooks/post/unvara-start-nginx.sh

    echo "Updating config..."
    _patch_config https_enabled false
    _patch_config https_action __remove__

    echo "Restarting ${SERVICE} (Uvicorn → 0.0.0.0:7700)..."
    _schedule_restart
    echo "Done. Service will return to HTTP on port 7700 in a moment."
    exit 0
fi

# ── enable ─────────────────────────────────────────────────────────────────────

[[ -z "${DOMAIN}" ]] && { echo "ERROR: domain not set in config.json" >&2; exit 1; }
[[ -z "${EMAIL}" ]]  && { echo "ERROR: https_email not set in config.json" >&2; exit 1; }

echo "Installing nginx and certbot..."
DEBIAN_FRONTEND=noninteractive apt-get install -y nginx certbot -qq

echo "Stopping nginx for standalone ACME challenge..."
systemctl stop nginx 2>/dev/null || true

echo "Opening port 80 for ACME HTTP challenge..."
ufw allow 80/tcp >/dev/null

echo "Obtaining certificate for ${DOMAIN}..."
certbot certonly \
    --standalone \
    --non-interactive \
    --agree-tos \
    --email "${EMAIL}" \
    -d "${DOMAIN}"

echo "Writing nginx config..."
cat > /etc/nginx/sites-available/unvara <<NGINXCONF
server {
    listen 7700 ssl;
    server_name ${DOMAIN};

    ssl_certificate     /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" always;

    proxy_read_timeout    300;
    proxy_connect_timeout 300;
    proxy_send_timeout    300;

    location / {
        proxy_pass         http://127.0.0.1:7701;
        proxy_set_header   Host \$host;
        proxy_set_header   X-Real-IP \$remote_addr;
        proxy_set_header   X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto https;
        proxy_http_version 1.1;
        proxy_set_header   Upgrade \$http_upgrade;
        proxy_set_header   Connection "upgrade";
    }
}

server {
    listen 80;
    server_name ${DOMAIN};
    return 301 https://\$host:7700\$request_uri;
}
NGINXCONF

ln -sf /etc/nginx/sites-available/unvara /etc/nginx/sites-enabled/unvara
rm -f /etc/nginx/sites-enabled/default

echo "Testing nginx config..."
nginx -t

echo "Writing certbot renewal hooks..."
mkdir -p /etc/letsencrypt/renewal-hooks/pre
mkdir -p /etc/letsencrypt/renewal-hooks/post
mkdir -p /etc/letsencrypt/renewal-hooks/deploy

# stop nginx before standalone challenge (frees port 80)
cat > /etc/letsencrypt/renewal-hooks/pre/unvara-stop-nginx.sh <<'HOOK'
#!/bin/bash
systemctl stop nginx
HOOK
chmod +x /etc/letsencrypt/renewal-hooks/pre/unvara-stop-nginx.sh

# start nginx after cert is deployed (nginx was stopped by pre-hook)
cat > /etc/letsencrypt/renewal-hooks/deploy/unvara-nginx.sh <<'HOOK'
#!/bin/bash
systemctl start nginx 2>/dev/null || systemctl reload nginx 2>/dev/null || true
HOOK
chmod +x /etc/letsencrypt/renewal-hooks/deploy/unvara-nginx.sh

# safety net: ensure nginx is running regardless of success/failure
cat > /etc/letsencrypt/renewal-hooks/post/unvara-start-nginx.sh <<'HOOK'
#!/bin/bash
systemctl start nginx 2>/dev/null || true
HOOK
chmod +x /etc/letsencrypt/renewal-hooks/post/unvara-start-nginx.sh

echo "Starting nginx..."
systemctl enable nginx --quiet
systemctl start nginx

echo "Updating config..."
_patch_config https_enabled true
_patch_config https_action __remove__

echo "Scheduling ${SERVICE} restart (Uvicorn → 127.0.0.1:7701)..."
_schedule_restart
echo "Done. Visit https://${DOMAIN}:7700 after the service restarts (a few seconds)."
