"""BaseHub HTTP server — entry point.

App + middleware + startup wiring only. All routes live in `routes/`,
all helpers in their respective modules (config, session, hmac_mw,
node_info, inter_node, cluster_state, wg_mesh, watchdog).
"""

import asyncio
import logging
import subprocess
from pathlib import Path

if not Path("core/heartbeat.py").exists():
    print("error: server.py must be run from the BaseHub directory.")
    print("  correct: cd unvara/basehub && python server.py")
    raise SystemExit(1)

import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from core import database, hmac_auth
from config import HOST, PORT, WG_PUB_KEY, _get_host_port, _load_config
from cluster_state import _cluster_sync_loop
from csrf import CSRFMiddleware
from hmac_mw import HMACMiddleware
from inter_node import _audit_sync_flush_loop, _write_authorized_keys
from session import AuthMiddleware
from templating import templates  # noqa: F401  (initialise template env on import)
from metrics import _metrics_sample_loop
from wg_mesh import _cleanup_stale_wg_peers, _sync_wg_mesh
from watchdog import _watchdog_loop
import routes


logger = logging.getLogger(__name__)


_static_path = Path(__file__).parent / "static"

app = FastAPI(title="Unvara BaseHub", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=_static_path), name="static")

app.add_middleware(CSRFMiddleware)
# Middleware is applied innermost-first: CSRFMiddleware is innermost (closest to
# handler), AuthMiddleware is middle, HMACMiddleware is outermost.
# Request flow: client → HMACMiddleware → AuthMiddleware → CSRFMiddleware → handler
# CSRF runs after Auth so request.state.session_user is already populated.
app.add_middleware(AuthMiddleware)
app.add_middleware(HMACMiddleware)

routes.register(app)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=()",
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'",
    )
    if _load_config().get("https_enabled"):
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )
    return response


@app.on_event("startup")
async def startup() -> None:
    try:
        database.init_db()
    except Exception as exc:
        logger.warning(f"Database init skipped: {exc}")
    try:
        cfg = _load_config()
        wg_public_key = cfg.get("wg_public_key", "")
        if not wg_public_key:
            try:
                wg_public_key = WG_PUB_KEY.read_text().strip()
            except Exception:
                pass
        database.register_local_node(
            name=cfg["node_name"],
            ip=cfg["node_ip"],
            role=cfg.get("role", "compute"),
            node_id=cfg["node_id"],
            wg_ip=cfg.get("wg_ip", ""),
            wg_public_key=wg_public_key,
            is_leader=bool(cfg.get("leader", False)),
        )
    except Exception as exc:
        logger.warning(f"Local node registration skipped: {exc}")
    # Migrate ssh_public_key from config.json to ssh_keys table on first run
    try:
        existing_key = _load_config().get("ssh_public_key", "").strip()
        if existing_key and database.count_active_ssh_keys() == 0:
            database.add_ssh_key(name="initial-key", public_key=existing_key, added_by="system")
            logger.info("Migrated ssh_public_key from config.json to ssh_keys table")
    except Exception as exc:
        logger.warning(f"SSH key migration skipped: {exc}")
    # HMAC secret migration: the leader is the trust anchor and provisions
    # secrets for any node missing one. Non-leader nodes refresh their own
    # secret on disk from the peer map written by Ansible.
    try:
        cfg       = _load_config()
        my_name   = cfg.get("node_name") or ""
        is_leader = bool(cfg.get("leader", False))

        if is_leader:
            all_nodes = database.get_nodes()
            peer_map  = hmac_auth.load_peer_secrets()
            changed   = False

            for node in all_nodes:
                name = node["name"]
                existing = database.get_node_secret(name)
                if not existing:
                    # If Ansible already provisioned a secret, adopt it into
                    # the DB rather than minting a new one and breaking trust.
                    if name in peer_map:
                        database.set_node_secret(name, peer_map[name])
                        continue
                    new_secret = hmac_auth.generate_secret()
                    database.set_node_secret(name, new_secret)
                    peer_map[name] = new_secret
                    changed = True
                    logger.info(f"[HMAC] Generated secret for {name}")
                    try:
                        database.log_audit(
                            actor="system", actor_ip=None,
                            action="hmac_secret_generated", target=name,
                            details={"reason": "startup_migration"},
                        )
                    except Exception:
                        pass
                elif peer_map.get(name) != existing:
                    peer_map[name] = existing
                    changed = True

            if changed:
                hmac_auth.save_peer_secrets(peer_map)

            if my_name and my_name in peer_map:
                hmac_auth.save_my_secret(peer_map[my_name])
        else:
            peer_map = hmac_auth.load_peer_secrets()
            if my_name and my_name in peer_map:
                hmac_auth.save_my_secret(peer_map[my_name])
    except Exception as exc:
        logger.warning(f"HMAC migration skipped: {exc}")
    # Ansible version check — ansible-core 2.16+ is required for Python 3.12
    # targets (Ubuntu 24.04). Older apt-installed versions break on Gathering
    # Facts with ModuleNotFoundError: ansible.module_utils.six.moves.
    try:
        result = subprocess.run(
            ["/opt/unvara/venv/bin/ansible-playbook", "--version"],
            capture_output=True, text=True, timeout=5,
        )
        first_line = result.stdout.splitlines()[0] if result.stdout else ""
        if "core 2.1" in first_line or "core 2.2" in first_line:
            logger.info(f"Ansible: {first_line.strip()}")
        else:
            logger.warning(
                f"Ansible version may be too old for modern targets: "
                f"{first_line.strip() or 'unknown'}. Run update.sh to upgrade."
            )
    except FileNotFoundError:
        logger.warning(
            "Ansible not found at /opt/unvara/venv/bin/ansible-playbook. "
            "Run update.sh or reinstall."
        )
    except Exception as exc:
        logger.warning(f"Could not check Ansible version: {exc}")
    try:
        await _cleanup_stale_wg_peers()
    except Exception as exc:
        logger.warning(f"wg_cleanup: unexpected error in startup: {exc}")
    try:
        await _sync_wg_mesh()
    except Exception as exc:
        logger.warning(f"WG mesh sync skipped: {exc}")
    # Write authorized_keys from DB on startup so it is immediately current
    try:
        _write_authorized_keys()
        logger.info("authorized_keys written from DB at startup")
    except Exception as exc:
        logger.warning(f"authorized_keys startup write skipped: {exc}")
    # Start background tasks
    asyncio.create_task(_watchdog_loop())
    asyncio.create_task(_audit_sync_flush_loop())
    asyncio.create_task(_cluster_sync_loop())
    asyncio.create_task(_metrics_sample_loop())
    # WireGuard config permissions check
    wg_conf = Path("/etc/wireguard/wg0.conf")
    try:
        if wg_conf.exists():
            try:
                import grp
                stat = wg_conf.stat()
                unvara_gid = grp.getgrnam("unvara").gr_gid
                if stat.st_gid != unvara_gid or not (stat.st_mode & 0o020):
                    logger.warning(
                        "WireGuard config permissions incorrect — "
                        "the unvara user cannot write to wg0.conf. "
                        "Run: chown root:unvara /etc/wireguard/wg0.conf "
                        "&& chmod 660 /etc/wireguard/wg0.conf"
                    )
            except Exception:
                pass
    except PermissionError:
        logger.warning(
            "/etc/wireguard is not traversable by unvara — "
            "run: chown root:unvara /etc/wireguard && chmod 750 /etc/wireguard"
        )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    host, port = _get_host_port()
    logger.info(f"Starting BaseHub server on {host}:{port}")
    uvicorn.run(app, host=host, port=port)
