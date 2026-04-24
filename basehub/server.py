"""BaseHub HTTP server — node status and health endpoints."""

import asyncio
from datetime import datetime, timezone
from html import escape
import hashlib
import json
import logging
import platform
import re
import socket
import subprocess
import time
from pathlib import Path

import bcrypt
import httpx
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from starlette.middleware.base import BaseHTTPMiddleware

if not Path("core/heartbeat.py").exists():
    print("error: server.py must be run from the highcloud/basehub/ directory.")
    print("  correct: cd highcloud/basehub && python server.py")
    raise SystemExit(1)

import psutil
import uvicorn
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from core.heartbeat import check_nodes
from core import database
from core import hmac_auth
from core import preflight as preflight_mod
from core.onboarding import (
    run_onboarding,
    get_job as get_onboarding_job,
    _push_peer_secrets as _push_peer_secrets_to_peers,
)

logger = logging.getLogger(__name__)

HOST = "0.0.0.0"
PORT = 7700
NODE_ROLE = "compute"
KNOWN_NODE_IPS: list[str] = ["127.0.0.1"]
BASEHUB_PORT = 7700
_LEADER_WG_IP = "10.99.0.1"   # fallback when DB is unavailable


def _get_leader_wg_ip() -> str:
    """Return the WG IP of the preferred leader from DB, falling back to the constant."""
    try:
        leader = database.get_leader()
        if leader and leader.get("wg_ip"):
            return leader["wg_ip"]
    except Exception:
        pass
    return _LEADER_WG_IP
_EMERGENCY_PORT = 65456
_WATCHDOG_INTERVAL = 300          # 5 minutes between leader health checks
_WATCHDOG_FAIL_THRESHOLD = 2      # consecutive failures before emergency access opens
_EMERGENCY_CLOSE_DELAY = 600      # 10 minutes after leader recovery before closing
_CLUSTER_SYNC_INTERVAL = 300      # 5 minutes between periodic state reconciliation
_AUTH_KEYS_PATH = Path("/opt/unvara/data/authorized_keys")
CONFIG_PATH     = Path("/opt/unvara/config.json")
SESSION_CONF    = Path("/opt/unvara/data/auth.conf")
WG_DIR          = Path("/opt/unvara/data/wg")
WG_PUB_KEY      = WG_DIR / "public.key"
WG_CONF         = Path("/etc/wireguard/wg0.conf")
_KNOWN_HOSTS    = Path("/opt/unvara/home/.ssh/known_hosts")
WG_PORT         = 51820
_SESSION_COOKIE = "unvara_session"
_SESSION_MAX_AGE = 86400 * 7  # 7 days
_config_cache: dict = {}
_config_mtime: float = 0.0

_templates_path = Path(__file__).parent / "templates"
_static_path = Path(__file__).parent / "static"
VERSION_PATH  = Path("/opt/unvara/VERSION")

app = FastAPI(title="Unvara BaseHub", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=_static_path), name="static")
templates = Jinja2Templates(directory=_templates_path)

# register a `min` filter so templates can do {{ value | min(100) }}
templates.env.filters["min"] = lambda value, cap: min(value, cap)

# inject version into every template automatically
def _load_version() -> str:
    try:
        return VERSION_PATH.read_text().strip()
    except OSError:
        return "unknown"

templates.env.globals["version"] = _load_version()
templates.env.globals["cluster_peers"] = lambda: _get_peer_list_for_browser()


# ── auth ───────────────────────────────────────────────────────────────────────

def _load_session_secret() -> str:
    """Read SESSION_SECRET from auth.conf. Raises if missing — no insecure fallback."""
    if not SESSION_CONF.exists():
        raise RuntimeError(f"auth.conf not found at {SESSION_CONF} — cannot start without SESSION_SECRET")
    for line in SESSION_CONF.read_text().splitlines():
        line = line.strip()
        if line.startswith("SESSION_SECRET="):
            return line[len("SESSION_SECRET="):]
    raise RuntimeError("SESSION_SECRET not found in auth.conf")


def _get_signer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_load_session_secret(), salt="unvara-session")


def _get_session(request: Request) -> dict | None:
    """Decode and validate the signed session cookie. Returns payload or None."""
    token = request.cookies.get(_SESSION_COOKIE, "")
    if not token:
        return None
    try:
        return _get_signer().loads(token, max_age=_SESSION_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None


def _set_session_cookie(response, username: str, role: str) -> None:
    token = _get_signer().dumps({"u": username, "r": role})
    response.set_cookie(
        key=_SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="strict",
        max_age=_SESSION_MAX_AGE,
    )


class AuthMiddleware(BaseHTTPMiddleware):
    _OPEN_PATHS = frozenset({"/login", "/health", "/node", "/ping"})

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if (path in self._OPEN_PATHS
                or path.startswith("/static")
                or path.startswith("/api/wg/")
                or path.startswith("/api/cluster/")
                or path.startswith("/api/ssh-keys/")
                or path.startswith("/api/audit/")):
            return await call_next(request)
        session = _get_session(request)
        if session is None:
            return RedirectResponse(url="/login", status_code=302)
        request.state.session_user = session
        return await call_next(request)


# Inter-node endpoints that must carry an HMAC signature.
SIGNED_PATHS = frozenset({
    "/node",
    "/health",
    "/api/wg/peer",
    "/api/wg/peers",
    "/api/cluster/secrets/sync",
    "/api/cluster/sync",
    "/api/ssh-keys/sync",
    "/api/audit/sync",
})

# Rate-limit hmac_violation audit entries: at most one per (sender, path) per minute.
_HMAC_VIOLATION_LAST: dict[tuple[str, str], float] = {}
_HMAC_VIOLATION_WINDOW = 60.0


def _record_hmac_violation(
    sender: str | None, path: str, reason: str, request: Request
) -> None:
    """Log an audit row for a failed signature, rate-limited per (sender, path)."""
    key = (sender or "?", path)
    now = time.time()
    last = _HMAC_VIOLATION_LAST.get(key, 0.0)
    if now - last < _HMAC_VIOLATION_WINDOW:
        return
    _HMAC_VIOLATION_LAST[key] = now
    try:
        database.log_audit(
            actor=sender or "unknown",
            actor_ip=_request_ip(request),
            action="hmac_violation",
            target=path,
            details={"reason": reason},
            success=False,
        )
    except Exception as exc:
        logger.warning(f"hmac_violation audit failed: {exc}")


class HMACMiddleware(BaseHTTPMiddleware):
    """Verify HMAC signatures on inter-node endpoints.

    Warn-only by default. When config.json sets ``hmac_enforce: true`` the
    middleware rejects unsigned or invalid requests with HTTP 401.
    """

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path not in SIGNED_PATHS and not path.startswith("/api/wg/peer/"):
            return await call_next(request)

        # Loopback is trusted — self-to-self requests (update.sh health
        # checks, systemd probes, in-process diagnostics) never carry HMAC
        # headers. localhost is already an OS-level trust boundary.
        client_host = request.client.host if request.client else ""
        if client_host in ("127.0.0.1", "::1", "localhost"):
            return await call_next(request)

        cfg = _load_config()
        enforce = bool(cfg.get("hmac_enforce", False))

        sender = request.headers.get(hmac_auth.NODE_HEADER)
        ts_raw = request.headers.get(hmac_auth.TIMESTAMP_HEADER)
        sig    = request.headers.get(hmac_auth.SIGNATURE_HEADER)

        peer_host = request.client.host if request.client else "?"

        if not (sender and ts_raw and sig):
            reason = "unsigned request"
            msg = f"{reason} to {path} from {peer_host}"
            _record_hmac_violation(sender, path, reason, request)
            if enforce:
                logger.warning(f"[HMAC] REJECTED — {msg}")
                return JSONResponse({"error": "unsigned request"}, status_code=401)
            logger.warning(f"[HMAC] WARN-ONLY — {msg}")
            return await call_next(request)

        try:
            timestamp = int(ts_raw)
        except ValueError:
            reason = "malformed timestamp"
            _record_hmac_violation(sender, path, reason, request)
            logger.warning(f"[HMAC] {reason} from {sender}")
            if enforce:
                return JSONResponse({"error": "bad timestamp"}, status_code=401)
            return await call_next(request)

        peers = hmac_auth.load_peer_secrets()
        sender_secret = peers.get(sender)
        if not sender_secret:
            reason = f"unknown sender {sender!r}"
            msg = f"{reason} in signed request to {path}"
            _record_hmac_violation(sender, path, reason, request)
            if enforce:
                logger.warning(f"[HMAC] REJECTED — {msg}")
                return JSONResponse({"error": "unknown sender"}, status_code=401)
            logger.warning(f"[HMAC] WARN-ONLY — {msg}")
            return await call_next(request)

        body = await request.body()
        ok, reason = hmac_auth.verify_signature(
            sender_secret, timestamp, request.method, path, body, sig
        )
        if not ok:
            msg = f"signature verification failed from {sender}: {reason}"
            _record_hmac_violation(sender, path, reason, request)
            if enforce:
                logger.warning(f"[HMAC] REJECTED — {msg}")
                return JSONResponse(
                    {"error": f"verification failed: {reason}"},
                    status_code=401,
                )
            logger.warning(f"[HMAC] WARN-ONLY — {msg}")

        # Re-inject the body so the downstream handler can read it.
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        request = Request(request.scope, receive)
        return await call_next(request)


app.add_middleware(AuthMiddleware)
# Registered AFTER AuthMiddleware so HMAC runs first in the request flow:
#   client → HMACMiddleware → AuthMiddleware → handler
# Signed paths are listed in AuthMiddleware open-path set, so they skip session
# checks and are gated only by HMAC.
app.add_middleware(HMACMiddleware)


def _sign_request(method: str, path: str, body: bytes = b"") -> dict[str, str]:
    """Build the X-Unvara-* headers for an outgoing inter-node request.

    Returns an empty dict if no secret has been provisioned yet — callers
    should still send the request unsigned in warn-only mode so existing
    flows keep working before the cutover.
    """
    my_name = _load_config().get("node_name", "unknown")
    headers = hmac_auth.sign_headers(my_name, method, path, body)
    if not headers:
        logger.warning("No HMAC secret available — sending unsigned request")
    return headers


def _log_audit(
    actor: str,
    actor_ip: str | None,
    action: str,
    target: str | None = None,
    details: dict | None = None,
    success: bool = True,
) -> dict:
    """Log an audit entry locally and return it as a dict for async sync to peers."""
    database.log_audit(
        actor=actor, actor_ip=actor_ip, action=action,
        target=target, details=details, success=success,
    )
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor or "system",
        "actor_ip": actor_ip,
        "action": action,
        "target": target,
        "details": details,
        "success": success,
    }


def _write_authorized_keys() -> None:
    """Write all active SSH keys from the DB to /opt/unvara/data/authorized_keys.

    Called on startup and after every SSH key mutation so the file stays in sync
    with the ssh_keys table. The file is used by both the main sshd (via
    AuthorizedKeysFile) and the emergency sshd on port 65456.
    """
    try:
        keys = database.list_ssh_keys(active_only=True)
        lines = [k["public_key"].strip() for k in keys if k.get("public_key")]
        content = "\n".join(lines) + ("\n" if lines else "")
        _AUTH_KEYS_PATH.parent.mkdir(parents=True, exist_ok=True)
        _AUTH_KEYS_PATH.write_text(content)
        _AUTH_KEYS_PATH.chmod(0o600)
    except Exception as exc:
        logger.warning(f"_write_authorized_keys: {exc}")


async def _get_remote_peers() -> list[dict]:
    """Return DB nodes that have a WG IP and are not us."""
    my_name = _load_config().get("node_name", "")
    try:
        return [n for n in database.get_nodes()
                if n.get("wg_ip") and n["name"] != my_name]
    except Exception:
        return []


async def _push_ssh_keys_to_peers() -> None:
    """Push the full active SSH key list to every known peer after a key mutation."""
    try:
        keys = database.list_ssh_keys(active_only=False)
    except Exception as exc:
        logger.warning(f"_push_ssh_keys_to_peers: DB read failed: {exc}")
        return

    payload = [
        {
            "public_key": k["public_key"],
            "name": k["name"],
            "key_type": k["key_type"],
            "fingerprint": k["fingerprint"],
            "added_by": k["added_by"],
            "is_active": k["is_active"],
        }
        for k in keys
    ]
    body_bytes = json.dumps({"keys": payload}).encode()
    sign_headers = _sign_request("POST", "/api/ssh-keys/sync", body_bytes)

    for peer in await _get_remote_peers():
        wg_ip = peer["wg_ip"]
        try:
            async with _async_client(wg_ip, 8.0) as client:
                resp = await client.post(
                    f"http://{wg_ip}:{BASEHUB_PORT}/api/ssh-keys/sync",
                    content=body_bytes,
                    headers={**sign_headers, "Content-Type": "application/json"},
                )
                if resp.status_code == 200:
                    logger.info(f"SSH key sync pushed to {peer['name']}")
                else:
                    logger.warning(f"SSH key sync to {peer['name']} returned {resp.status_code}")
        except Exception as exc:
            logger.warning(f"SSH key sync to {peer['name']} failed: {exc}")


async def _push_audit_to_peers(entry: dict) -> None:
    """Push a single audit entry to all peers. Queues on failure for later retry."""
    cfg = _load_config()
    my_name = cfg.get("node_name", "")
    entry_with_source = {**entry, "source_node": my_name}
    body_bytes = json.dumps(entry_with_source).encode()
    sign_headers = _sign_request("POST", "/api/audit/sync", body_bytes)

    for peer in await _get_remote_peers():
        wg_ip = peer["wg_ip"]
        try:
            async with _async_client(wg_ip, 5.0) as client:
                resp = await client.post(
                    f"http://{wg_ip}:{BASEHUB_PORT}/api/audit/sync",
                    content=body_bytes,
                    headers={**sign_headers, "Content-Type": "application/json"},
                )
                if resp.status_code == 200:
                    continue
                logger.warning(f"Audit sync to {peer['name']} returned {resp.status_code}")
        except Exception as exc:
            logger.debug(f"Audit sync to {peer['name']} failed: {exc}")
        # Node unreachable — queue for retry
        try:
            database.add_audit_sync_pending(peer["name"], json.dumps(entry_with_source))
        except Exception as exc:
            logger.warning(f"add_audit_sync_pending for {peer['name']}: {exc}")


# ── cluster state replication ─────────────────────────────────────────────────

# Fields excluded from the canonical hash because they drift independently on
# every node (heartbeat results, local login timestamps) — including them would
# cause spurious conflict detections.
_HASH_STABLE_NODE_FIELDS    = ("id", "name", "ip", "role",
                                "wg_ip", "wg_public_key", "is_leader")
_HASH_STABLE_USER_FIELDS    = ("username", "password_hash", "role")
_HASH_STABLE_SSH_KEY_FIELDS = ("name", "public_key", "key_type",
                                "fingerprint", "added_by", "is_active")


def _serialise_dt(obj: object) -> object:
    return obj.isoformat() if hasattr(obj, "isoformat") else obj


def _compute_state_hash(nodes: list[dict], users: list[dict],
                        ssh_keys: list[dict]) -> str:
    """Canonical SHA-256 of (nodes, users, ssh_keys) — leader-authoritative fields only.

    Determinism: lists are sorted by stable key (nodes by id, users by
    username, ssh_keys by fingerprint) and JSON is emitted with sorted keys
    so leader and standby produce identical hashes for identical state.
    """
    canon = {
        "nodes": sorted(
            [{k: n.get(k) for k in _HASH_STABLE_NODE_FIELDS} for n in nodes],
            key=lambda n: n.get("id") or 0,
        ),
        "users": sorted(
            [{k: u.get(k) for k in _HASH_STABLE_USER_FIELDS} for u in users],
            key=lambda u: u.get("username") or "",
        ),
        "ssh_keys": sorted(
            [{k: s.get(k) for k in _HASH_STABLE_SSH_KEY_FIELDS} for s in ssh_keys],
            key=lambda s: s.get("fingerprint") or "",
        ),
    }
    serialised = json.dumps(canon, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialised.encode()).hexdigest()


async def _push_cluster_state_to_peers(*, force_peer: str | None = None) -> None:
    """Push full cluster state (nodes + users + ssh_keys) to all peers. Leader-only.

    Called on-change (node deleted, user created) and by the periodic sync loop.

    When force_peer is set, push only to that peer with force=true — used by the
    conflict-resolution flow to overwrite a divergent standby. Skips peers that
    have an unresolved conflict in the normal (non-forced) path so the operator
    must explicitly resolve before sync resumes.
    """
    cfg = _load_config()
    if not cfg.get("leader", False):
        return

    try:
        version   = database.increment_state_version()
        nodes     = database.get_nodes()
        users     = database.list_users_for_sync()
        ssh_keys  = database.list_ssh_keys(active_only=False)
    except Exception as exc:
        logger.warning(f"_push_cluster_state_to_peers: DB read failed: {exc}")
        return

    nodes_payload = [
        {k: _serialise_dt(v) for k, v in n.items()
         if k not in ("registered_at", "last_seen")}
        for n in nodes
    ]
    users_payload = [
        {k: _serialise_dt(v) for k, v in u.items()}
        for u in users
    ]
    ssh_keys_payload = [
        {col: _serialise_dt(val) for col, val in key.items()
         if col not in ("id", "added_at", "last_used_at")}
        for key in ssh_keys
    ]

    state_hash = _compute_state_hash(nodes_payload, users_payload, ssh_keys_payload)
    try:
        database.set_state_hash(state_hash)
    except Exception as exc:
        logger.warning(f"_push_cluster_state_to_peers: set_state_hash failed: {exc}")

    payload = {
        "state_version": version,
        "state_hash":    state_hash,
        "nodes":         nodes_payload,
        "users":         users_payload,
        "ssh_keys":      ssh_keys_payload,
    }
    if force_peer:
        payload["force"] = True
    body_bytes = json.dumps(payload).encode()
    sign_headers = _sign_request("POST", "/api/cluster/sync", body_bytes)

    peers = await _get_remote_peers()
    if force_peer:
        peers = [p for p in peers if p["name"] == force_peer]

    for peer in peers:
        if not force_peer:
            try:
                if database.has_unresolved_conflict_for(peer["name"]):
                    logger.info(
                        f"Cluster sync skipped for {peer['name']}: unresolved conflict"
                    )
                    continue
            except Exception as exc:
                logger.warning(f"conflict check for {peer['name']}: {exc}")

        wg_ip = peer["wg_ip"]
        try:
            async with _async_client(wg_ip, 8.0) as client:
                resp = await client.post(
                    f"http://{wg_ip}:{BASEHUB_PORT}/api/cluster/sync",
                    content=body_bytes,
                    headers={**sign_headers, "Content-Type": "application/json"},
                )
                if resp.status_code == 200:
                    logger.info(f"Cluster state sync pushed to {peer['name']} (v{version})")
                elif resp.status_code == 409:
                    await _record_sync_conflict(peer["name"], version, state_hash, resp)
                else:
                    logger.warning(
                        f"Cluster sync to {peer['name']} returned {resp.status_code}"
                    )
        except Exception as exc:
            logger.warning(f"Cluster sync to {peer['name']} failed: {exc}")


async def _record_sync_conflict(peer_name: str, leader_version: int,
                                leader_hash: str, resp) -> None:
    """Persist a conflict reported by a peer via 409, log audit, sync to peers."""
    try:
        body = resp.json()
    except Exception:
        body = {}
    peer_version = int(body.get("state_version", 0) or 0)
    peer_hash    = str(body.get("state_hash", "") or "")
    try:
        database.record_conflict(
            peer_name, leader_version, leader_hash, peer_version, peer_hash,
        )
    except Exception as exc:
        logger.warning(f"record_conflict for {peer_name}: {exc}")
        return
    logger.warning(
        f"[CONFLICT] {peer_name} reported divergence: "
        f"leader v{leader_version} hash={leader_hash[:12]}… "
        f"peer v{peer_version} hash={peer_hash[:12]}…"
    )
    entry = _log_audit(
        actor="system", actor_ip=None,
        action="cluster_conflict_detected",
        target=peer_name,
        details={
            "leader_version": leader_version,
            "leader_hash":    leader_hash,
            "peer_version":   peer_version,
            "peer_hash":      peer_hash,
        },
    )
    asyncio.create_task(_push_audit_to_peers(entry))


async def _cluster_sync_loop() -> None:
    """Periodic cluster state reconciliation. Leader pushes every 5 min."""
    await asyncio.sleep(60)  # let startup settle before first push
    while True:
        await asyncio.sleep(_CLUSTER_SYNC_INTERVAL)
        try:
            cfg = _load_config()
            if not cfg.get("leader", False):
                continue
            await _push_cluster_state_to_peers()
        except Exception as exc:
            logger.warning(f"_cluster_sync_loop: {exc}")


# ── UI failover helpers ────────────────────────────────────────────────────────

def _get_peer_list_for_browser() -> list[dict]:
    """Return non-local nodes as [{name, ip}] for embedding in browser failover JS.

    Ordered by node id so standbys are probed in priority order.
    """
    cfg = _load_config()
    my_name = cfg.get("node_name", "")
    try:
        return [
            {"name": n["name"], "ip": n["ip"]}
            for n in database.get_nodes()
            if n["name"] != my_name and n.get("ip")
        ]
    except Exception:
        return []


# ── emergency access watchdog ──────────────────────────────────────────────────

_leader_fail_count: int = 0
_leader_down_since: "datetime | None" = None
_emergency_active: bool = False
_emergency_close_task: "asyncio.Task | None" = None


async def _open_emergency_access() -> None:
    global _emergency_active
    logger.warning(f"Opening emergency access on port {_EMERGENCY_PORT}")
    for cmd in (
        ["sudo", "/usr/sbin/ufw", "allow", f"{_EMERGENCY_PORT}/tcp"],
        ["sudo", "/bin/systemctl", "start", "unvara-emergency-sshd"],
    ):
        await asyncio.to_thread(subprocess.run, cmd, check=False, capture_output=True)
    _emergency_active = True
    entry = _log_audit(
        actor="system", actor_ip=None,
        action="emergency_access_opened",
        details={"port": _EMERGENCY_PORT, "reason": "leader_unreachable"},
    )
    asyncio.create_task(_push_audit_to_peers(entry))


async def _close_emergency_access() -> None:
    global _emergency_active
    logger.warning(f"Closing emergency access on port {_EMERGENCY_PORT}")
    for cmd in (
        ["sudo", "/bin/systemctl", "stop", "unvara-emergency-sshd"],
        ["sudo", "/usr/sbin/ufw", "delete", "allow", f"{_EMERGENCY_PORT}/tcp"],
    ):
        await asyncio.to_thread(subprocess.run, cmd, check=False, capture_output=True)
    _emergency_active = False
    entry = _log_audit(
        actor="system", actor_ip=None,
        action="emergency_access_closed",
        details={"port": _EMERGENCY_PORT, "reason": "leader_recovered"},
    )
    asyncio.create_task(_push_audit_to_peers(entry))


async def _emergency_close_countdown() -> None:
    await asyncio.sleep(_EMERGENCY_CLOSE_DELAY)
    await _close_emergency_access()


async def _watchdog_loop() -> None:
    """Check leader health every 5 min; open emergency access after 2 failures."""
    global _leader_fail_count, _emergency_active, _emergency_close_task
    await asyncio.sleep(60)  # let startup settle
    while True:
        try:
            cfg = _load_config()
            # Only non-leaders run the watchdog
            if cfg.get("leader", False):
                await asyncio.sleep(_WATCHDOG_INTERVAL)
                continue

            leader_wg_ip = _get_leader_wg_ip()

            # Check leader /health
            leader_alive = False
            try:
                headers = _sign_request("GET", "/health")
                async with _async_client(leader_wg_ip, 8.0) as client:
                    resp = await client.get(
                        f"http://{leader_wg_ip}:{BASEHUB_PORT}/health",
                        headers=headers,
                    )
                    leader_alive = resp.status_code == 200
            except Exception:
                pass

            if leader_alive:
                if _leader_fail_count > 0:
                    logger.info("Leader health check recovered")
                _leader_fail_count = 0
                _leader_down_since = None
                if _emergency_active:
                    if _emergency_close_task is None or _emergency_close_task.done():
                        entry = _log_audit(
                            actor="system", actor_ip=None,
                            action="emergency_access_leader_recovered",
                            details={"closing_in_seconds": _EMERGENCY_CLOSE_DELAY},
                        )
                        asyncio.create_task(_push_audit_to_peers(entry))
                        logger.warning(
                            f"Leader recovered — emergency access closing in "
                            f"{_EMERGENCY_CLOSE_DELAY // 60} minutes"
                        )
                        _emergency_close_task = asyncio.create_task(_emergency_close_countdown())
            else:
                _leader_fail_count += 1
                if _leader_fail_count == 1:
                    _leader_down_since = datetime.now(timezone.utc)
                logger.warning(f"Leader health check failed (consecutive={_leader_fail_count})")
                # Cancel any pending close countdown — leader is still down
                if _emergency_close_task and not _emergency_close_task.done():
                    _emergency_close_task.cancel()
                    _emergency_close_task = None
                    logger.info("Leader down again — emergency close countdown cancelled")
                if _leader_fail_count >= _WATCHDOG_FAIL_THRESHOLD and not _emergency_active:
                    await _open_emergency_access()

        except Exception as exc:
            logger.warning(f"_watchdog_loop: {exc}")

        await asyncio.sleep(_WATCHDOG_INTERVAL)


async def _audit_sync_flush_loop() -> None:
    """Periodically retry queued audit entries for nodes that were previously unreachable."""
    await asyncio.sleep(120)  # let startup settle
    while True:
        await asyncio.sleep(120)
        try:
            for peer in await _get_remote_peers():
                pending = database.get_audit_sync_pending(peer["name"])
                if not pending:
                    continue
                wg_ip = peer["wg_ip"]
                delivered: list[int] = []
                for item in pending:
                    body_bytes = item["payload"].encode()
                    sign_headers = _sign_request("POST", "/api/audit/sync", body_bytes)
                    try:
                        async with _async_client(wg_ip, 5.0) as client:
                            resp = await client.post(
                                f"http://{wg_ip}:{BASEHUB_PORT}/api/audit/sync",
                                content=body_bytes,
                                headers={**sign_headers, "Content-Type": "application/json"},
                            )
                            if resp.status_code == 200:
                                delivered.append(item["id"])
                    except Exception:
                        break  # node still unreachable — stop trying this peer
                if delivered:
                    database.clear_audit_sync_pending(delivered)
                    logger.info(f"Flushed {len(delivered)} queued audit entries to {peer['name']}")
        except Exception as exc:
            logger.warning(f"_audit_sync_flush_loop: {exc}")


async def _cleanup_stale_wg_peers() -> None:
    """Remove WireGuard peers whose pubkey is not in the DB.

    Runs at startup to clear entries left behind by failed or rolled-back
    onboarding jobs. Logs warnings but never raises.
    """
    try:
        db_keys = {p["wg_public_key"] for p in database.get_wg_peers()}
    except Exception as exc:
        logger.warning(f"wg_cleanup: cannot read DB peers: {exc}")
        return

    # Fresh nodes have no WG peers in their DB yet — skip to avoid
    # incorrectly treating all configured peers (e.g. BaseHub 1) as stale.
    if not db_keys:
        logger.debug("wg_cleanup: no WG peers in DB — skipping stale peer check")
        return

    try:
        result = await asyncio.to_thread(
            subprocess.run,
            ["sudo", "/usr/bin/wg", "show", "wg0", "peers"],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            # wg0 may not be running in dev — not an error worth logging loudly
            logger.debug(f"wg_cleanup: wg show wg0 peers exited {result.returncode}")
            return
        live_keys = [ln.strip() for ln in result.stdout.splitlines() if ln.strip()]
    except Exception as exc:
        logger.warning(f"wg_cleanup: wg show failed: {exc}")
        return

    stale = [k for k in live_keys if k not in db_keys]
    for pubkey in stale:
        try:
            await asyncio.to_thread(
                subprocess.run,
                ["sudo", "/usr/bin/wg", "set", "wg0", "peer", pubkey, "remove"],
                capture_output=True, check=False,
            )
            logger.info(f"wg_cleanup: removed stale peer {pubkey[:20]}…")
        except Exception as exc:
            logger.warning(f"wg_cleanup: failed to remove peer {pubkey[:20]}…: {exc}")

    if stale:
        # Restore permissions and remove stale peer blocks directly from wg0.conf —
        # no wg-quick save (it unconditionally resets wg0.conf to root:root 600)
        try:
            for _cmd in (
                ["sudo", "/bin/chown", "root:unvara", "/etc/wireguard/wg0.conf"],
                ["sudo", "/bin/chmod", "660", "/etc/wireguard/wg0.conf"],
            ):
                await asyncio.to_thread(
                    subprocess.run, _cmd, capture_output=True, check=False,
                )
            if WG_CONF.exists():
                content = WG_CONF.read_text()
                parts = re.split(r'(?=\n\[Peer\])', content)
                WG_CONF.write_text("".join(p for p in parts if not any(k in p for k in stale)))
        except Exception as exc:
            logger.warning(f"wg_cleanup: conf update failed: {exc}")


async def _sync_wg_mesh() -> None:
    """Add any cluster nodes missing from the local wg0.conf.

    Runs on startup to migrate existing hub-and-spoke nodes to full mesh and
    to recover from any peer missed by the broadcast in wg_add_peer.
    """
    try:
        all_peers = database.get_wg_peers()
    except Exception as exc:
        logger.warning(f"_sync_wg_mesh: cannot read peers from DB: {exc}")
        return

    if not all_peers:
        return

    cfg = _load_config()
    my_wg_ip = cfg.get("wg_ip", "")

    dump = await asyncio.to_thread(
        subprocess.run,
        ["sudo", "/usr/bin/wg", "show", "wg0", "dump"],
        capture_output=True, text=True, check=False,
    )
    if dump.returncode != 0:
        logger.debug("_sync_wg_mesh: wg show failed — wg0 may not be running")
        return

    current_keys: set[str] = set()
    for line in dump.stdout.splitlines()[1:]:   # skip interface line
        parts = line.split("\t")
        if parts and parts[0]:
            current_keys.add(parts[0])

    for peer in all_peers:
        pubkey    = (peer.get("wg_public_key") or "").strip()
        wg_ip     = peer.get("wg_ip") or ""
        public_ip = peer.get("public_ip") or ""
        name      = peer.get("name") or ""
        if not (pubkey and wg_ip and public_ip):
            continue
        if wg_ip == my_wg_ip:
            continue
        if pubkey in current_keys:
            continue

        peer_block = (
            f"\n[Peer]\n"
            f"# {name}\n"
            f"PublicKey = {pubkey}\n"
            f"AllowedIPs = {wg_ip}/32\n"
            f"Endpoint = {public_ip}:{WG_PORT}\n"
            f"PersistentKeepalive = 25\n"
        )
        try:
            def _add(pb=peer_block, pk=pubkey, wi=wg_ip, pi=public_ip) -> None:
                subprocess.run(
                    ["sudo", "/bin/chown", "root:unvara", "/etc/wireguard/wg0.conf"],
                    check=False, capture_output=True,
                )
                subprocess.run(
                    ["sudo", "/bin/chmod", "660", "/etc/wireguard/wg0.conf"],
                    check=False, capture_output=True,
                )
                with WG_CONF.open("a") as fh:
                    fh.write(pb)
                subprocess.run([
                    "sudo", "/usr/bin/wg", "set", "wg0",
                    "peer", pk,
                    "allowed-ips", f"{wi}/32",
                    "endpoint", f"{pi}:{WG_PORT}",
                    "persistent-keepalive", "25",
                ], check=True, capture_output=True)
            await asyncio.to_thread(_add)
            logger.info(f"_sync_wg_mesh: added peer {name} ({wg_ip})")
        except Exception as exc:
            logger.warning(f"_sync_wg_mesh: failed to add {name}: {exc}")


async def _broadcast_wg_peer_to_standbys(
    node_name: str, node_ip: str, wg_ip: str, wg_public_key: str
) -> None:
    """Push a newly registered WireGuard peer to all existing standbys.

    Called by the leader after wg_add_peer succeeds so standbys can reach
    the new node directly without waiting for the next startup reconciliation.
    Best-effort — failures are logged, not raised.
    """
    payload = {
        "node_name":     node_name,
        "node_ip":       node_ip,
        "wg_ip":         wg_ip,
        "wg_public_key": wg_public_key,
    }
    body_bytes = json.dumps(payload).encode()
    sign_headers = _sign_request("POST", "/api/wg/peer", body_bytes)

    for peer in await _get_remote_peers():
        if peer.get("wg_ip") == wg_ip:
            continue  # skip the new node itself
        peer_wg_ip = peer["wg_ip"]
        try:
            async with _async_client(peer_wg_ip, 8.0) as client:
                resp = await client.post(
                    f"http://{peer_wg_ip}:{BASEHUB_PORT}/api/wg/peer",
                    content=body_bytes,
                    headers={**sign_headers, "Content-Type": "application/json"},
                )
                if resp.status_code == 200:
                    logger.info(f"WG peer {node_name} broadcast to {peer['name']}")
                else:
                    logger.warning(
                        f"WG peer broadcast to {peer['name']}: HTTP {resp.status_code}"
                    )
        except Exception as exc:
            logger.warning(f"WG peer broadcast to {peer['name']} failed: {exc}")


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


# ── response models ────────────────────────────────────────────────────────────

class RamInfo(BaseModel):
    used_gb: float
    total_gb: float
    percent: float


class DiskInfo(BaseModel):
    used_gb: float
    total_gb: float
    percent: float


class NodeStatus(BaseModel):
    ip: str
    status: str


class ClusterInfo(BaseModel):
    nodes: list[NodeStatus]


class WgPeerRequest(BaseModel):
    node_name:     str
    node_ip:       str
    wg_ip:         str
    wg_public_key: str


class NodeInfo(BaseModel):
    node_name: str
    hostname: str
    ip: str
    os: str
    arch: str
    uptime: str
    cpu_percent: float
    ram: RamInfo
    disk: DiskInfo
    role: str
    version: str = "unknown"


# ── helpers ────────────────────────────────────────────────────────────────────

_SSH_KEY_PATTERN = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521"
    r"|sk-ssh-\S+|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r"\s+[A-Za-z0-9+/]{40,}=*(\s+\S+)?$"
)


def _async_client(target_ip: str, timeout: float) -> httpx.AsyncClient:
    """Return an AsyncClient that binds to the local WG interface for 10.99.x.x targets.

    Without binding, the kernel sends traffic to WireGuard addresses through the
    default gateway (eth0) instead of wg0, causing every remote node check to
    appear unreachable.  Binding to the local wg_ip forces correct routing.
    Falls back to an unbound client for public IPs or when WireGuard is not
    configured on this node.
    """
    local_wg_ip = _load_config().get("wg_ip", "")
    if local_wg_ip and target_ip.startswith("10.99."):
        return httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(local_address=local_wg_ip),
            timeout=timeout,
        )
    return httpx.AsyncClient(timeout=timeout)


def _request_ip(request: Request) -> str:
    """Best-effort client IP — respects X-Forwarded-For for reverse-proxied deployments."""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else ""


def _remove_known_host(ip: str) -> None:
    """Remove the SSH host key for ip from the unvara user's known_hosts.

    Logs a warning but does not raise if the key is absent or the file missing.
    The server runs as the unvara user, so no sudo is needed.
    """
    if not ip:
        return
    try:
        result = subprocess.run(
            ["ssh-keygen", "-f", str(_KNOWN_HOSTS), "-R", ip],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            logger.info(f"_remove_known_host: removed entry for {ip}")
        else:
            logger.warning(f"_remove_known_host: ssh-keygen -R {ip}: {result.stderr.strip()}")
    except Exception as exc:
        logger.warning(f"_remove_known_host: failed for {ip}: {exc}")


def _load_config() -> dict:
    global _config_cache, _config_mtime
    if not CONFIG_PATH.exists():
        return {}
    mtime = CONFIG_PATH.stat().st_mtime
    if mtime != _config_mtime:
        with CONFIG_PATH.open() as f:
            _config_cache = json.load(f)
        _config_mtime = mtime
    return _config_cache


def _has_ssh_key() -> bool:
    try:
        if database.count_active_ssh_keys() > 0:
            return True
    except Exception:
        pass
    return bool(_load_config().get("ssh_public_key", "").strip())


def _save_config(updates: dict) -> None:
    """Merge updates into the existing config and write atomically."""
    current = _load_config()
    current.update(updates)
    tmp = CONFIG_PATH.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(current, f, indent=2)
    tmp.chmod(0o600)
    tmp.rename(CONFIG_PATH)



def _primary_ip() -> str:
    for addrs in psutil.net_if_addrs().values():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                return addr.address
    return "127.0.0.1"


def _format_uptime(boot_time: float) -> str:
    total_seconds = int(time.time() - boot_time)
    days, remainder = divmod(total_seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, seconds = divmod(remainder, 60)
    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    return f"{hours}h {minutes}m {seconds}s"


def _collect_node_info() -> NodeInfo:
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    config = _load_config()
    return NodeInfo(
        node_name=config.get("node_name", "basehub"),
        hostname=socket.gethostname(),
        ip=_primary_ip(),
        os=f"{platform.system()} {platform.release()}",
        arch=platform.machine(),
        uptime=_format_uptime(psutil.boot_time()),
        cpu_percent=psutil.cpu_percent(interval=None),
        ram=RamInfo(
            used_gb=round(ram.used / 1024 ** 3, 2),
            total_gb=round(ram.total / 1024 ** 3, 2),
            percent=ram.percent,
        ),
        disk=DiskInfo(
            used_gb=round(disk.used / 1024 ** 3, 2),
            total_gb=round(disk.total / 1024 ** 3, 2),
            percent=disk.percent,
        ),
        role=config.get("role", NODE_ROLE),
        version=_load_version(),
    )


async def _collect_cluster() -> ClusterInfo:
    try:
        node_records = [n for n in database.get_nodes() if n.get("ip")]
    except Exception:
        node_records = []
    if not node_records:
        node_records = [{"ip": ip} for ip in KNOWN_NODE_IPS]
    logger.info(f"check_nodes called with: {[n['ip'] for n in node_records]!r}")
    results = await asyncio.to_thread(check_nodes, node_records, BASEHUB_PORT)

    # Persist heartbeat results to DB
    ip_to_name = {n["ip"]: n.get("name", "") for n in node_records if n.get("name")}
    for ip, status in results.items():
        name = ip_to_name.get(ip)
        if not name:
            continue
        try:
            if status == "alive":
                database.update_last_seen(name)
            else:
                database.mark_unreachable(name)
        except Exception:
            pass

    nodes = [NodeStatus(ip=ip, status=status) for ip, status in results.items()]
    return ClusterInfo(nodes=sorted(nodes, key=lambda n: n.ip))


async def _collect_all_nodes() -> list[dict]:
    """Fetch live status for every known cluster node. Local node always first."""
    local_ip   = _primary_ip()
    config     = _load_config()
    local_name = config.get("node_name", "")

    # Build deduplicated record list: DB first, config fills gaps
    seen_names: set[str] = set()
    all_records: list[dict] = []
    try:
        for n in database.get_nodes():
            all_records.append({
                "name":   n["name"],
                "ip":     n["ip"],
                "role":   n.get("role", "compute"),
                "wg_ip":  n.get("wg_ip") or "",
            })
            seen_names.add(n["name"])
    except Exception:
        pass
    # Ensure local node is present even on a fresh install
    if local_name and local_name not in seen_names:
        all_records.insert(0, {"name": local_name, "ip": local_ip, "role": config.get("role", NODE_ROLE)})

    # Local node first, DB order preserved among the rest
    all_records.sort(key=lambda n: 0 if (n["ip"] == local_ip or n["name"] == local_name) else 1)

    async def fetch_one(record: dict) -> dict:
        is_local = record["ip"] == local_ip or record["name"] == local_name
        if is_local:
            info = _collect_node_info()
            return {
                "name":        info.node_name,
                "ip":          info.ip,
                "role":        info.role,
                "status":      "alive",
                "reachable":   True,
                "is_local":    True,
                "cpu_percent": info.cpu_percent,
                "ram":         info.ram.model_dump(),
                "disk":        info.disk.model_dump(),
                "uptime":      info.uptime,
                "version":     info.version,
            }
        try:
            fetch_ip = record.get("wg_ip") or record["ip"]
            headers = _sign_request("GET", "/node")
            async with _async_client(fetch_ip, 3.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/node",
                    headers=headers,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return {
                        "name":        record["name"],
                        "ip":          record["ip"],
                        "role":        data.get("role", record["role"]),
                        "status":      "alive",
                        "reachable":   True,
                        "is_local":    False,
                        "cpu_percent": data.get("cpu_percent"),
                        "ram":         data.get("ram"),
                        "disk":        data.get("disk"),
                        "uptime":      data.get("uptime"),
                        "version":     data.get("version", "unknown"),
                    }
        except Exception:
            pass
        return {
            "name":        record["name"],
            "ip":          record["ip"],
            "role":        record["role"],
            "status":      "unreachable",
            "reachable":   False,
            "is_local":    False,
            "cpu_percent": None,
            "ram":         None,
            "disk":        None,
            "uptime":      None,
            "version":     "unknown",
        }

    return list(await asyncio.gather(*[fetch_one(r) for r in all_records]))


def _get_node_stubs() -> list[dict]:
    """Return a lightweight node list (no live checks) suitable for placeholder rendering.

    Reads from DB first, fills gaps from config.json. Always places the local
    node first. No HTTP calls are made.
    """
    local_ip   = _primary_ip()
    config     = _load_config()
    local_name = config.get("node_name", "")

    seen_names: set[str] = set()
    stubs: list[dict] = []
    try:
        for n in database.get_nodes():
            stubs.append({
                "name":     n["name"],
                "ip":       n["ip"],
                "role":     n.get("role", "compute"),
                "wg_ip":    n.get("wg_ip") or "",
                "is_local": n["name"] == local_name or n["ip"] == local_ip,
            })
            seen_names.add(n["name"])
    except Exception:
        pass
    if local_name and local_name not in seen_names:
        stubs.insert(0, {
            "name":     local_name,
            "ip":       local_ip,
            "role":     config.get("role", NODE_ROLE),
            "wg_ip":    config.get("wg_ip", ""),
            "is_local": True,
        })
    stubs.sort(key=lambda n: 0 if n["is_local"] else 1)
    return stubs


# ── routes ─────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    if _load_config().get("leader", False) and not _has_ssh_key():
        return RedirectResponse(url="/setup", status_code=302)
    nodes = _get_node_stubs()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"nodes": nodes},
    )


@app.get("/setup", response_class=HTMLResponse)
async def setup_page(request: Request):
    if _has_ssh_key():
        return RedirectResponse(url="/", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="setup.html",
        context={},
    )


@app.post("/setup/ssh-key", response_class=HTMLResponse)
async def setup_ssh_key(request: Request, key: str = Form(...)) -> HTMLResponse:
    k = key.strip()
    if not k:
        return HTMLResponse(
            '<p class="msg-err">Please paste your SSH public key.</p>',
        )
    if not _SSH_KEY_PATTERN.match(k):
        return HTMLResponse(
            '<p class="msg-err">Invalid key format. '
            'Key must start with ssh-ed25519, ssh-rsa, or ecdsa-. '
            'Make sure you copied the PUBLIC key (.pub file).</p>',
        )
    _save_config({"ssh_public_key": k})
    actor = getattr(request.state, "session_user", {}).get("u", "unknown")
    key_type = k.split()[0]
    # Also persist to ssh_keys table so the management UI shows it
    try:
        database.add_ssh_key(name="initial-key", public_key=k, added_by=actor)
    except Exception:
        pass  # Key may already exist from a previous setup — not fatal
    database.log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="ssh_key_set", details={"key_type": key_type},
    )
    resp = HTMLResponse('<p class="msg-ok">✓ SSH key saved successfully.</p>')
    resp.headers["HX-Redirect"] = "/"
    return resp


@app.get("/dashboard/fragment", response_class=HTMLResponse)
async def dashboard_fragment(request: Request) -> HTMLResponse:
    """Legacy HTMX endpoint — kept for backward compatibility. No longer used by dashboard.html."""
    nodes = await _collect_all_nodes()
    return templates.TemplateResponse(
        request=request,
        name="dashboard_fragment.html",
        context={"nodes": nodes, "current_version": _load_version()},
    )


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ping")
async def ping() -> dict[str, str]:
    """Browser liveness check — not in SIGNED_PATHS, no HMAC required."""
    return {"status": "ok"}


@app.get("/node", response_model=NodeInfo)
async def node() -> NodeInfo:
    info = _collect_node_info()
    logger.info(f"[/node] version={info.version!r}")
    return info


@app.get("/cluster", response_model=ClusterInfo)
async def cluster() -> ClusterInfo:
    return await _collect_cluster()


_NODE_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9\-]{0,10}[a-z0-9]$")


@app.get("/nodes/check-name")
async def nodes_check_name(name: str) -> dict:
    try:
        existing = database.get_nodes()
        taken = {n["name"] for n in existing}
    except Exception:
        taken = set()
    if name in taken:
        return {"available": False, "reason": "name already taken"}
    return {"available": True}


@app.get("/nodes", response_class=HTMLResponse)
async def nodes_page(request: Request) -> HTMLResponse:
    nodes = _get_node_stubs()
    return templates.TemplateResponse(
        request=request,
        name="nodes.html",
        context={"nodes": nodes},
    )


@app.get("/nodes/table", response_class=HTMLResponse)
async def nodes_table(request: Request) -> HTMLResponse:
    node_records: list[dict] = []
    try:
        for n in database.get_nodes():
            if n.get("ip"):
                node_records.append({
                    "name":  n["name"],
                    "ip":    n["ip"],
                    "role":  n.get("role", "compute"),
                    "wg_ip": n.get("wg_ip") or "",
                })
    except Exception:
        pass
    statuses: dict[str, str] = {}
    if node_records:
        statuses = await asyncio.to_thread(check_nodes, node_records, BASEHUB_PORT)
    nodes = [
        {
            "name":   n["name"],
            "ip":     n["ip"],
            "role":   n["role"],
            "status": statuses.get(n["ip"], "unreachable"),
        }
        for n in node_records
    ]
    return templates.TemplateResponse(
        request=request,
        name="nodes_table.html",
        context={"nodes": nodes},
    )


@app.get("/nodes/{node_name}/card", response_class=HTMLResponse)
async def node_card(request: Request, node_name: str) -> HTMLResponse:
    """Return the live node card fragment for a single node.

    Called by HTMX on initial page load and every 10 s thereafter.
    The returned card div contains its own hx-trigger so it keeps refreshing.
    """
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse(
            '<div class="node-card"><p class="msg-err">Invalid node name.</p></div>',
            status_code=400,
        )

    # Look up record — DB first, config.json fallback
    record: dict | None = None
    try:
        row = database.get_node_by_name(node_name)
        if row:
            record = {
                "name":      row["name"],
                "ip":        row["ip"],
                "role":      row.get("role", "compute"),
                "wg_ip":     row.get("wg_ip") or "",
                "is_leader": bool(row.get("is_leader", False)),
            }
    except Exception:
        pass
    if record is None:
        return HTMLResponse(
            '<div class="node-card"><p class="msg-err">Node not found.</p></div>',
            status_code=404,
        )

    local_name = _load_config().get("node_name", "")
    local_ip   = _primary_ip()
    is_local   = record["name"] == local_name or record["ip"] == local_ip

    node_data: dict
    is_leader = bool(record.get("is_leader", False))

    if is_local:
        info = _collect_node_info()
        node_data = {
            "name":        info.node_name,
            "ip":          info.ip,
            "role":        info.role,
            "reachable":   True,
            "is_local":    True,
            "is_leader":   is_leader,
            "cpu_percent": info.cpu_percent,
            "ram":         info.ram.model_dump(),
            "disk":        info.disk.model_dump(),
            "uptime":      info.uptime,
            "version":     info.version,
        }
    else:
        fetch_ip = record.get("wg_ip") or record["ip"]
        try:
            headers = _sign_request("GET", "/node")
            async with _async_client(fetch_ip, 3.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/node",
                    headers=headers,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    node_data = {
                        "name":        record["name"],
                        "ip":          record["ip"],
                        "role":        data.get("role", record["role"]),
                        "reachable":   True,
                        "is_local":    False,
                        "is_leader":   is_leader,
                        "cpu_percent": data.get("cpu_percent"),
                        "ram":         data.get("ram"),
                        "disk":        data.get("disk"),
                        "uptime":      data.get("uptime"),
                        "version":     data.get("version", "unknown"),
                    }
                else:
                    raise ValueError(f"HTTP {resp.status_code}")
        except Exception:
            node_data = {
                "name":        record["name"],
                "ip":          record["ip"],
                "role":        record["role"],
                "reachable":   False,
                "is_local":    False,
                "is_leader":   is_leader,
                "cpu_percent": None,
                "ram":         None,
                "disk":        None,
                "uptime":      None,
                "version":     "unknown",
            }

    return templates.TemplateResponse(
        request=request,
        name="node_card_fragment.html",
        context={"node": node_data, "current_version": _load_version()},
    )


@app.get("/nodes/{node_name}", response_class=HTMLResponse)
async def node_detail(request: Request, node_name: str) -> HTMLResponse:
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)

    # Look up node record — DB first, config.json fallback
    node: dict | None = None
    try:
        node = database.get_node_by_name(node_name)
    except Exception:
        pass

    if node is None:
        return HTMLResponse(
            '<div style="padding:40px;"><p class="msg-err">Node not found.</p>'
            '<a href="/nodes" style="color:#58a6ff;">← Back to Nodes</a></div>',
            status_code=404,
        )

    # Format timestamps for display
    def _fmt_ts(ts) -> str:
        if ts is None:
            return "—"
        return ts.strftime("%Y-%m-%d %H:%M UTC") if hasattr(ts, "strftime") else str(ts)

    node["registered_at"] = _fmt_ts(node.get("registered_at"))
    node["last_seen"]      = _fmt_ts(node.get("last_seen"))

    # Fetch live data — skip HTTP for the local node
    live: dict | None = None
    reachable = False
    if node["name"] == _load_config().get("node_name"):
        live = _collect_node_info().model_dump()
        reachable = True
    else:
        try:
            fetch_ip = node.get("wg_ip") or node["ip"]
            headers = _sign_request("GET", "/node")
            async with _async_client(fetch_ip, 5.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/node",
                    headers=headers,
                )
                if resp.status_code == 200:
                    live = resp.json()
                    reachable = True
        except Exception:
            pass

    # Latest onboarding job ID
    job_id: str | None = None
    try:
        job_id = database.get_latest_job_for_node(node_name)
    except Exception:
        pass

    return templates.TemplateResponse(
        request=request,
        name="node_detail.html",
        context={
            "node":      node,
            "live":      live,
            "reachable": reachable,
            "job_id":    job_id,
        },
    )


@app.delete("/nodes/{node_name}", response_class=HTMLResponse)
async def node_delete(request: Request, node_name: str) -> HTMLResponse:
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)

    # Look up the node — refuse to delete a live node
    node: dict | None = None
    try:
        node = database.get_node_by_name(node_name)
    except Exception:
        pass

    if node is None:
        return HTMLResponse('<p class="msg-err">Node not found.</p>', status_code=404)

    # Live reachability check — don't trust the DB status field (may be stale)
    is_local = node.get("name") == _load_config().get("node_name")
    reachable = False
    if is_local:
        reachable = True
    else:
        try:
            fetch_ip = node.get("wg_ip") or node.get("ip", "")
            if fetch_ip:
                headers = _sign_request("GET", "/health")
                async with _async_client(fetch_ip, 3.0) as client:
                    resp = await client.get(
                        f"http://{fetch_ip}:{BASEHUB_PORT}/health",
                        headers=headers,
                    )
                    reachable = resp.status_code == 200
        except Exception:
            pass

    if reachable:
        return HTMLResponse(
            '<p class="msg-err">Cannot remove an alive node.</p>',
            status_code=400,
        )

    # Remove WireGuard peer if a public key is registered
    wg_public_key = node.get("wg_public_key", "") or ""
    if wg_public_key.strip():
        try:
            pubkey = wg_public_key.strip()
            await asyncio.to_thread(
                subprocess.run,
                ["sudo", "/usr/bin/wg", "set", "wg0", "peer", pubkey, "remove"],
                check=False,
                capture_output=True,
            )
            # Remove peer block from wg0.conf directly — no wg-quick save (it resets to root:root 600)
            for _cmd in (
                ["sudo", "/bin/chown", "root:unvara", "/etc/wireguard/wg0.conf"],
                ["sudo", "/bin/chmod", "660", "/etc/wireguard/wg0.conf"],
            ):
                await asyncio.to_thread(
                    subprocess.run, _cmd, check=False, capture_output=True,
                )
            if WG_CONF.exists():
                content = WG_CONF.read_text()
                parts = re.split(r'(?=\n\[Peer\])', content)
                WG_CONF.write_text("".join(p for p in parts if pubkey not in p))
            logger.info(f"node_delete: WireGuard peer removed for {node_name}")
        except Exception as exc:
            logger.warning(f"node_delete: WireGuard peer removal failed for {node_name}: {exc}")

    # Remove SSH host key so re-onboarding the same IP works cleanly
    await asyncio.to_thread(_remove_known_host, node.get("ip", ""))

    # Remove from database
    try:
        database.delete_node(node_name)
    except Exception as exc:
        logger.warning(f"node_delete: DB delete failed for {node_name}: {exc}")

    # Remove the node's HMAC secret from DB and push the new map to peers
    try:
        database.delete_node_secret(node_name)
    except Exception as exc:
        logger.warning(f"node_delete: HMAC secret delete failed for {node_name}: {exc}")
    try:
        peer_map = hmac_auth.load_peer_secrets()
        if peer_map.pop(node_name, None) is not None:
            hmac_auth.save_peer_secrets(peer_map)
            await asyncio.to_thread(_push_peer_secrets_to_peers, peer_map, {node_name})
    except Exception as exc:
        logger.warning(f"node_delete: peer_secrets propagation failed: {exc}")

    actor = getattr(request.state, "session_user", {}).get("u", "unknown")
    database.log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="node_removed", target=node_name,
        details={"ip": node.get("ip", "")},
    )
    logger.info(f"node_delete: removed {node_name}")
    asyncio.create_task(_push_cluster_state_to_peers())
    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/nodes"
    return response


def _normalize_job(raw) -> dict | None:
    """Normalise an OnboardingJob dataclass or a DB dict into a consistent template dict."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        return {
            "job_id":  str(raw.get("id", "")),
            "status":  raw.get("status", "unknown"),
            "error":   raw.get("error_message", "") or "",
            "steps":   [
                {"name": s.get("step_name", ""), "status": s.get("status", "pending")}
                for s in raw.get("steps", [])
            ],
        }
    # OnboardingJob dataclass
    return {
        "job_id": raw.job_id,
        "status": raw.status,
        "error":  raw.error or "",
        "steps":  [{"name": s.step, "status": s.status} for s in raw.steps],
    }


@app.post("/nodes/add", response_class=HTMLResponse)
async def nodes_add(
    request: Request,
    ip: str = Form(...),
    password: str = Form(...),
    node_name: str = Form(...),
    role: str = Form(...),
    confirm_warnings: str = Form(""),
) -> HTMLResponse:
    if not _has_ssh_key():
        return HTMLResponse('<p class="msg-err">No SSH key configured. Complete setup first.</p>')
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name. Use a–z, 0–9, hyphens, 2–12 chars.</p>')
    if role not in ("compute", "database", "backup"):
        return HTMLResponse(f'<p class="msg-err">Unknown role: {role}</p>')
    try:
        existing = [n for n in database.get_nodes() if n["name"] == node_name]
        if existing:
            return HTMLResponse(
                f'<p class="msg-err">Node "{node_name}" is already registered — '
                f'remove it first via the node detail page.</p>'
            )
    except Exception:
        pass

    actor = getattr(request.state, "session_user", {}).get("u", "unknown")

    # ── preflight ─────────────────────────────────────────────────────────
    # Skipped when the user explicitly confirms warnings from the previous round.
    if confirm_warnings != "yes":
        logger.info(f"Add node preflight: name={node_name!r} ip={ip!r}")
        result = await asyncio.to_thread(preflight_mod.run_preflight, ip, password)

        if result.error:
            database.log_audit(
                actor=actor, actor_ip=_request_ip(request),
                action="node_add_preflight_failed", target=node_name,
                details={"ip": ip, "role": role, "error": result.error}, success=False,
            )
            return templates.TemplateResponse(
                request=request,
                name="preflight_error.html",
                context={"error": result.error, "ip": ip},
            )

        if result.has_failures:
            database.log_audit(
                actor=actor, actor_ip=_request_ip(request),
                action="node_add_preflight_failed", target=node_name,
                details={
                    "ip": ip, "role": role,
                    "checks": [
                        {"name": c.name, "severity": c.severity, "message": c.message}
                        for c in result.checks
                    ],
                }, success=False,
            )
            return templates.TemplateResponse(
                request=request,
                name="preflight_failed.html",
                context={"checks": result.checks, "ip": ip},
            )

        if result.has_warnings:
            return templates.TemplateResponse(
                request=request,
                name="preflight_warnings.html",
                context={
                    "checks": result.checks,
                    "ip": ip,
                    "password": password,
                    "node_name": node_name,
                    "role": role,
                },
            )

    logger.info(f"Add node requested: name={node_name!r} ip={ip!r} role={role!r}")
    try:
        job_id = run_onboarding(ip, password, node_name, role)
    except Exception as exc:
        logger.error(f"Failed to start onboarding job: {exc}")
        database.log_audit(
            actor=actor, actor_ip=_request_ip(request),
            action="node_add_started", target=node_name,
            details={"ip": ip, "role": role, "error": str(exc)}, success=False,
        )
        return HTMLResponse(f'<p class="msg-err">Failed to start onboarding: {exc}</p>')
    database.log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="node_add_started", target=node_name,
        details={"ip": ip, "role": role, "job_id": job_id},
    )
    return HTMLResponse(
        f'<div id="onboarding-progress"'
        f' hx-get="/nodes/job/{job_id}/progress"'
        f' hx-trigger="load"'
        f' hx-swap="outerHTML">'
        f'<p>Starting onboarding...</p>'
        f'</div>'
    )


@app.get("/nodes/job/{job_id}/progress", response_class=HTMLResponse)
async def nodes_job_progress(request: Request, job_id: str) -> HTMLResponse:
    raw = await asyncio.to_thread(get_onboarding_job, job_id)
    job = _normalize_job(raw)
    if job is None:
        return HTMLResponse(f'<p class="msg-err">Job {job_id} not found.</p>')
    return templates.TemplateResponse(
        request=request,
        name="nodes_progress.html",
        context={"job": job},
    )


# ── wireguard API (internal — called by Ansible during onboarding) ─────────────

@app.get("/api/wg/pubkey")
async def wg_pubkey() -> dict:
    """Return this node's WireGuard public key and VPN IP."""
    try:
        pub = WG_PUB_KEY.read_text().strip()
    except OSError:
        pub = ""
    wg_ip = _load_config().get("wg_ip", "")
    return {"public_key": pub, "wg_ip": wg_ip}


@app.post("/api/wg/peer")
async def wg_add_peer(body: WgPeerRequest) -> dict:
    """Add a new WireGuard peer. Appends to wg0.conf and reloads the interface."""
    peer_block = (
        f"\n[Peer]\n"
        f"# {body.node_name}\n"
        f"PublicKey = {body.wg_public_key}\n"
        f"AllowedIPs = {body.wg_ip}/32\n"
        f"Endpoint = {body.node_ip}:{WG_PORT}\n"
        f"PersistentKeepalive = 25\n"
    )

    def _apply() -> None:
        # Remove any stale peers that already claim this node's AllowedIP.
        # Multiple failed onboarding attempts each add a new peer (new key
        # each time) leaving orphaned entries that confuse WireGuard routing.
        dump = subprocess.run(
            ["sudo", "/usr/bin/wg", "show", "wg0", "dump"],
            capture_output=True, text=True, check=False,
        )
        if dump.returncode == 0:
            for line in dump.stdout.splitlines()[1:]:   # skip interface line
                parts = line.split("\t")
                if len(parts) < 4:
                    continue
                old_key, _, _, allowed_ips = parts[0], parts[1], parts[2], parts[3]
                if old_key == body.wg_public_key:
                    continue
                if f"{body.wg_ip}/32" in allowed_ips:
                    subprocess.run(
                        ["sudo", "/usr/bin/wg", "set", "wg0", "peer", old_key, "remove"],
                        check=False, capture_output=True,
                    )
                    logger.info(f"wg_add_peer: removed stale peer {old_key[:20]}… (had {body.wg_ip}/32)")

        # Restore permissions before opening — wg-quick save resets to root:root 600
        def _restore_wg_perms(label: str) -> None:
            r1 = subprocess.run(
                ["sudo", "/bin/chown", "root:unvara", "/etc/wireguard/wg0.conf"],
                check=False, capture_output=True,
            )
            r2 = subprocess.run(
                ["sudo", "/bin/chmod", "660", "/etc/wireguard/wg0.conf"],
                check=False, capture_output=True,
            )
            if r1.returncode != 0 or r2.returncode != 0:
                logger.error(
                    f"wg_add_peer: sudo permission restore failed [{label}] — "
                    f"chown rc={r1.returncode} stderr={r1.stderr.decode().strip()!r} | "
                    f"chmod rc={r2.returncode} stderr={r2.stderr.decode().strip()!r}"
                )

        _restore_wg_perms("pre-open")

        with WG_CONF.open("a") as fh:
            fh.write(peer_block)
        subprocess.run([
            "sudo", "/usr/bin/wg", "set", "wg0",
            "peer", body.wg_public_key,
            "allowed-ips", f"{body.wg_ip}/32",
            "endpoint", f"{body.node_ip}:{WG_PORT}",
            "persistent-keepalive", "25",
        ], check=True, capture_output=True)
        # No wg-quick save — it unconditionally resets wg0.conf to root:root 600.
        # wg set keeps the live interface in sync; wg0.conf is already updated above.

    try:
        await asyncio.to_thread(_apply)
    except Exception as exc:
        logger.error(f"wg_add_peer: failed to apply peer {body.node_name}: {exc}")
        return {"status": "error", "detail": str(exc)}

    try:
        database.save_wg_key(body.node_name, body.wg_public_key)
    except Exception as exc:
        logger.warning(f"wg_add_peer: DB save_wg_key failed: {exc}")

    if _load_config().get("leader", False):
        asyncio.create_task(
            _broadcast_wg_peer_to_standbys(
                body.node_name, body.node_ip, body.wg_ip, body.wg_public_key
            )
        )

    logger.info(f"wg_add_peer: peer {body.node_name} ({body.wg_ip}) added")
    return {"status": "ok", "wg_ip": body.wg_ip}


@app.delete("/api/wg/peer/{node_name}")
async def wg_remove_peer(node_name: str) -> dict:
    """Remove a WireGuard peer by node name. Used by rollback to clean up
    stale peers from failed onboarding attempts."""
    pubkey: str | None = None
    try:
        node = database.get_node_by_name(node_name)
        pubkey = (node or {}).get("wg_public_key") or None
    except Exception as exc:
        logger.warning(f"wg_remove_peer: DB lookup failed: {exc}")

    def _remove() -> None:
        if pubkey:
            subprocess.run(
                ["sudo", "/usr/bin/wg", "set", "wg0", "peer", pubkey, "remove"],
                check=False, capture_output=True,
            )
            logger.info(f"wg_remove_peer: removed live peer {pubkey[:20]}… for {node_name}")

        # Remove peer block from wg0.conf directly — no wg-quick save (it resets to root:root 600)
        r1 = subprocess.run(
            ["sudo", "/bin/chown", "root:unvara", "/etc/wireguard/wg0.conf"],
            check=False, capture_output=True,
        )
        r2 = subprocess.run(
            ["sudo", "/bin/chmod", "660", "/etc/wireguard/wg0.conf"],
            check=False, capture_output=True,
        )
        if r1.returncode != 0 or r2.returncode != 0:
            logger.error(
                f"wg_remove_peer: sudo permission restore failed — "
                f"chown rc={r1.returncode} stderr={r1.stderr.decode().strip()!r} | "
                f"chmod rc={r2.returncode} stderr={r2.stderr.decode().strip()!r}"
            )
        if pubkey and WG_CONF.exists():
            try:
                import re as _re
                content = WG_CONF.read_text()
                # Split on \n[Peer] boundaries; drop the section containing this pubkey
                parts = _re.split(r'(?=\n\[Peer\])', content)
                new_content = "".join(p for p in parts if pubkey not in p)
                WG_CONF.write_text(new_content)
                logger.info(f"wg_remove_peer: removed peer block for {node_name} from wg0.conf")
            except Exception as exc:
                logger.error(f"wg_remove_peer: failed to update wg0.conf: {exc}")

    try:
        await asyncio.to_thread(_remove)
    except Exception as exc:
        logger.warning(f"wg_remove_peer: WG remove failed: {exc}")

    try:
        database.delete_node(node_name)
    except Exception as exc:
        logger.warning(f"wg_remove_peer: DB delete failed: {exc}")

    logger.info(f"wg_remove_peer: {node_name} deregistered")
    return {"status": "ok"}


@app.get("/api/wg/peers")
async def wg_peers() -> list[dict]:
    """Return all known WireGuard peers from the database."""
    try:
        return database.get_wg_peers()
    except Exception as exc:
        logger.warning(f"wg_peers: DB unavailable: {exc}")
        return []


# ── cluster leader ─────────────────────────────────────────────────────────────

@app.get("/api/cluster/leader")
async def cluster_leader() -> JSONResponse:
    """Return the preferred leader's identity from the database.

    Read-only — no promotion logic. Returns 404 if no leader is recorded yet
    (e.g. fresh install before first restart after 0.4.7 deploy).
    """
    try:
        leader = database.get_leader()
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)
    if leader is None:
        return JSONResponse({"error": "no leader recorded"}, status_code=404)
    return JSONResponse({
        "name":    leader["name"],
        "wg_ip":   leader.get("wg_ip", ""),
        "status":  leader.get("status", "unknown"),
    })


@app.get("/api/cluster/conflicts-status/banner", response_class=HTMLResponse)
async def cluster_conflicts_status_banner(request: Request) -> HTMLResponse:
    """HTMX endpoint — amber banner when any cluster conflict is unresolved."""
    try:
        count = database.count_unresolved_conflicts()
    except Exception:
        return HTMLResponse("")
    if count == 0:
        return HTMLResponse("")
    noun = "conflict" if count == 1 else "conflicts"
    return HTMLResponse(
        f'<div class="cluster-alert">'
        f'<span class="cluster-alert-icon">&#9888;</span>'
        f'<strong>{count}</strong> unresolved cluster {noun} &mdash; '
        f'<a href="/cluster/conflicts" style="color:inherit; text-decoration:underline;">review</a>'
        f'</div>'
    )


@app.get("/api/cluster/leader-status/banner", response_class=HTMLResponse)
async def cluster_leader_status_banner(request: Request) -> HTMLResponse:
    """HTMX endpoint — returns the leader-unreachable banner HTML or empty string.

    Called by base.html every 30 s. Returns content only on standbys when the
    leader watchdog has recorded at least one failure; empty otherwise so the
    placeholder div collapses.
    """
    cfg = _load_config()
    if cfg.get("leader", False) or _leader_fail_count == 0:
        return HTMLResponse("")

    try:
        leader = database.get_leader()
        leader_name = leader["name"] if leader else "leader"
    except Exception:
        leader_name = "leader"

    since = (
        _leader_down_since.strftime("%H:%M UTC")
        if _leader_down_since else "recently"
    )
    return HTMLResponse(
        f'<div class="cluster-alert">'
        f'<span class="cluster-alert-icon">&#9888;</span>'
        f'<strong>{escape(leader_name)}</strong> is unreachable since {since}'
        f' &mdash; you are viewing replicated state.'
        f'</div>'
    )


# ── cluster state sync ─────────────────────────────────────────────────────────

def _recompute_local_state_hash() -> str:
    """Build hash inputs from the current DB contents, matching the payload shape."""
    nodes_local = [
        {k: _serialise_dt(v) for k, v in n.items()
         if k not in ("registered_at", "last_seen")}
        for n in database.get_nodes()
    ]
    users_local = [
        {k: _serialise_dt(v) for k, v in u.items()}
        for u in database.list_users_for_sync()
    ]
    ssh_keys_local = [
        {col: _serialise_dt(val) for col, val in key.items()
         if col not in ("id", "added_at", "last_used_at")}
        for key in database.list_ssh_keys(active_only=False)
    ]
    return _compute_state_hash(nodes_local, users_local, ssh_keys_local)


@app.post("/api/cluster/sync")
async def cluster_sync(request: Request) -> JSONResponse:
    """Receive full cluster state from the leader and apply it locally.

    Called on-change and every 5 min by the leader's _cluster_sync_loop.

    Conflict detection (0.4.11): before applying, compare the incoming
    (state_version, state_hash) against the local values. If the local state
    has drifted from what the leader last pushed, reject with HTTP 409 and
    return the local (version, hash) so the leader can record the conflict.
    The operator must explicitly resolve before sync resumes.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    nodes    = body.get("nodes", [])
    users    = body.get("users", [])
    ssh_keys = body.get("ssh_keys", [])
    version  = int(body.get("state_version", 0))
    incoming_hash = str(body.get("state_hash", "") or "")
    force    = bool(body.get("force", False))

    sender = request.headers.get(hmac_auth.NODE_HEADER) or "leader"

    # Drift / divergence check — only when the leader is not forcing an overwrite.
    if not force:
        try:
            local_version = database.get_state_version()
            stored_hash   = database.get_state_hash()
            current_hash  = _recompute_local_state_hash()
        except Exception as exc:
            logger.warning(f"cluster_sync: conflict pre-check failed: {exc}")
            local_version, stored_hash, current_hash = 0, None, ""

        drift      = stored_hash is not None and current_hash != stored_hash
        standby_ahead = version < local_version
        same_version_divergent = (
            version == local_version
            and incoming_hash
            and stored_hash is not None
            and incoming_hash != stored_hash
        )

        if drift or standby_ahead or same_version_divergent:
            try:
                database.record_conflict(
                    sender, version, incoming_hash,
                    local_version, current_hash,
                )
            except Exception as exc:
                logger.warning(f"cluster_sync: record_conflict failed: {exc}")
            entry = _log_audit(
                actor="system", actor_ip=None,
                action="cluster_conflict_detected",
                target=sender,
                details={
                    "leader_version": version,
                    "leader_hash":    incoming_hash,
                    "peer_version":   local_version,
                    "peer_hash":      current_hash,
                    "reason": ("drift" if drift else
                               "standby_ahead" if standby_ahead else
                               "same_version_divergent"),
                },
                success=False,
            )
            asyncio.create_task(_push_audit_to_peers(entry))
            logger.warning(
                f"[CONFLICT] rejecting sync from {sender}: "
                f"incoming v{version} hash={incoming_hash[:12]}… "
                f"local v{local_version} hash={current_hash[:12]}…"
            )
            return JSONResponse(
                {
                    "error":         "state divergence",
                    "state_version": local_version,
                    "state_hash":    current_hash,
                },
                status_code=409,
            )

    try:
        database.upsert_nodes_from_sync(nodes)
    except Exception as exc:
        logger.warning(f"cluster_sync: upsert_nodes failed: {exc}")
        return JSONResponse({"error": "nodes upsert failed"}, status_code=500)

    try:
        database.upsert_users_from_sync(users)
    except Exception as exc:
        logger.warning(f"cluster_sync: upsert_users failed: {exc}")
        return JSONResponse({"error": "users upsert failed"}, status_code=500)

    if ssh_keys:
        try:
            database.upsert_ssh_keys_from_sync(ssh_keys)
            _write_authorized_keys()
        except Exception as exc:
            logger.warning(f"cluster_sync: upsert_ssh_keys failed: {exc}")

    try:
        database.set_state_version(version)
    except Exception as exc:
        logger.warning(f"cluster_sync: set_state_version failed: {exc}")

    try:
        database.set_state_hash(_recompute_local_state_hash())
    except Exception as exc:
        logger.warning(f"cluster_sync: set_state_hash failed: {exc}")

    if force:
        try:
            resolved = database.resolve_conflicts_for(
                sender, resolution="keep_leader_forced", resolved_by=sender,
            )
            if resolved:
                logger.info(
                    f"cluster_sync: cleared {resolved} local conflicts after forced apply from {sender}"
                )
        except Exception as exc:
            logger.warning(f"cluster_sync: resolve_conflicts_for failed: {exc}")

    logger.info(
        f"cluster_sync: applied state v{version} "
        f"({len(nodes)} nodes, {len(users)} users, {len(ssh_keys)} ssh_keys)"
        + (" [forced]" if force else "")
    )
    return JSONResponse({"ok": True, "state_version": version})


# ── cluster secrets sync ───────────────────────────────────────────────────────

@app.post("/api/cluster/secrets/sync")
async def cluster_secrets_sync(request: Request) -> JSONResponse:
    """Receive an updated peer_secrets map from the leader.

    Called by BaseHub 1 when a node is added or removed. The HMAC middleware
    enforces that the caller can be authenticated against the existing peer
    map before this handler ever runs (warn-only until 0.4.4.1).
    """
    try:
        new_map = await request.json()
    except Exception:
        return JSONResponse({"error": "bad json"}, status_code=400)

    if not isinstance(new_map, dict):
        return JSONResponse({"error": "expected object"}, status_code=400)

    hmac_auth.save_peer_secrets(new_map)

    my_name = _load_config().get("node_name", "")
    if my_name and my_name in new_map:
        hmac_auth.save_my_secret(new_map[my_name])

    logger.info(f"[HMAC] Peer secrets updated from leader ({len(new_map)} nodes)")
    return JSONResponse({"status": "ok", "count": len(new_map)})


# ── SSH key sync (inter-node) ──────────────────────────────────────────────────

class SshKeySyncRequest(BaseModel):
    keys: list[dict]


@app.post("/api/ssh-keys/sync")
async def ssh_keys_sync(body: SshKeySyncRequest) -> JSONResponse:
    """Receive the full SSH key list from the leader and apply it locally.

    Called by BaseHub 1 after any key add/deactivate/reactivate/delete.
    Also called on reconnect to catch up keys that were changed while offline.
    """
    try:
        database.upsert_ssh_keys_from_sync(body.keys)
        await asyncio.to_thread(_write_authorized_keys)
        logger.info(f"SSH key sync applied: {len(body.keys)} keys")
    except Exception as exc:
        logger.error(f"SSH key sync failed: {exc}")
        return JSONResponse({"error": str(exc)}, status_code=500)
    return JSONResponse({"status": "ok", "count": len(body.keys)})


# ── audit sync (inter-node) ────────────────────────────────────────────────────

@app.post("/api/audit/sync")
async def audit_sync(request: Request) -> JSONResponse:
    """Receive an audit entry from another node and store it locally.

    The entry is inserted with its original timestamp and source_node so the
    audit log on every BaseHub shows the full cluster activity picture.
    """
    try:
        entry = await request.json()
    except Exception:
        return JSONResponse({"error": "bad json"}, status_code=400)

    try:
        # Prefer the HMAC-verified sender header over the payload field — a
        # compromised peer cannot forge the header after signature verification.
        hmac_sender = request.headers.get(hmac_auth.NODE_HEADER)
        database.log_audit_external(
            timestamp=entry.get("timestamp", datetime.now(timezone.utc).isoformat()),
            actor=entry.get("actor", "system"),
            actor_ip=entry.get("actor_ip"),
            action=entry.get("action", "unknown"),
            target=entry.get("target"),
            details=entry.get("details"),
            success=entry.get("success", True),
            source_node=hmac_sender or entry.get("source_node"),
        )
    except Exception as exc:
        logger.warning(f"audit_sync: insert failed: {exc}")
        return JSONResponse({"error": str(exc)}, status_code=500)
    return JSONResponse({"status": "ok"})


# ── login / logout ─────────────────────────────────────────────────────────────

def _standby_login_response(request: Request) -> HTMLResponse | None:
    """Return a standby page if this node is not the leader and the leader is reachable.

    Returns None when login should proceed normally (leader node, or leader confirmed down).
    """
    cfg = _load_config()
    if cfg.get("leader", False):
        return None
    if _leader_fail_count >= _WATCHDOG_FAIL_THRESHOLD:
        return None
    try:
        leader = database.get_leader()
    except Exception:
        leader = None
    leader_name = leader["name"] if leader else "the leader"
    leader_url = (
        f"http://{leader['ip']}:{BASEHUB_PORT}/login" if leader and leader.get("ip") else None
    )
    return templates.TemplateResponse(
        request=request,
        name="standby_login.html",
        context={
            "node_name": cfg.get("node_name", "this node"),
            "leader_name": leader_name,
            "leader_url": leader_url,
        },
        status_code=503,
    )


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request) -> HTMLResponse:
    if _get_session(request) is not None:
        return RedirectResponse(url="/", status_code=302)
    standby = _standby_login_response(request)
    if standby is not None:
        return standby
    try:
        first_run = database.count_users() == 0
    except Exception:
        first_run = False
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"first_run": first_run},
    )


@app.post("/login", response_class=HTMLResponse)
async def login_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(default=""),
) -> HTMLResponse:
    standby = _standby_login_response(request)
    if standby is not None:
        return standby

    def _render_login(error: str, first_run: bool, status_code: int = 400) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"first_run": first_run, "error": error},
            status_code=status_code,
        )

    try:
        no_users = database.count_users() == 0
    except Exception as exc:
        logger.error(f"login_post: DB unavailable: {exc}")
        return _render_login("Database unavailable. Try again shortly.", False, 503)

    if no_users:
        # First-run: create the admin account
        if len(username) < 3 or len(username) > 32:
            return _render_login("Username must be 3–32 characters.", True)
        if len(password) < 8:
            return _render_login("Password must be at least 8 characters.", True)
        if password != confirm_password:
            return _render_login("Passwords do not match.", True)
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        try:
            database.create_user(username, password_hash, "admin")
            database.update_last_login(username)
        except Exception as exc:
            logger.error(f"login_post: failed to create admin user: {exc}")
            return _render_login("Failed to create account. Check the database.", True, 500)
        logger.info(f"login_post: admin account created for {username!r}")
        database.log_audit(
            actor=username, actor_ip=_request_ip(request),
            action="admin_created", target=username, details={"role": "admin"},
        )
        asyncio.create_task(_push_cluster_state_to_peers())
        response = RedirectResponse(url="/", status_code=303)
        _set_session_cookie(response, username, "admin")
        return response

    # Normal login
    user: dict | None = None
    try:
        user = database.get_user_by_username(username)
    except Exception as exc:
        logger.error(f"login_post: DB error fetching user: {exc}")

    if user is None or not bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
        database.log_audit(
            actor=username, actor_ip=_request_ip(request),
            action="login_failed", target=username, success=False,
        )
        return _render_login("Invalid username or password.", False, 401)

    try:
        database.update_last_login(username)
    except Exception:
        pass

    logger.info(f"login_post: user {username!r} authenticated")
    database.log_audit(
        actor=username, actor_ip=_request_ip(request),
        action="login", target=username, details={"role": user["role"]},
    )
    response = RedirectResponse(url="/", status_code=303)
    _set_session_cookie(response, username, user["role"])
    return response


@app.post("/logout")
async def logout(request: Request) -> RedirectResponse:
    session = _get_session(request)
    actor = session.get("u", "unknown") if session else "unknown"
    database.log_audit(actor=actor, actor_ip=_request_ip(request), action="logout")
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(_SESSION_COOKIE)
    return response


_JOB_ID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@app.get("/nodes/job/{job_id}/log", response_class=HTMLResponse)
async def nodes_job_log(job_id: str) -> HTMLResponse:
    if not _JOB_ID_PATTERN.match(job_id):
        return HTMLResponse('<pre class="job-log">Invalid job ID.</pre>', status_code=400)
    log_path = Path(f"/opt/unvara/logs/onboard-{job_id}.log")
    if not log_path.exists():
        return HTMLResponse('<pre class="job-log">Log file not found.</pre>', status_code=404)
    content = log_path.read_text(errors="replace")
    return HTMLResponse(f'<pre class="job-log">{escape(content)}</pre>')


_PER_PAGE = 50


_KNOWN_AUDIT_ACTIONS = [
    "admin_created", "login", "login_failed", "logout",
    "ssh_key_set", "ssh_key_added", "ssh_key_deactivated", "ssh_key_reactivated", "ssh_key_deleted",
    "node_add_started", "node_added", "node_add_failed", "node_add_preflight_failed", "node_removed",
    "hmac_secret_generated", "hmac_secret_rotated", "hmac_violation",
    "emergency_access_opened", "emergency_access_closed", "emergency_access_leader_recovered",
]


@app.get("/audit", response_class=HTMLResponse)
async def audit_page(
    request: Request,
    page: int = 1,
    actor: str = "",
    action: str = "",
    since: str = "",
) -> HTMLResponse:
    session = request.state.session_user
    if session.get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)

    page = max(1, page)
    offset = (page - 1) * _PER_PAGE

    try:
        rows, total = database.get_audit_log(
            limit=_PER_PAGE,
            offset=offset,
            actor=actor or None,
            action=action or None,
            since=since or None,
        )
    except Exception as exc:
        logger.error(f"audit_page: DB error: {exc}")
        rows, total = [], 0

    # Normalise rows for the template
    for row in rows:
        ts = row.get("timestamp")
        row["timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S") if ts else "—"
        row["details"] = json.dumps(row["details"], indent=2) if row.get("details") else ""

    # Build query strings for pagination, preserving active filters
    def _qs(p: int) -> str:
        parts = [f"page={p}"]
        if actor:
            parts.append(f"actor={actor}")
        if action:
            parts.append(f"action={action}")
        if since:
            parts.append(f"since={since}")
        return "&".join(parts)

    return templates.TemplateResponse(
        request=request,
        name="audit.html",
        context={
            "active":        "audit",
            "rows":          rows,
            "total":         total,
            "offset":        offset,
            "per_page":      _PER_PAGE,
            "prev_qs":       _qs(max(1, page - 1)),
            "next_qs":       _qs(page + 1),
            "filters":       {"actor": actor, "action": action, "since": since},
            "known_actions": _KNOWN_AUDIT_ACTIONS,
        },
    )


# ── cluster conflicts ──────────────────────────────────────────────────────────

@app.get("/cluster/conflicts", response_class=HTMLResponse)
async def cluster_conflicts_page(request: Request) -> HTMLResponse:
    """Admin page listing unresolved cluster conflicts.

    Resolve action is only available on the leader — overwriting a standby
    is a leader operation. Non-leader shows the conflicts for visibility but
    instructs the operator to resolve on the leader.
    """
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)
    try:
        conflicts = database.list_unresolved_conflicts()
    except Exception as exc:
        logger.error(f"cluster_conflicts_page: DB error: {exc}")
        conflicts = []
    for c in conflicts:
        ts = c.get("detected_at")
        c["detected_at_fmt"] = (
            ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "—"
        )
        c["leader_hash_short"] = (c.get("leader_hash") or "")[:12]
        c["peer_hash_short"]   = (c.get("peer_hash")   or "")[:12]
    cfg = _load_config()
    return templates.TemplateResponse(
        request=request,
        name="conflicts.html",
        context={
            "active":    "conflicts",
            "conflicts": conflicts,
            "is_leader": bool(cfg.get("leader", False)),
        },
    )


@app.post("/cluster/conflicts/{peer_name}/resolve", response_class=HTMLResponse)
async def cluster_conflicts_resolve(
    request: Request,
    peer_name: str,
) -> HTMLResponse:
    """Resolve a conflict by keeping the leader state — force-push to the peer."""
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    cfg = _load_config()
    if not cfg.get("leader", False):
        return HTMLResponse(
            '<p class="msg-err">Conflicts can only be resolved on the leader.</p>',
            status_code=400,
        )

    actor = request.state.session_user.get("u", "unknown")
    try:
        database.resolve_conflicts_for(
            peer_name, resolution="keep_leader", resolved_by=actor,
        )
    except Exception as exc:
        logger.error(f"resolve_conflicts_for({peer_name}): {exc}")
        return HTMLResponse(
            '<p class="msg-err">Failed to mark conflict resolved.</p>',
            status_code=500,
        )

    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="cluster_conflict_resolved",
        target=peer_name,
        details={"resolution": "keep_leader"},
    )
    asyncio.create_task(_push_audit_to_peers(entry))
    asyncio.create_task(_push_cluster_state_to_peers(force_peer=peer_name))

    return RedirectResponse(url="/cluster/conflicts", status_code=303)


# ── settings / ssh keys ────────────────────────────────────────────────────────

@app.get("/settings/ssh-keys", response_class=HTMLResponse)
async def settings_ssh_keys(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)
    try:
        keys = database.list_ssh_keys(active_only=False)
    except Exception as exc:
        logger.error(f"settings_ssh_keys: DB error: {exc}")
        keys = []
    for k in keys:
        ts = k.get("added_at")
        k["added_at_fmt"] = ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "—"
    return templates.TemplateResponse(
        request=request,
        name="ssh_keys.html",
        context={"active": "settings", "keys": keys},
    )


@app.post("/settings/ssh-keys/add", response_class=HTMLResponse)
async def settings_ssh_keys_add(
    request: Request,
    name: str = Form(...),
    public_key: str = Form(...),
) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)
    label = name.strip()
    k = public_key.strip()
    if not label:
        return HTMLResponse('<p class="msg-err">Key name is required.</p>')
    if not k:
        return HTMLResponse('<p class="msg-err">Please paste your SSH public key.</p>')
    if not _SSH_KEY_PATTERN.match(k):
        return HTMLResponse(
            '<p class="msg-err">Invalid key format. '
            'Key must start with ssh-ed25519, ssh-rsa, or ecdsa-. '
            'Make sure you copied the PUBLIC key (.pub file).</p>'
        )
    actor = request.state.session_user.get("u", "unknown")
    try:
        record = database.add_ssh_key(name=label, public_key=k, added_by=actor)
    except Exception as exc:
        err = str(exc).lower()
        if "unique" in err or "duplicate" in err:
            return HTMLResponse('<p class="msg-err">This key is already registered.</p>')
        return HTMLResponse(f'<p class="msg-err">Failed to save key: {escape(str(exc))}</p>')
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="ssh_key_added", target=label,
        details={"key_type": record["key_type"], "fingerprint": record["fingerprint"]},
    )
    await asyncio.to_thread(_write_authorized_keys)
    asyncio.create_task(_push_ssh_keys_to_peers())
    asyncio.create_task(_push_audit_to_peers(entry))
    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/ssh-keys"
    return response


@app.post("/settings/ssh-keys/{key_id}/deactivate", response_class=HTMLResponse)
async def settings_ssh_key_deactivate(request: Request, key_id: int) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)
    try:
        active_count = database.count_active_ssh_keys()
    except Exception as exc:
        return HTMLResponse(f'<p class="msg-err">DB error: {escape(str(exc))}</p>')
    if active_count <= 1:
        return HTMLResponse(
            '<p class="msg-err">Cannot deactivate the last active key. '
            'Add a replacement key first.</p>'
        )
    try:
        key = database.get_ssh_key(key_id)
    except Exception:
        key = None
    if key is None:
        return HTMLResponse('<p class="msg-err">Key not found.</p>', status_code=404)
    database.deactivate_ssh_key(key_id)
    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="ssh_key_deactivated", target=key["name"],
        details={"key_id": key_id, "fingerprint": key["fingerprint"]},
    )
    await asyncio.to_thread(_write_authorized_keys)
    asyncio.create_task(_push_ssh_keys_to_peers())
    asyncio.create_task(_push_audit_to_peers(entry))
    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/ssh-keys"
    return response


@app.post("/settings/ssh-keys/{key_id}/reactivate", response_class=HTMLResponse)
async def settings_ssh_key_reactivate(request: Request, key_id: int) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)
    try:
        key = database.get_ssh_key(key_id)
    except Exception:
        key = None
    if key is None:
        return HTMLResponse('<p class="msg-err">Key not found.</p>', status_code=404)
    database.reactivate_ssh_key(key_id)
    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="ssh_key_reactivated", target=key["name"],
        details={"key_id": key_id, "fingerprint": key["fingerprint"]},
    )
    await asyncio.to_thread(_write_authorized_keys)
    asyncio.create_task(_push_ssh_keys_to_peers())
    asyncio.create_task(_push_audit_to_peers(entry))
    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/ssh-keys"
    return response


@app.post("/settings/ssh-keys/{key_id}/delete", response_class=HTMLResponse)
async def settings_ssh_key_delete(request: Request, key_id: int) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)
    try:
        key = database.get_ssh_key(key_id)
    except Exception:
        key = None
    if key is None:
        return HTMLResponse('<p class="msg-err">Key not found.</p>', status_code=404)
    if key["is_active"]:
        return HTMLResponse(
            '<p class="msg-err">Cannot delete an active key. Deactivate it first.</p>'
        )
    database.delete_ssh_key(key_id)
    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="ssh_key_deleted", target=key["name"],
        details={"key_id": key_id, "fingerprint": key["fingerprint"], "key_type": key["key_type"]},
    )
    await asyncio.to_thread(_write_authorized_keys)
    asyncio.create_task(_push_ssh_keys_to_peers())
    asyncio.create_task(_push_audit_to_peers(entry))
    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/ssh-keys"
    return response


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    logger.info(f"Starting BaseHub server on {HOST}:{PORT}")
    uvicorn.run(app, host=HOST, port=PORT)
