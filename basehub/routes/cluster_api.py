"""Cluster leader info, leader-down banner, state sync receiver, secrets sync receiver."""

import logging
from html import escape

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

import watchdog
from core import database, hmac_auth
from config import _load_config, _save_config
from inter_node import _write_authorized_keys, _ANSIBLE_PUB_PATH
from hmac_mw import _require_leader_peer


logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/api/cluster/leader")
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


@router.get("/api/cluster/leader-status/banner", response_class=HTMLResponse)
async def cluster_leader_status_banner(request: Request) -> HTMLResponse:
    """HTMX endpoint — returns the leader-unreachable banner HTML or empty string.

    Called by base.html every 30 s. Returns content only on standbys when the
    leader watchdog has recorded at least one failure; empty otherwise so the
    placeholder div collapses.
    """
    cfg = _load_config()
    if cfg.get("leader", False) or watchdog._leader_fail_count == 0:
        return HTMLResponse("")

    try:
        leader = database.get_leader()
        leader_name = leader["name"] if leader else "leader"
    except Exception:
        leader_name = "leader"

    since = (
        watchdog._leader_down_since.strftime("%H:%M UTC")
        if watchdog._leader_down_since else "recently"
    )
    return HTMLResponse(
        f'<div class="cluster-alert">'
        f'<span class="cluster-alert-icon">&#9888;</span>'
        f'<strong>{escape(leader_name)}</strong> is unreachable since {since}'
        f' &mdash; you are viewing replicated state.'
        f'</div>'
    )


@router.post("/api/cluster/sync")
async def cluster_sync(request: Request) -> JSONResponse:
    """Receive full cluster state from the leader and apply it locally.

    Called on-change and every 5 min by the leader's _cluster_sync_loop.
    """
    if (err := _require_leader_peer(request)):
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    nodes    = body.get("nodes", [])
    users    = body.get("users", [])
    ssh_keys = body.get("ssh_keys", [])
    version  = int(body.get("state_version", 0))
    incoming_hash = str(body.get("state_hash", "") or "")

    try:
        database.upsert_nodes_from_sync(nodes)
    except Exception as exc:
        logger.warning(f"cluster_sync: upsert_nodes failed: {exc}")
        return JSONResponse({"error": "nodes upsert failed"}, status_code=500)

    # Keep config.json role in sync with what the leader just pushed.
    # Needed so update.sh and register_local_node() never see a stale role.
    local_name = _load_config().get("node_name", "")
    for n in nodes:
        if n.get("name") == local_name and n.get("role"):
            if n["role"] != _load_config().get("role", ""):
                _save_config({"role": n["role"]})
                logger.info(f"cluster_sync: updated config.json role → {n['role']!r}")
            break

    try:
        database.upsert_users_from_sync(users)
    except Exception as exc:
        logger.warning(f"cluster_sync: upsert_users failed: {exc}")
        return JSONResponse({"error": "users upsert failed"}, status_code=500)

    ansible_pub_key = str(body.get("ansible_pub_key", "") or "").strip()
    if ansible_pub_key:
        try:
            _ANSIBLE_PUB_PATH.write_text(ansible_pub_key + "\n")
            _ANSIBLE_PUB_PATH.chmod(0o600)
        except Exception as exc:
            logger.warning(f"cluster_sync: write ansible_pub_key failed: {exc}")

    if ssh_keys:
        try:
            database.upsert_ssh_keys_from_sync(ssh_keys)
            _write_authorized_keys()
        except Exception as exc:
            logger.warning(f"cluster_sync: upsert_ssh_keys failed: {exc}")
    elif ansible_pub_key:
        _write_authorized_keys()

    try:
        database.set_state_version(version)
    except Exception as exc:
        logger.warning(f"cluster_sync: set_state_version failed: {exc}")

    try:
        database.set_state_hash(incoming_hash)
    except Exception as exc:
        logger.warning(f"cluster_sync: set_state_hash failed: {exc}")

    logger.info(
        f"cluster_sync: applied state v{version} "
        f"({len(nodes)} nodes, {len(users)} users, {len(ssh_keys)} ssh_keys)"
    )
    return JSONResponse({"ok": True, "state_version": version})


@router.post("/api/cluster/secrets/sync")
async def cluster_secrets_sync(request: Request) -> JSONResponse:
    """Receive an updated peer_secrets map from the leader.

    Called by BaseHub 1 when a node is added or removed. The HMAC middleware
    enforces that the caller can be authenticated against the existing peer
    map before this handler ever runs (warn-only until 0.4.4.1).
    """
    if (err := _require_leader_peer(request)):
        return err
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
