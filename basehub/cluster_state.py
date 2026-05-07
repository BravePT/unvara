"""Cluster state replication — hash, push to peers, periodic sync loop."""

import asyncio
import hashlib
import json
import logging
from pathlib import Path

from core import database
from config import BASEHUB_PORT, _CLUSTER_SYNC_INTERVAL, _load_config
from hmac_mw import _sign_request
from inter_node import _get_remote_peers, _ANSIBLE_PUB_PATH
from node_info import _async_client


logger = logging.getLogger(__name__)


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


async def _push_cluster_state_to_peers() -> None:
    """Push full cluster state (nodes + users + ssh_keys) to all peers. Leader-only.

    Called on-change (node deleted, user created) and by the periodic sync loop.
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

    ansible_pub_key = ""
    try:
        if _ANSIBLE_PUB_PATH.exists():
            ansible_pub_key = _ANSIBLE_PUB_PATH.read_text().strip()
    except Exception:
        pass

    payload = {
        "state_version":   version,
        "state_hash":      state_hash,
        "nodes":           nodes_payload,
        "users":           users_payload,
        "ssh_keys":        ssh_keys_payload,
        "ansible_pub_key": ansible_pub_key,
    }
    body_bytes = json.dumps(payload).encode()
    sign_headers = _sign_request("POST", "/api/cluster/sync", body_bytes)

    for peer in await _get_remote_peers():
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
                else:
                    logger.warning(
                        f"Cluster sync to {peer['name']} returned {resp.status_code}"
                    )
        except Exception as exc:
            logger.warning(f"Cluster sync to {peer['name']} failed: {exc}")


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
