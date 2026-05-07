"""Inter-node communication — push audit/ssh-keys to peers, audit retry queue."""

import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from core import database
from config import BASEHUB_PORT, _AUTH_KEYS_PATH, _load_config
from hmac_mw import _sign_request
from node_info import _async_client


logger = logging.getLogger(__name__)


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


_ANSIBLE_PUB_PATH = Path("/opt/unvara/data/id_unvara.pub")


def _write_authorized_keys() -> None:
    """Write all active SSH keys from the DB to /opt/unvara/data/authorized_keys.

    Called on startup and after every SSH key mutation so the file stays in sync
    with the ssh_keys table. The file is used by both the main sshd (via
    AuthorizedKeysFile) and the emergency sshd on port 65456.

    Also appends id_unvara.pub (the Ansible runbook key) so that runbooks
    launched from the leader can SSH into this node.
    """
    try:
        keys = database.list_ssh_keys(active_only=True)
        lines = [k["public_key"].strip() for k in keys if k.get("public_key")]
        # Always include the Ansible runbook key if it exists locally.
        try:
            if _ANSIBLE_PUB_PATH.exists():
                pub = _ANSIBLE_PUB_PATH.read_text().strip()
                if pub and pub not in lines:
                    lines.append(pub)
        except Exception:
            pass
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
