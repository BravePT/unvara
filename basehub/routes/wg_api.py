"""WireGuard internal API — pubkey, peer add/remove, peer list."""

import asyncio
import logging
import re
import subprocess

from fastapi import APIRouter, Request
from hmac_mw import _require_leader_peer

from core import database
from config import WG_CONF, WG_PORT, WG_PUB_KEY, _load_config
from models import WgPeerRequest
from wg_mesh import _broadcast_wg_peer_to_standbys


logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/api/wg/pubkey")
async def wg_pubkey() -> dict:
    """Return this node's WireGuard public key and VPN IP."""
    try:
        pub = WG_PUB_KEY.read_text().strip()
    except OSError:
        pub = ""
    wg_ip = _load_config().get("wg_ip", "")
    return {"public_key": pub, "wg_ip": wg_ip}


@router.post("/api/wg/peer")
async def wg_add_peer(request: Request, body: WgPeerRequest) -> dict:
    """Add a new WireGuard peer. Appends to wg0.conf and reloads the interface."""
    if (err := _require_leader_peer(request)):
        return err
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


@router.delete("/api/wg/peer/{node_name}")
async def wg_remove_peer(request: Request, node_name: str) -> dict:
    """Remove a WireGuard peer by node name. Used by rollback to clean up
    stale peers from failed onboarding attempts."""
    if (err := _require_leader_peer(request)):
        return err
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
                content = WG_CONF.read_text()
                # Split on \n[Peer] boundaries; drop the section containing this pubkey
                parts = re.split(r'(?=\n\[Peer\])', content)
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


@router.get("/api/wg/peers")
async def wg_peers() -> list[dict]:
    """Return all known WireGuard peers from the database."""
    try:
        return database.get_wg_peers()
    except Exception as exc:
        logger.warning(f"wg_peers: DB unavailable: {exc}")
        return []
