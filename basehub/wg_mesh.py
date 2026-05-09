"""WireGuard mesh reconciliation + peer broadcast."""

import asyncio
import json
import logging
import re
import subprocess

from core import database
from config import BASEHUB_PORT, WG_CONF, WG_PORT, _load_config
from hmac_mw import _sign_request
from inter_node import _get_remote_peers
from node_info import _async_client


logger = logging.getLogger(__name__)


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

    # If the DB contains only the local node, the cluster state push from the
    # leader hasn't arrived yet. All WG peers in the interface (brave, standbys)
    # would appear stale and get removed, killing the tunnel. Skip until the
    # sync arrives and the DB has at least one remote peer.
    try:
        my_wg_ip = _load_config().get("wg_ip", "")
    except Exception:
        my_wg_ip = ""
    if my_wg_ip and all(p.get("wg_ip") == my_wg_ip for p in database.get_wg_peers()):
        logger.debug("wg_cleanup: DB has only local node — skipping stale peer check")
        return

    # If the leader's row in the local DB has no wg_public_key (stale sync
    # state, or fresh install before the leader's key has propagated), the
    # live leader peer in wg0 will not appear in db_keys below and the
    # cleanup will remove it — permanently islanding this standby. Skip
    # rather than risk that. Also explicitly protect the leader's pubkey.
    try:
        leader = database.get_leader()
    except Exception as exc:
        logger.warning(f"wg_cleanup: cannot read leader: {exc} — skipping")
        return
    if not leader or not leader.get("wg_public_key"):
        logger.warning(
            "wg_cleanup: leader has no wg_public_key in DB — skipping to "
            "avoid removing the leader's WG peer"
        )
        return
    db_keys.add(leader["wg_public_key"])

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
