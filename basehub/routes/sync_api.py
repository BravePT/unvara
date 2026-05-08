"""Inter-node sync receivers — SSH keys + audit entries."""

import asyncio
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from core import database, hmac_auth
from hmac_mw import _require_leader_peer
from inter_node import _write_authorized_keys
from models import SshKeySyncRequest


logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/api/ssh-keys/sync")
async def ssh_keys_sync(body: SshKeySyncRequest, request: Request) -> JSONResponse:
    """Receive the full SSH key list from the leader and apply it locally.

    Called by BaseHub 1 after any key add/deactivate/reactivate/delete.
    Also called on reconnect to catch up keys that were changed while offline.
    """
    if (resp := _require_leader_peer(request)):
        return resp
    try:
        database.upsert_ssh_keys_from_sync(body.keys)
        await asyncio.to_thread(_write_authorized_keys)
        logger.info(f"SSH key sync applied: {len(body.keys)} keys")
    except Exception as exc:
        logger.error(f"SSH key sync failed: {exc}")
        return JSONResponse({"error": str(exc)}, status_code=500)
    return JSONResponse({"status": "ok", "count": len(body.keys)})


@router.post("/api/audit/sync")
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
