"""SSH key management UI under /settings/ssh-keys."""

import asyncio
import logging
from html import escape

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from core import database
from config import _SSH_KEY_PATTERN
from hmac_mw import _request_ip
from inter_node import (
    _log_audit,
    _push_audit_to_peers,
    _push_ssh_keys_to_peers,
    _write_authorized_keys,
)
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/settings/ssh-keys", response_class=HTMLResponse)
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


@router.post("/settings/ssh-keys/add", response_class=HTMLResponse)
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


@router.post("/settings/ssh-keys/{key_id}/deactivate", response_class=HTMLResponse)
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


@router.post("/settings/ssh-keys/{key_id}/reactivate", response_class=HTMLResponse)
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


@router.post("/settings/ssh-keys/{key_id}/delete", response_class=HTMLResponse)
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
