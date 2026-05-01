"""API key management UI under /settings/api-keys."""

import asyncio
import hashlib
import logging
import secrets

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse

from core import database
from hmac_mw import _request_ip
from inter_node import _log_audit, _push_audit_to_peers
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()


def _generate_key() -> tuple[str, str]:
    """Return (plaintext, sha256_hex). Plaintext is shown once; only hash is stored."""
    raw = "unv_" + secrets.token_urlsafe(48)
    key_hash = hashlib.sha256(raw.encode()).hexdigest()
    return raw, key_hash


@router.get("/settings/api-keys", response_class=HTMLResponse)
async def settings_api_keys(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse("", status_code=302, headers={"location": "/"})
    keys = database.list_api_keys()
    for k in keys:
        for field in ("created_at", "last_used_at"):
            ts = k.get(field)
            k[f"{field}_fmt"] = ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "—"
    return templates.TemplateResponse(
        request=request,
        name="api_keys.html",
        context={"active": "settings", "keys": keys},
    )


@router.post("/settings/api-keys/generate", response_class=HTMLResponse)
async def settings_api_keys_generate(
    request: Request,
    name: str = Form(""),
) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    name = name.strip()
    if not name:
        return HTMLResponse('<p class="msg-err">Key name is required.</p>')
    if len(name) > 64:
        return HTMLResponse('<p class="msg-err">Key name must be 64 characters or fewer.</p>')

    actor = request.state.session_user.get("u", "unknown")
    raw_key, key_hash = _generate_key()

    try:
        database.create_api_key(name=name, key_hash=key_hash, created_by=actor)
    except Exception as exc:
        err = str(exc).lower()
        if "unique" in err or "duplicate" in err:
            return HTMLResponse('<p class="msg-err">A key with this hash already exists. Try again.</p>')
        logger.error(f"settings_api_keys_generate: DB error: {exc}")
        return HTMLResponse('<p class="msg-err">Failed to create API key.</p>')

    entry = _log_audit(actor=actor, actor_ip=_request_ip(request), action="api_key_created", target=name)
    asyncio.create_task(_push_audit_to_peers(entry))
    logger.info(f"settings_api_keys_generate: {actor!r} created key {name!r}")

    return HTMLResponse(f"""
<div style="border:1px solid #3fb950; border-radius:6px; padding:16px; background:#0d1117;">
  <p style="color:#3fb950; font-weight:600; margin:0 0 8px;">Key generated — copy it now</p>
  <p style="color:#8b949e; font-size:12px; margin:0 0 10px;">This key will not be shown again.</p>
  <code style="display:block; background:#161b22; color:#c9d1d9; padding:10px 14px;
               word-break:break-all; border-radius:4px; font-size:13px; margin-bottom:12px;
               user-select:all;">{raw_key}</code>
  <button class="btn-primary" style="font-size:12px;"
          hx-get="/settings/api-keys"
          hx-target="body"
          hx-push-url="true">Done</button>
</div>
""")


@router.post("/settings/api-keys/{key_id}/revoke", response_class=HTMLResponse)
async def settings_api_keys_revoke(request: Request, key_id: int) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    updated = database.deactivate_api_key(key_id)
    if not updated:
        return HTMLResponse('<p class="msg-err">Key not found.</p>', status_code=404)

    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(actor=actor, actor_ip=_request_ip(request), action="api_key_revoked", target=str(key_id))
    asyncio.create_task(_push_audit_to_peers(entry))
    logger.info(f"settings_api_keys_revoke: {actor!r} revoked key id={key_id}")

    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/api-keys"
    return response
