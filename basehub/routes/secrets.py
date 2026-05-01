"""Workload secret management UI under /settings/secrets."""

import asyncio
import logging
import re

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from core import crypto, database
from hmac_mw import _request_ip
from inter_node import _log_audit, _push_audit_to_peers
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


@router.get("/settings/secrets", response_class=HTMLResponse)
async def settings_secrets(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)
    secrets = database.list_workload_secrets()
    for s in secrets:
        for field in ("created_at", "last_used_at"):
            ts = s.get(field)
            s[f"{field}_fmt"] = ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "—"
    return templates.TemplateResponse(
        request=request,
        name="secrets.html",
        context={"active": "secrets", "secrets": secrets},
    )


@router.post("/settings/secrets/add", response_class=HTMLResponse)
async def settings_secrets_add(
    request: Request,
    name:        str = Form(""),
    description: str = Form(""),
    value:       str = Form(""),
) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    name = name.strip().lower()
    description = description.strip()
    value = value.strip()

    if not name:
        return HTMLResponse('<p class="msg-err">Name is required.</p>')
    if not _NAME_RE.match(name):
        return HTMLResponse(
            '<p class="msg-err">Name must be lowercase letters, digits, hyphens, '
            'or underscores. Must start with a letter or digit.</p>'
        )
    if not value:
        return HTMLResponse('<p class="msg-err">Secret value is required.</p>')

    actor = request.state.session_user.get("u", "unknown")

    try:
        ciphertext = crypto.encrypt(value)
        database.create_workload_secret(
            name=name,
            ciphertext=ciphertext,
            created_by=actor,
            description=description,
        )
    except Exception as exc:
        err = str(exc).lower()
        if "unique" in err or "duplicate" in err:
            return HTMLResponse('<p class="msg-err">A secret with this name already exists.</p>')
        logger.error(f"settings_secrets_add: {exc}")
        return HTMLResponse('<p class="msg-err">Failed to store secret.</p>')

    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="secret_created", target=name,
    )
    asyncio.create_task(_push_audit_to_peers(entry))
    logger.info(f"settings_secrets_add: {actor!r} created secret {name!r}")

    return HTMLResponse(f"""
<div style="border:1px solid #3fb950; border-radius:6px; padding:16px; background:#0d1117;">
  <p style="color:#3fb950; font-weight:600; margin:0 0 6px;">Secret stored</p>
  <p style="color:#8b949e; font-size:12px; margin:0 0 10px;">
    The value is encrypted and will never be shown again.
  </p>
  <p style="color:#c9d1d9; font-size:12px; margin:0 0 4px;">
    Reference in playbooks as:
  </p>
  <code style="display:block; background:#161b22; color:#79c0ff; padding:8px 12px;
               border-radius:4px; font-size:13px; margin-bottom:12px;">
    /run/unvara/secrets/{name}
  </code>
  <button class="btn-primary" style="font-size:12px;"
          hx-get="/settings/secrets"
          hx-target="body"
          hx-push-url="true">Done</button>
</div>
""")


@router.post("/settings/secrets/{secret_id}/delete", response_class=HTMLResponse)
async def settings_secrets_delete(request: Request, secret_id: int) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    # Look up name for audit before deleting
    secrets = database.list_workload_secrets()
    target_name = next((s["name"] for s in secrets if s["id"] == secret_id), str(secret_id))

    deleted = database.delete_workload_secret(secret_id)
    if not deleted:
        return HTMLResponse('<p class="msg-err">Secret not found.</p>', status_code=404)

    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="secret_deleted", target=target_name,
    )
    asyncio.create_task(_push_audit_to_peers(entry))
    logger.info(f"settings_secrets_delete: {actor!r} deleted secret {target_name!r}")

    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/secrets"
    return response
