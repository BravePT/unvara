"""Account settings — change own password."""

import asyncio
import logging

import bcrypt
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse

from core import database
from hmac_mw import _request_ip
from inter_node import _log_audit, _push_audit_to_peers
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/settings/account", response_class=HTMLResponse)
async def settings_account(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="account.html",
        context={"active": "account"},
    )


@router.post("/settings/account", response_class=HTMLResponse)
async def settings_account_post(
    request: Request,
    current_password: str = Form(""),
    new_password: str = Form(""),
    confirm_password: str = Form(""),
) -> HTMLResponse:
    username = request.state.session_user.get("u", "")

    user = database.get_user_by_username(username)
    if user is None:
        return HTMLResponse('<p class="msg-err">User not found.</p>', status_code=400)

    if not bcrypt.checkpw(current_password.encode(), user["password_hash"].encode()):
        return HTMLResponse('<p class="msg-err">Current password is incorrect.</p>', status_code=400)

    if len(new_password) < 8:
        return HTMLResponse('<p class="msg-err">New password must be at least 8 characters.</p>')

    if new_password != confirm_password:
        return HTMLResponse('<p class="msg-err">Passwords do not match.</p>')

    new_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
    database.update_password(username, new_hash)
    entry = _log_audit(
        actor=username, actor_ip=_request_ip(request),
        action="password_changed", target=username,
    )
    logger.info(f"settings_account: {username!r} changed password")
    asyncio.create_task(_push_audit_to_peers(entry))
    return HTMLResponse('<p class="msg-ok">Password updated successfully.</p>')
