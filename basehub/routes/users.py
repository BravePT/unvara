"""User management UI under /settings/users."""

import asyncio
import logging
import re

import bcrypt
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from cluster_state import _push_cluster_state_to_peers
from core import database
from hmac_mw import _request_ip
from inter_node import _log_audit, _push_audit_to_peers
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
_VALID_ROLES = frozenset({"admin", "viewer"})


@router.get("/settings/users", response_class=HTMLResponse)
async def settings_users(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)
    users = database.list_users()
    for u in users:
        for field in ("created_at", "last_login"):
            ts = u.get(field)
            u[f"{field}_fmt"] = ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "—"
    return templates.TemplateResponse(
        request=request,
        name="users.html",
        context={
            "active":       "settings",
            "users":        users,
            "current_user": request.state.session_user.get("u", ""),
        },
    )


@router.post("/settings/users/add", response_class=HTMLResponse)
async def settings_users_add(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    role:     str = Form("viewer"),
) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    username = username.strip().lower()
    if not _USERNAME_RE.match(username):
        return HTMLResponse(
            '<p class="msg-err">Username must be 2–32 characters: '
            'lowercase letters, numbers, hyphens, underscores.</p>'
        )
    if len(password) < 8:
        return HTMLResponse('<p class="msg-err">Password must be at least 8 characters.</p>')
    if role not in _VALID_ROLES:
        return HTMLResponse('<p class="msg-err">Invalid role.</p>')

    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    try:
        database.create_user(username, password_hash, role)
    except Exception as exc:
        err = str(exc).lower()
        if "unique" in err or "duplicate" in err:
            return HTMLResponse('<p class="msg-err">Username already taken.</p>')
        logger.error(f"settings_users_add: DB error: {exc}")
        return HTMLResponse('<p class="msg-err">Failed to create user.</p>')

    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="user_created", target=username,
        details={"role": role},
    )
    logger.info(f"settings_users_add: {actor!r} created {username!r} role={role!r}")
    asyncio.create_task(_push_audit_to_peers(entry))
    asyncio.create_task(_push_cluster_state_to_peers())

    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/users"
    return response


@router.post("/settings/users/{username}/delete", response_class=HTMLResponse)
async def settings_users_delete(request: Request, username: str) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    actor = request.state.session_user.get("u", "unknown")
    if username == actor:
        return HTMLResponse('<p class="msg-err">Cannot delete your own account.</p>', status_code=400)

    user = database.get_user_by_username(username)
    if user is None:
        return HTMLResponse('<p class="msg-err">User not found.</p>', status_code=404)

    if user["role"] == "admin" and database.count_admins() <= 1:
        return HTMLResponse(
            '<p class="msg-err">Cannot delete the last admin account.</p>', status_code=400
        )

    database.delete_user(username)
    database.deactivate_all_sessions_for_user(username)
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="user_deleted", target=username,
        details={"role": user["role"]},
    )
    logger.info(f"settings_users_delete: {actor!r} deleted {username!r}")
    asyncio.create_task(_push_audit_to_peers(entry))
    asyncio.create_task(_push_cluster_state_to_peers())

    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/users"
    return response
