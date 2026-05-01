"""Session management UI under /settings/sessions."""

import logging

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from core import database
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/settings/sessions", response_class=HTMLResponse)
async def settings_sessions(request: Request) -> HTMLResponse:
    current = request.state.session_user
    username = current.get("u", "")
    is_admin = current.get("r") == "admin"
    current_sid = current.get("sid", "")

    sessions = database.list_sessions() if is_admin else database.list_sessions(username=username)

    for s in sessions:
        for field in ("created_at", "last_seen_at"):
            ts = s.get(field)
            s[f"{field}_fmt"] = ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "—"
        s["is_current"] = s["id"] == current_sid
        s["id_short"] = s["id"][:8]

    return templates.TemplateResponse(
        request=request,
        name="sessions.html",
        context={
            "active":      "sessions",
            "sessions":    sessions,
            "is_admin":    is_admin,
            "current_sid": current_sid,
        },
    )


@router.post("/settings/sessions/{session_id}/revoke", response_class=HTMLResponse)
async def settings_sessions_revoke(request: Request, session_id: str) -> HTMLResponse:
    current = request.state.session_user
    username = current.get("u", "")
    is_admin = current.get("r") == "admin"
    current_sid = current.get("sid", "")

    if session_id == current_sid:
        return HTMLResponse(
            '<p class="msg-err">Cannot revoke your current session. Use Sign Out instead.</p>',
            status_code=400,
        )

    session = database.get_session(session_id)
    if session is None or not session.get("is_active"):
        return HTMLResponse('<p class="msg-err">Session not found.</p>', status_code=404)

    if not is_admin and session["username"] != username:
        return HTMLResponse('<p class="msg-err">Not authorized.</p>', status_code=403)

    database.deactivate_session(session_id)
    logger.info(f"Session {session_id[:8]}… revoked by {username!r}")

    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/settings/sessions"
    return response
