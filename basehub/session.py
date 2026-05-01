"""Session cookies + AuthMiddleware (session-gated paths)."""

import secrets

from fastapi import Request
from fastapi.responses import RedirectResponse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from starlette.middleware.base import BaseHTTPMiddleware

from config import SESSION_CONF, _SESSION_COOKIE, _SESSION_MAX_AGE
from core import database


def _load_session_secret() -> str:
    """Read SESSION_SECRET from auth.conf. Raises if missing — no insecure fallback."""
    if not SESSION_CONF.exists():
        raise RuntimeError(f"auth.conf not found at {SESSION_CONF} — cannot start without SESSION_SECRET")
    for line in SESSION_CONF.read_text().splitlines():
        line = line.strip()
        if line.startswith("SESSION_SECRET="):
            return line[len("SESSION_SECRET="):]
    raise RuntimeError("SESSION_SECRET not found in auth.conf")


def _get_signer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_load_session_secret(), salt="unvara-session")


def _get_session(request: Request) -> dict | None:
    """Decode the signed cookie, look up the session in DB, return payload or None."""
    token = request.cookies.get(_SESSION_COOKIE, "")
    if not token:
        return None
    try:
        payload = _get_signer().loads(token, max_age=_SESSION_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    session_id = payload.get("sid")
    if not session_id:
        # Legacy cookie without sid — treat as expired
        return None
    try:
        session = database.get_session(session_id)
    except Exception:
        return None
    if session is None or not session.get("is_active"):
        return None
    try:
        database.touch_session(session_id)
    except Exception:
        pass
    return {"u": session["username"], "r": session["role"], "sid": session_id}


def _set_session_cookie(response, username: str, role: str,
                        ip: str = "", user_agent: str = "") -> None:
    session_id = secrets.token_urlsafe(32)
    database.create_session(session_id, username, role, ip, user_agent)
    token = _get_signer().dumps({"sid": session_id})
    response.set_cookie(
        key=_SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="strict",
        max_age=_SESSION_MAX_AGE,
    )


class AuthMiddleware(BaseHTTPMiddleware):
    _OPEN_PATHS = frozenset({"/login", "/health", "/node", "/ping"})

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if (path in self._OPEN_PATHS
                or path.startswith("/static")
                or path.startswith("/api/wg/")
                or path.startswith("/api/cluster/")
                or path.startswith("/api/ssh-keys/")
                or path.startswith("/api/audit/")
                or path.startswith("/api/metrics/")
                or path.startswith("/api/containers")
                or path.startswith("/api/node/")):
            return await call_next(request)
        session = _get_session(request)
        if session is None:
            return RedirectResponse(url="/login", status_code=302)
        request.state.session_user = session
        return await call_next(request)
