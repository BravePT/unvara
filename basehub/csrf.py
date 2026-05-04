"""CSRF token generation, validation, and middleware."""

import logging
from urllib.parse import parse_qs

from fastapi import Request
from fastapi.responses import HTMLResponse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from starlette.middleware.base import BaseHTTPMiddleware

from config import SESSION_CONF


logger = logging.getLogger(__name__)

_CSRF_MAX_AGE = 7200  # 2 hours — shorter than the 7-day session cookie


def _get_csrf_secret() -> str:
    """Derive a CSRF-specific secret from auth.conf (not the session secret itself)."""
    if not SESSION_CONF.exists():
        return "csrf-fallback"
    for line in SESSION_CONF.read_text().splitlines():
        if line.startswith("SESSION_SECRET="):
            return line[len("SESSION_SECRET="):] + ":csrf"
    return "csrf-fallback"


def _get_signer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_get_csrf_secret(), salt="unvara-csrf")


def generate_csrf_token(session_id: str) -> str:
    """Return a signed CSRF token tied to the given session ID."""
    return _get_signer().dumps(session_id)


def validate_csrf_token(session_id: str, token: str) -> bool:
    """Return True iff token is a valid, unexpired CSRF token for this session."""
    if not token or not session_id:
        return False
    try:
        stored_sid = _get_signer().loads(token, max_age=_CSRF_MAX_AGE)
        return stored_sid == session_id
    except (BadSignature, SignatureExpired, Exception):
        return False


class CSRFMiddleware(BaseHTTPMiddleware):
    """Validate CSRF tokens on browser-facing state-mutation requests.

    HTMX requests carry the token in X-CSRF-Token (set via htmx:configRequest
    in base.html). Non-HTMX form submits (e.g. logout) carry it in _csrf field.
    Inter-node /api/* paths and /login are exempt — they use HMAC or have no session.
    """

    _SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
    _EXEMPT_PATHS = frozenset({"/login", "/login/2fa", "/health", "/node", "/ping"})
    _EXEMPT_PREFIXES = (
        "/static",
        "/api/wg/",
        "/api/cluster/",
        "/api/ssh-keys/",
        "/api/audit/",
        "/api/metrics/",
        "/api/containers",
        "/api/node/",
        "/api/v1/",
    )

    async def dispatch(self, request: Request, call_next):
        if request.method in self._SAFE_METHODS:
            return await call_next(request)

        path = request.url.path
        if path in self._EXEMPT_PATHS:
            return await call_next(request)
        if any(path.startswith(p) for p in self._EXEMPT_PREFIXES):
            return await call_next(request)

        session = getattr(request.state, "session_user", None)
        if session is None:
            # Not authenticated — AuthMiddleware will redirect
            return await call_next(request)

        sid = session.get("sid", "")

        # HTMX requests include X-CSRF-Token (set globally via htmx:configRequest)
        token = request.headers.get("X-CSRF-Token", "")

        if not token:
            # Non-HTMX form submissions (logout etc.) include _csrf in the POST body
            body = await request.body()
            try:
                form_data = parse_qs(body.decode("utf-8", errors="replace"))
                token = (form_data.get("_csrf") or [""])[0]
            except Exception:
                token = ""
            # Re-inject body so the downstream route handler can still read it
            async def _receive():
                return {"type": "http.request", "body": body, "more_body": False}
            request = Request(request.scope, _receive)

        if not validate_csrf_token(sid, token):
            client = request.client.host if request.client else "?"
            logger.warning(f"CSRF validation failed: {path} from {client}")
            return HTMLResponse("CSRF validation failed", status_code=403)

        return await call_next(request)
