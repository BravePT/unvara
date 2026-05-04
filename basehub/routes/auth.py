"""Login, logout, standby-login page."""

import asyncio
import logging
import time as _time

import bcrypt
import pyotp
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

import watchdog
from core import database
from config import (
    BASEHUB_PORT,
    _SESSION_COOKIE,
    _WATCHDOG_FAIL_THRESHOLD,
    _load_config,
)
from cluster_state import _push_cluster_state_to_peers
from hmac_mw import _request_ip
from session import _get_session, _load_session_secret, _set_session_cookie
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()

_LOGIN_ATTEMPTS: dict[str, list[float]] = {}
_RATE_LIMIT_WINDOW = 300   # 5 minutes
_RATE_LIMIT_MAX    = 10    # attempts per window

_2FA_COOKIE = "_2fa_pending"
_2FA_MAX_AGE = 300  # 5 minutes


def _get_2fa_signer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_load_session_secret(), salt="unvara-2fa-pending")


def _set_2fa_pending(response, username: str, role: str) -> None:
    token = _get_2fa_signer().dumps({"u": username, "r": role})
    response.set_cookie(
        key=_2FA_COOKIE,
        value=token,
        httponly=True,
        samesite="strict",
        max_age=_2FA_MAX_AGE,
        secure=bool(_load_config().get("https_enabled", False)),
    )


def _get_2fa_pending(request: Request) -> dict | None:
    token = request.cookies.get(_2FA_COOKIE, "")
    if not token:
        return None
    try:
        return _get_2fa_signer().loads(token, max_age=_2FA_MAX_AGE)
    except (BadSignature, SignatureExpired, Exception):
        return None


def _check_rate_limit(ip: str) -> bool:
    """Return True if this IP has exceeded the login rate limit."""
    now = _time.monotonic()
    recent = [t for t in _LOGIN_ATTEMPTS.get(ip, []) if now - t < _RATE_LIMIT_WINDOW]
    _LOGIN_ATTEMPTS[ip] = recent
    if len(recent) >= _RATE_LIMIT_MAX:
        return True
    recent.append(now)
    return False


def _retry_after_seconds(ip: str) -> int:
    """Return seconds remaining in the rate limit window for this IP, or 0 if not limited."""
    now = _time.monotonic()
    recent = [t for t in _LOGIN_ATTEMPTS.get(ip, []) if now - t < _RATE_LIMIT_WINDOW]
    if len(recent) < _RATE_LIMIT_MAX:
        return 0
    remaining = int(min(recent) + _RATE_LIMIT_WINDOW - now)
    return max(1, min(remaining, _RATE_LIMIT_WINDOW))


def _standby_login_response(request: Request) -> HTMLResponse | None:
    """Return a standby page if this node is not the leader and the leader is reachable.

    Returns None when login should proceed normally (leader node, or leader confirmed down).
    """
    cfg = _load_config()
    if cfg.get("leader", False):
        return None
    if watchdog._leader_fail_count >= _WATCHDOG_FAIL_THRESHOLD:
        return None
    try:
        leader = database.get_leader()
    except Exception:
        leader = None
    leader_name = leader["name"] if leader else "the leader"
    leader_url = (
        f"http://{leader['ip']}:{BASEHUB_PORT}/login" if leader and leader.get("ip") else None
    )
    return templates.TemplateResponse(
        request=request,
        name="standby_login.html",
        context={
            "node_name": cfg.get("node_name", "this node"),
            "leader_name": leader_name,
            "leader_url": leader_url,
        },
        status_code=503,
    )


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request) -> HTMLResponse:
    if _get_session(request) is not None:
        return RedirectResponse(url="/", status_code=302)
    standby = _standby_login_response(request)
    if standby is not None:
        return standby
    try:
        first_run = database.count_users() == 0
    except Exception:
        first_run = False
    ip = _request_ip(request)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"first_run": first_run, "retry_after_seconds": _retry_after_seconds(ip)},
    )


@router.post("/login", response_class=HTMLResponse)
async def login_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(default=""),
) -> HTMLResponse:
    standby = _standby_login_response(request)
    if standby is not None:
        return standby

    ip = _request_ip(request)
    if _check_rate_limit(ip):
        try:
            no_users = database.count_users() == 0
        except Exception:
            no_users = False
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "first_run": no_users,
                "retry_after_seconds": _retry_after_seconds(ip),
            },
            status_code=429,
        )

    def _render_login(error: str, first_run: bool, status_code: int = 400) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"first_run": first_run, "error": error},
            status_code=status_code,
        )

    try:
        no_users = database.count_users() == 0
    except Exception as exc:
        logger.error(f"login_post: DB unavailable: {exc}")
        return _render_login("Database unavailable. Try again shortly.", False, 503)

    if no_users:
        # First-run: create the admin account
        if len(username) < 3 or len(username) > 32:
            return _render_login("Username must be 3–32 characters.", True)
        if len(password) < 8:
            return _render_login("Password must be at least 8 characters.", True)
        if password != confirm_password:
            return _render_login("Passwords do not match.", True)
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        try:
            database.create_user(username, password_hash, "admin")
            database.update_last_login(username)
        except Exception as exc:
            logger.error(f"login_post: failed to create admin user: {exc}")
            return _render_login("Failed to create account. Check the database.", True, 500)
        logger.info(f"login_post: admin account created for {username!r}")
        database.log_audit(
            actor=username, actor_ip=_request_ip(request),
            action="admin_created", target=username, details={"role": "admin"},
        )
        asyncio.create_task(_push_cluster_state_to_peers())
        response = RedirectResponse(url="/", status_code=303)
        _set_session_cookie(response, username, "admin",
                            ip=_request_ip(request),
                            user_agent=request.headers.get("user-agent", ""))
        return response

    # Normal login
    user: dict | None = None
    try:
        user = database.get_user_by_username(username)
    except Exception as exc:
        logger.error(f"login_post: DB error fetching user: {exc}")

    if user is None or not bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
        database.log_audit(
            actor=username, actor_ip=_request_ip(request),
            action="login_failed", target=username, success=False,
        )
        return _render_login("Invalid username or password.", False, 401)

    # If 2FA is enabled, redirect to the second factor page before creating a session
    if user.get("totp_secret"):
        logger.info(f"login_post: user {username!r} requires 2FA")
        response = RedirectResponse(url="/login/2fa", status_code=303)
        _set_2fa_pending(response, username, user["role"])
        return response

    try:
        database.update_last_login(username)
    except Exception:
        pass

    logger.info(f"login_post: user {username!r} authenticated")
    database.log_audit(
        actor=username, actor_ip=_request_ip(request),
        action="login", target=username, details={"role": user["role"]},
    )
    response = RedirectResponse(url="/", status_code=303)
    _set_session_cookie(response, username, user["role"],
                        ip=_request_ip(request),
                        user_agent=request.headers.get("user-agent", ""))
    return response


@router.get("/login/2fa", response_class=HTMLResponse)
async def login_2fa_page(request: Request) -> HTMLResponse:
    if _get_2fa_pending(request) is None:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(request=request, name="login_2fa.html", context={})


@router.post("/login/2fa", response_class=HTMLResponse)
async def login_2fa_post(
    request: Request,
    code: str = Form(""),
) -> HTMLResponse:
    pending = _get_2fa_pending(request)
    if pending is None:
        return RedirectResponse(url="/login", status_code=302)

    username = pending.get("u", "")
    role = pending.get("r", "")

    def _render_2fa(error: str) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="login_2fa.html",
            context={"error": error},
            status_code=401,
        )

    code = code.strip()
    if not code:
        return _render_2fa("Please enter your authentication code.")

    try:
        user = database.get_user_by_username(username)
    except Exception:
        user = None

    if user is None:
        return _render_2fa("Authentication failed. Please sign in again.")

    if user.get("totp_secret"):
        from core import crypto
        try:
            secret = crypto.maybe_decrypt(user["totp_secret"])
        except Exception:
            return _render_2fa("Authentication failed. Please sign in again.")

        verified = pyotp.TOTP(secret).verify(code, valid_window=1)
        if not verified:
            verified = database.consume_backup_code(username, code)

        if not verified:
            database.log_audit(
                actor=username, actor_ip=_request_ip(request),
                action="login_2fa_failed", target=username, success=False,
            )
            return _render_2fa("Invalid code. Please try again.")

    try:
        database.update_last_login(username)
    except Exception:
        pass

    logger.info(f"login_2fa_post: user {username!r} authenticated via 2FA")
    database.log_audit(
        actor=username, actor_ip=_request_ip(request),
        action="login", target=username, details={"role": role, "2fa": True},
    )
    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie(_2FA_COOKIE)
    _set_session_cookie(response, username, role,
                        ip=_request_ip(request),
                        user_agent=request.headers.get("user-agent", ""))
    return response


@router.post("/logout")
async def logout(request: Request) -> RedirectResponse:
    session = _get_session(request)
    actor = session.get("u", "unknown") if session else "unknown"
    if session:
        sid = session.get("sid")
        if sid:
            try:
                database.deactivate_session(sid)
            except Exception:
                pass
    database.log_audit(actor=actor, actor_ip=_request_ip(request), action="logout")
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(_SESSION_COOKIE)
    return response
