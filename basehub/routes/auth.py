"""Login, logout, standby-login page."""

import asyncio
import logging
import time as _time

import bcrypt
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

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
from session import _get_session, _set_session_cookie
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()

_LOGIN_ATTEMPTS: dict[str, list[float]] = {}
_RATE_LIMIT_WINDOW = 300   # 5 minutes
_RATE_LIMIT_MAX    = 10    # attempts per window


def _check_rate_limit(ip: str) -> bool:
    """Return True if this IP has exceeded the login rate limit."""
    now = _time.monotonic()
    recent = [t for t in _LOGIN_ATTEMPTS.get(ip, []) if now - t < _RATE_LIMIT_WINDOW]
    _LOGIN_ATTEMPTS[ip] = recent
    if len(recent) >= _RATE_LIMIT_MAX:
        return True
    recent.append(now)
    return False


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
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"first_run": first_run},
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

    if _check_rate_limit(_request_ip(request)):
        try:
            no_users = database.count_users() == 0
        except Exception:
            no_users = False
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"first_run": no_users, "error": "Too many login attempts. Try again later."},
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
