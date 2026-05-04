"""Account settings — change own password, manage 2FA."""

import asyncio
import base64
import io
import json
import logging
import secrets
import threading
import time as _time

import bcrypt
import pyotp
import segno
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from core import crypto, database
from hmac_mw import _request_ip
from inter_node import _log_audit, _push_audit_to_peers
from session import _load_session_secret
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()

_SETUP_TOKEN_MAX_AGE = 600  # 10 minutes

# One-time store: token → (backup_codes, created_monotonic)
_BACKUP_STORE: dict[str, tuple[list[str], float]] = {}
_BACKUP_STORE_LOCK = threading.Lock()
_BACKUP_STORE_TTL = 300  # 5 minutes


def _get_setup_signer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_load_session_secret(), salt="unvara-totp-setup")


def _generate_backup_codes() -> list[str]:
    return [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(10)]


def _put_backup_codes(codes: list[str]) -> str:
    token = secrets.token_urlsafe(32)
    with _BACKUP_STORE_LOCK:
        _BACKUP_STORE[token] = (codes, _time.monotonic())
    return token


def _take_backup_codes(token: str) -> list[str] | None:
    with _BACKUP_STORE_LOCK:
        entry = _BACKUP_STORE.pop(token, None)
    if entry is None:
        return None
    codes, created = entry
    if _time.monotonic() - created > _BACKUP_STORE_TTL:
        return None
    return codes


@router.get("/settings/account", response_class=HTMLResponse)
async def settings_account(request: Request, error: str = "", msg: str = "") -> HTMLResponse:
    username = request.state.session_user.get("u", "")
    try:
        user = database.get_user_by_username(username)
        totp_enabled = bool(user and user.get("totp_secret"))
    except Exception:
        totp_enabled = False
    return templates.TemplateResponse(
        request=request,
        name="account.html",
        context={
            "active": "account",
            "totp_enabled": totp_enabled,
            "error": error,
            "msg": msg,
        },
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


@router.get("/settings/account/2fa/setup", response_class=HTMLResponse)
async def totp_setup(request: Request, error: str = "") -> HTMLResponse:
    username = request.state.session_user.get("u", "")
    secret = pyotp.random_base32()
    grouped = " ".join(secret[i:i+4] for i in range(0, len(secret), 4))
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="Unvara")
    setup_token = _get_setup_signer().dumps({"u": username, "s": secret})
    error_msg = "Invalid code — check your authenticator and try again." if error else ""
    buf = io.BytesIO()
    segno.make_qr(uri).save(buf, kind="png", scale=6, border=2,
                            dark="#e6edf3", light="#0d1117")
    qr_b64 = base64.b64encode(buf.getvalue()).decode()
    return templates.TemplateResponse(
        request=request,
        name="totp_setup.html",
        context={
            "active": "account",
            "grouped_secret": grouped,
            "uri": uri,
            "setup_token": setup_token,
            "error": error_msg,
            "qr_b64": qr_b64,
        },
    )


@router.post("/settings/account/2fa/confirm")
async def totp_confirm(
    request: Request,
    setup_token: str = Form(""),
    code: str = Form(""),
) -> RedirectResponse:
    username = request.state.session_user.get("u", "")

    try:
        payload = _get_setup_signer().loads(setup_token, max_age=_SETUP_TOKEN_MAX_AGE)
    except (BadSignature, SignatureExpired, Exception):
        return RedirectResponse(url="/settings/account/2fa/setup?error=expired", status_code=303)

    if payload.get("u") != username:
        return RedirectResponse(url="/settings/account/2fa/setup?error=mismatch", status_code=303)

    secret = payload.get("s", "")
    if not pyotp.TOTP(secret).verify(code.strip(), valid_window=1):
        return RedirectResponse(url="/settings/account/2fa/setup?error=invalid", status_code=303)

    backup_codes = _generate_backup_codes()
    database.set_user_totp(
        username,
        crypto.encrypt(secret),
        crypto.encrypt(json.dumps(backup_codes)),
    )
    entry = _log_audit(
        actor=username, actor_ip=_request_ip(request),
        action="totp_enabled", target=username,
    )
    asyncio.create_task(_push_audit_to_peers(entry))
    logger.info(f"totp_confirm: {username!r} enabled 2FA")

    token = _put_backup_codes(backup_codes)
    return RedirectResponse(url=f"/settings/account/2fa/backup-codes?token={token}", status_code=303)


@router.get("/settings/account/2fa/backup-codes", response_class=HTMLResponse)
async def totp_backup_codes(request: Request, token: str = "") -> HTMLResponse:
    codes = _take_backup_codes(token)
    if not codes:
        return RedirectResponse(url="/settings/account", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="totp_backup_codes.html",
        context={"active": "account", "backup_codes": codes},
    )


@router.post("/settings/account/2fa/disable")
async def totp_disable(
    request: Request,
    current_password: str = Form(""),
) -> RedirectResponse:
    username = request.state.session_user.get("u", "")

    user = database.get_user_by_username(username)
    if user is None or not bcrypt.checkpw(current_password.encode(), user["password_hash"].encode()):
        return RedirectResponse(url="/settings/account?error=wrong_password", status_code=303)

    database.clear_user_totp(username)
    entry = _log_audit(
        actor=username, actor_ip=_request_ip(request),
        action="totp_disabled", target=username,
    )
    asyncio.create_task(_push_audit_to_peers(entry))
    logger.info(f"totp_disable: {username!r} disabled 2FA")
    return RedirectResponse(url="/settings/account?msg=2fa_disabled", status_code=303)
