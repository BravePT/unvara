"""HTTPS settings — admin only. Enable/disable nginx+certbot TLS on port 7700."""

import logging
import subprocess
import threading
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from config import _load_config, _save_config
from core import database
from hmac_mw import _request_ip
from inter_node import _log_audit, _push_audit_to_peers
from templating import templates

logger = logging.getLogger(__name__)
router = APIRouter()

_HTTPS_SCRIPT = Path("/opt/unvara/scripts/enable_https.sh")


def _run_script() -> None:
    try:
        subprocess.run(["sudo", str(_HTTPS_SCRIPT)], capture_output=True, timeout=300)
    except Exception as exc:
        logger.error(f"enable_https.sh failed: {exc}")


def _ctx(request: Request, **extra) -> dict:
    cfg = _load_config()
    return {
        "request": request,
        "active": "settings",
        "https_enabled": bool(cfg.get("https_enabled", False)),
        "domain": cfg.get("domain", ""),
        "https_email": cfg.get("https_email", ""),
        "is_leader": bool(cfg.get("leader", False)),
        **extra,
    }


@router.get("/settings/https", response_class=HTMLResponse)
async def https_get(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse("/", status_code=302)
    return templates.TemplateResponse(request=request, name="https_settings.html", context=_ctx(request))


@router.post("/settings/https/enable", response_class=HTMLResponse)
async def https_enable(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse("/", status_code=302)

    form = await request.form()
    domain = form.get("domain", "").strip().lower()
    email  = form.get("email", "").strip()

    errors = []
    if not domain:
        errors.append("Domain is required.")
    if not email or "@" not in email:
        errors.append("A valid email is required for Let's Encrypt expiry notices.")

    if errors:
        return templates.TemplateResponse(
            request=request,
            name="https_settings.html",
            context=_ctx(request, errors=errors, domain=domain, https_email=email),
        )

    _save_config({"domain": domain, "https_email": email, "https_action": "enable"})

    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="https_enable_initiated", target=domain,
        details={"email": email},
    )
    import asyncio
    asyncio.create_task(_push_audit_to_peers(entry))

    if not _HTTPS_SCRIPT.exists():
        return templates.TemplateResponse(
            request=request,
            name="https_settings.html",
            context=_ctx(request, errors=[
                f"Helper script not found at {_HTTPS_SCRIPT}. "
                "Run bash update.sh to deploy it."
            ]),
        )

    threading.Thread(target=_run_script, daemon=True).start()

    return templates.TemplateResponse(
        request=request,
        name="https_settings.html",
        context=_ctx(request, pending="enable", domain=domain, https_email=email),
    )


@router.post("/settings/https/disable", response_class=HTMLResponse)
async def https_disable(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse("/", status_code=302)

    _save_config({"https_action": "disable"})

    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="https_disable_initiated", target=_load_config().get("domain", ""),
        details={},
    )
    import asyncio
    asyncio.create_task(_push_audit_to_peers(entry))

    threading.Thread(target=_run_script, daemon=True).start()

    return templates.TemplateResponse(
        request=request,
        name="https_settings.html",
        context=_ctx(request, pending="disable"),
    )
