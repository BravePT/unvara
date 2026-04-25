"""Dashboard + first-run setup."""

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from core import database
from config import _SSH_KEY_PATTERN, _load_config, _save_config
from hmac_mw import _request_ip
from node_info import _collect_all_nodes, _get_node_stubs, _has_ssh_key
from templating import templates


router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def root(request: Request):
    if _load_config().get("leader", False) and not _has_ssh_key():
        return RedirectResponse(url="/setup", status_code=302)
    nodes = _get_node_stubs()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"nodes": nodes},
    )


@router.get("/setup", response_class=HTMLResponse)
async def setup_page(request: Request):
    if _has_ssh_key():
        return RedirectResponse(url="/", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="setup.html",
        context={},
    )


@router.post("/setup/ssh-key", response_class=HTMLResponse)
async def setup_ssh_key(request: Request, key: str = Form(...)) -> HTMLResponse:
    k = key.strip()
    if not k:
        return HTMLResponse(
            '<p class="msg-err">Please paste your SSH public key.</p>',
        )
    if not _SSH_KEY_PATTERN.match(k):
        return HTMLResponse(
            '<p class="msg-err">Invalid key format. '
            'Key must start with ssh-ed25519, ssh-rsa, or ecdsa-. '
            'Make sure you copied the PUBLIC key (.pub file).</p>',
        )
    _save_config({"ssh_public_key": k})
    actor = getattr(request.state, "session_user", {}).get("u", "unknown")
    key_type = k.split()[0]
    # Also persist to ssh_keys table so the management UI shows it
    try:
        database.add_ssh_key(name="initial-key", public_key=k, added_by=actor)
    except Exception:
        pass  # Key may already exist from a previous setup — not fatal
    database.log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="ssh_key_set", details={"key_type": key_type},
    )
    resp = HTMLResponse('<p class="msg-ok">✓ SSH key saved successfully.</p>')
    resp.headers["HX-Redirect"] = "/"
    return resp


@router.get("/dashboard/fragment", response_class=HTMLResponse)
async def dashboard_fragment(request: Request) -> HTMLResponse:
    """Legacy HTMX endpoint — kept for backward compatibility. No longer used by dashboard.html."""
    from config import _load_version
    nodes = await _collect_all_nodes()
    return templates.TemplateResponse(
        request=request,
        name="dashboard_fragment.html",
        context={"nodes": nodes, "current_version": _load_version()},
    )
