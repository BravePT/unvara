"""Dashboard + first-run setup."""

import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from core import database
from config import BASEHUB_PORT, _SSH_KEY_PATTERN, _load_config, _save_config
from hmac_mw import _request_ip, _sign_request
from node_info import _async_client, _collect_all_nodes, _collect_node_info, _get_node_stubs, _has_ssh_key
from templating import templates


def _rel_time(ts) -> str:
    """Return a human-readable relative time string from a datetime or None."""
    if ts is None:
        return "—"
    now = datetime.now(timezone.utc)
    if hasattr(ts, "tzinfo") and ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    diff = int((now - ts).total_seconds())
    if diff < 60:
        return "just now"
    if diff < 3600:
        return f"{diff // 60}m"
    if diff < 86400:
        return f"{diff // 3600}h"
    return f"{diff // 86400}d"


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


@router.get("/api/dashboard/nodes", response_class=HTMLResponse)
async def dashboard_nodes_panel(request: Request) -> HTMLResponse:
    """Compact nodes list: status, name, role, version, leader badge, CPU."""
    nodes = await _collect_all_nodes()
    db_map = {n["name"]: n for n in database.get_nodes()}
    for node in nodes:
        node["is_leader"] = bool(db_map.get(node["name"], {}).get("is_leader", False))
    return templates.TemplateResponse(
        request=request,
        name="dashboard_nodes.html",
        context={"nodes": nodes},
    )


@router.get("/api/dashboard/stats", response_class=HTMLResponse)
async def dashboard_stats(request: Request) -> HTMLResponse:
    """Top stat cards: cluster status, nodes online, containers, leader uptime, version."""
    nodes = await _collect_all_nodes()
    total = len(nodes)
    online = sum(1 for n in nodes if n["status"] == "alive")
    containers = sum(n.get("container_count", 0) for n in nodes)
    local = next((n for n in nodes if n.get("is_local")), {})
    if total == 0 or online == 0:
        cluster_status = ("critical", "Critical")
    elif online < total:
        cluster_status = ("degraded", "Degraded")
    else:
        cluster_status = ("ok", "Operational")
    return templates.TemplateResponse(
        request=request,
        name="dashboard_stats.html",
        context={
            "cluster_status": cluster_status,
            "online": online,
            "total": total,
            "containers": containers,
            "uptime": local.get("uptime", "—"),
        },
    )


@router.get("/api/dashboard/leader-metrics", response_class=HTMLResponse)
async def dashboard_leader_metrics(request: Request) -> HTMLResponse:
    """Three metric cards for the local (leader) node: CPU, RAM, Disk."""
    info = _collect_node_info()
    return templates.TemplateResponse(
        request=request,
        name="dashboard_leader_metrics.html",
        context={
            "cpu":  round(info.cpu_percent, 1),
            "ram":  round(info.ram.percent, 1),
            "disk": round(info.disk.percent, 1),
        },
    )


@router.get("/api/dashboard/leader-metrics-bar", response_class=HTMLResponse)
async def dashboard_leader_metrics_bar(request: Request) -> HTMLResponse:
    """Compact metrics for the status bar: CPU/RAM/Disk + WG peer count."""
    info = _collect_node_info()
    cpu  = round(info.cpu_percent, 1)
    ram  = round(info.ram.percent, 1)
    disk = round(info.disk.percent, 1)
    cfg = _load_config()
    local_name = cfg.get("node_name", "")
    all_nodes = database.get_nodes()
    peers = sum(1 for n in all_nodes if n.get("wg_ip") and n.get("name") != local_name)
    return HTMLResponse(
        f'<span class="sb-label">CPU</span> <span class="dash-bar-ok">{cpu}%</span> · '
        f'<span class="sb-label">RAM</span> <span class="dash-bar-ok">{ram}%</span> · '
        f'<span class="sb-label">Disk</span> <span class="dash-bar-ok">{disk}%</span> · '
        f'<span class="sb-label">Peers</span> <span class="dash-bar-ok">{peers}</span>'
    )


@router.get("/api/dashboard/containers", response_class=HTMLResponse)
async def dashboard_containers_panel(request: Request) -> HTMLResponse:
    """Up to 8 containers aggregated from all compute nodes."""
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse("", status_code=403)
    compute = [
        n for n in database.get_nodes()
        if n.get("role") == "compute" and not n.get("is_leader")
    ]

    async def _fetch(node: dict) -> list[dict]:
        fetch_ip = node.get("wg_ip") or node.get("ip", "")
        if not fetch_ip:
            return []
        try:
            headers = _sign_request("GET", "/api/containers")
            async with _async_client(fetch_ip, 4.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/api/containers",
                    headers=headers,
                )
                if resp.status_code == 200:
                    return [
                        {"node": node["name"], **c}
                        for c in resp.json().get("containers", [])
                    ]
        except Exception:
            pass
        return []

    results = await asyncio.gather(*[_fetch(n) for n in compute])
    all_containers = [c for sub in results for c in sub][:8]
    return templates.TemplateResponse(
        request=request,
        name="dashboard_containers.html",
        context={"containers": all_containers},
    )


@router.get("/api/dashboard/runbooks", response_class=HTMLResponse)
async def dashboard_runbooks_panel(request: Request) -> HTMLResponse:
    """Last 5 runbook jobs."""
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse("", status_code=403)
    jobs = database.list_runbook_jobs(5)
    for j in jobs:
        j["rel_time"] = _rel_time(j.get("created_at"))
    return templates.TemplateResponse(
        request=request,
        name="dashboard_runbooks.html",
        context={"jobs": jobs},
    )


@router.get("/api/dashboard/activity", response_class=HTMLResponse)
async def dashboard_activity(request: Request) -> HTMLResponse:
    """Last 8 audit log entries as an HTML fragment."""
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse("", status_code=403)
    rows = database.get_recent_audit_entries(8)
    for row in rows:
        row["rel_time"] = _rel_time(row.get("timestamp"))
    return templates.TemplateResponse(
        request=request,
        name="dashboard_activity.html",
        context={"rows": rows},
    )
