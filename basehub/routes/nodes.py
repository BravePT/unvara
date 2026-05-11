"""Nodes routes — list, table, card, detail, delete, onboarding add, job progress/log."""

import asyncio
import logging
import re
import secrets
import subprocess
import time as _time
from html import escape
from pathlib import Path

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

from core import database
from core.heartbeat import check_nodes
from core.onboarding import (
    run_onboarding,
    get_job as get_onboarding_job,
    _push_peer_secrets as _push_peer_secrets_to_peers,
)
from core import preflight as preflight_mod
from core import hmac_auth
from config import BASEHUB_PORT, WG_CONF, _load_config
from cluster_state import _push_cluster_state_to_peers
from hmac_mw import _request_ip, _sign_request
from node_info import (
    _async_client,
    _collect_node_info,
    _get_node_stubs,
    _has_ssh_key,
    _primary_ip,
    _process_list,
    _remove_known_host,
    _system_snapshot,
)
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()


_NODE_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9\-]{0,10}[a-z0-9]$")
_JOB_ID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Short-lived server-side store for pending onboarding state.
# Keeps the root password off the client (preflight warning re-submit flow).
_PENDING_ONBOARDS: dict[str, tuple[str, str, str, str, float]] = {}
_PENDING_TTL = 600  # 10 minutes


def _store_pending(ip: str, password: str, node_name: str, role: str) -> str:
    now = _time.monotonic()
    # Lazy cleanup of expired entries
    expired = [k for k, v in list(_PENDING_ONBOARDS.items()) if now > v[4]]
    for k in expired:
        _PENDING_ONBOARDS.pop(k, None)
    token = secrets.token_urlsafe(32)
    _PENDING_ONBOARDS[token] = (ip, password, node_name, role, now + _PENDING_TTL)
    return token


def _pop_pending(token: str) -> tuple[str, str, str, str] | None:
    if not token:
        return None
    entry = _PENDING_ONBOARDS.pop(token, None)
    if entry is None:
        return None
    ip, password, node_name, role, expires = entry
    if _time.monotonic() > expires:
        return None
    return ip, password, node_name, role


@router.get("/nodes/check-name")
async def nodes_check_name(name: str) -> dict:
    try:
        existing = database.get_nodes()
        taken = {n["name"] for n in existing}
    except Exception:
        taken = set()
    if name in taken:
        return {"available": False, "reason": "name already taken"}
    return {"available": True}


@router.get("/nodes", response_class=HTMLResponse)
async def nodes_page(request: Request) -> HTMLResponse:
    nodes = _get_node_stubs()
    return templates.TemplateResponse(
        request=request,
        name="nodes.html",
        context={
            "nodes": nodes,
            "session": getattr(request.state, "session_user", {}),
        },
    )


@router.get("/nodes/table", response_class=HTMLResponse)
async def nodes_table(request: Request) -> HTMLResponse:
    node_records: list[dict] = []
    try:
        for n in database.get_nodes():
            if n.get("ip"):
                node_records.append({
                    "name":  n["name"],
                    "ip":    n["ip"],
                    "role":  n.get("role", "compute"),
                    "wg_ip": n.get("wg_ip") or "",
                })
    except Exception:
        pass
    statuses: dict[str, str] = {}
    if node_records:
        statuses = await asyncio.to_thread(check_nodes, node_records, BASEHUB_PORT)
    nodes = [
        {
            "name":   n["name"],
            "ip":     n["ip"],
            "role":   n["role"],
            "status": statuses.get(n["ip"], "unreachable"),
        }
        for n in node_records
    ]
    return templates.TemplateResponse(
        request=request,
        name="nodes_table.html",
        context={"nodes": nodes},
    )


@router.get("/nodes/{node_name}/card", response_class=HTMLResponse)
async def node_card(request: Request, node_name: str) -> HTMLResponse:
    """Return the live node card fragment for a single node.

    Called by HTMX on initial page load and every 10 s thereafter.
    The returned card div contains its own hx-trigger so it keeps refreshing.
    """
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse(
            '<div class="node-card"><p class="msg-err">Invalid node name.</p></div>',
            status_code=400,
        )

    # Look up record — DB first, config.json fallback
    record: dict | None = None
    try:
        row = database.get_node_by_name(node_name)
        if row:
            record = {
                "name":      row["name"],
                "ip":        row["ip"],
                "role":      row.get("role", "compute"),
                "wg_ip":     row.get("wg_ip") or "",
                "is_leader": bool(row.get("is_leader", False)),
            }
    except Exception:
        pass
    if record is None:
        return HTMLResponse(
            '<div class="node-card"><p class="msg-err">Node not found.</p></div>',
            status_code=404,
        )

    local_name = _load_config().get("node_name", "")
    local_ip   = _primary_ip()
    is_local   = record["name"] == local_name or record["ip"] == local_ip

    node_data: dict
    is_leader = bool(record.get("is_leader", False))

    if is_local:
        from metrics import get_sparkline
        info = _collect_node_info()
        node_data = {
            "name":            info.node_name,
            "ip":              info.ip,
            "role":            info.role,
            "reachable":       True,
            "is_local":        True,
            "is_leader":       is_leader,
            "cpu_percent":     info.cpu_percent,
            "ram":             info.ram.model_dump(),
            "disk":            info.disk.model_dump(),
            "uptime":          info.uptime,
            "version":         info.version,
            "sparkline":       get_sparkline(info.node_name),
            "docker_installed": info.docker_installed,
            "container_count": info.container_count,
        }
    else:
        fetch_ip = record.get("wg_ip") or record["ip"]
        try:
            headers = _sign_request("GET", "/node")
            async with _async_client(fetch_ip, 3.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/node",
                    headers=headers,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    node_data = {
                        "name":            record["name"],
                        "ip":              record["ip"],
                        "role":            data.get("role", record["role"]),
                        "reachable":       True,
                        "is_local":        False,
                        "is_leader":       is_leader,
                        "cpu_percent":     data.get("cpu_percent"),
                        "ram":             data.get("ram"),
                        "disk":            data.get("disk"),
                        "uptime":          data.get("uptime"),
                        "version":         data.get("version", "unknown"),
                        "sparkline":       data.get("sparkline", []),
                        "docker_installed": data.get("docker_installed", False),
                        "container_count": data.get("container_count", 0),
                    }
                else:
                    raise ValueError(f"HTTP {resp.status_code}")
        except Exception:
            node_data = {
                "name":            record["name"],
                "ip":              record["ip"],
                "role":            record["role"],
                "reachable":       False,
                "is_local":        False,
                "is_leader":       is_leader,
                "cpu_percent":     None,
                "ram":             None,
                "disk":            None,
                "uptime":          None,
                "version":         "unknown",
                "sparkline":       [],
                "docker_installed": False,
                "container_count": 0,
            }

    from config import _load_version
    return templates.TemplateResponse(
        request=request,
        name="node_card_fragment.html",
        context={"node": node_data, "current_version": _load_version()},
    )


@router.get("/api/node/diagnostics")
async def api_node_diagnostics() -> JSONResponse:
    """Return process list, system snapshot, and all containers for this node (HMAC)."""
    from core.docker_ops import list_containers
    return JSONResponse({
        "processes":  _process_list(),
        "system":     _system_snapshot(),
        "containers": list_containers(),
    })


@router.get("/nodes/{node_name}/diagnostics", response_class=HTMLResponse)
async def node_diagnostics(request: Request, node_name: str) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse("", status_code=403)
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)

    local_name = _load_config().get("node_name", "")
    if node_name == local_name:
        from core.docker_ops import list_containers
        data = {
            "processes":  _process_list(),
            "system":     _system_snapshot(),
            "containers": list_containers(),
        }
    else:
        node = None
        try:
            node = database.get_node_by_name(node_name)
        except Exception:
            pass
        if node is None:
            return HTMLResponse('<p class="msg-err">Node not found.</p>', status_code=404)
        fetch_ip = node.get("wg_ip") or node["ip"]
        try:
            headers = _sign_request("GET", "/api/node/diagnostics")
            async with _async_client(fetch_ip, 8.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/api/node/diagnostics",
                    headers=headers,
                )
                if resp.status_code != 200:
                    return HTMLResponse('<p class="msg-err">Diagnostics fetch failed.</p>')
                data = resp.json()
        except Exception as exc:
            return HTMLResponse(f'<p class="msg-err">Error: {escape(str(exc))}</p>')

    return templates.TemplateResponse(
        request=request,
        name="node_diagnostics_fragment.html",
        context={"data": data, "node_name": node_name},
    )


@router.get("/nodes/{node_name}", response_class=HTMLResponse)
async def node_detail(request: Request, node_name: str) -> HTMLResponse:
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)

    # Look up node record — DB first, config.json fallback
    node: dict | None = None
    try:
        node = database.get_node_by_name(node_name)
    except Exception:
        pass

    if node is None:
        return HTMLResponse(
            '<div style="padding:40px;"><p class="msg-err">Node not found.</p>'
            '<a href="/nodes" style="color:#58a6ff;">← Back to Nodes</a></div>',
            status_code=404,
        )

    # Format timestamps for display
    def _fmt_ts(ts) -> str:
        if ts is None:
            return "—"
        return ts.strftime("%Y-%m-%d %H:%M UTC") if hasattr(ts, "strftime") else str(ts)

    node["registered_at"] = _fmt_ts(node.get("registered_at"))
    node["last_seen"]      = _fmt_ts(node.get("last_seen"))

    # Fetch live data — skip HTTP for the local node
    live: dict | None = None
    reachable = False
    if node["name"] == _load_config().get("node_name"):
        live = _collect_node_info().model_dump()
        reachable = True
    else:
        try:
            fetch_ip = node.get("wg_ip") or node["ip"]
            headers = _sign_request("GET", "/node")
            async with _async_client(fetch_ip, 5.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/node",
                    headers=headers,
                )
                if resp.status_code == 200:
                    live = resp.json()
                    reachable = True
        except Exception:
            pass

    # Latest onboarding job ID
    job_id: str | None = None
    try:
        job_id = database.get_latest_job_for_node(node_name)
    except Exception:
        pass

    runbook_count = database.get_runbook_count_for_node(node_name)

    return templates.TemplateResponse(
        request=request,
        name="node_detail.html",
        context={
            "node":          node,
            "live":          live,
            "reachable":     reachable,
            "job_id":        job_id,
            "runbook_count": runbook_count,
            "session":       getattr(request.state, "session_user", {}),
        },
    )


@router.delete("/nodes/{node_name}", response_class=HTMLResponse)
async def node_delete(request: Request, node_name: str) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)

    # Look up the node — refuse to delete a live node
    node: dict | None = None
    try:
        node = database.get_node_by_name(node_name)
    except Exception:
        pass

    if node is None:
        return HTMLResponse('<p class="msg-err">Node not found.</p>', status_code=404)

    # Live reachability check — don't trust the DB status field (may be stale)
    is_local = node.get("name") == _load_config().get("node_name")
    reachable = False
    if is_local:
        reachable = True
    else:
        try:
            fetch_ip = node.get("wg_ip") or node.get("ip", "")
            if fetch_ip:
                headers = _sign_request("GET", "/health")
                async with _async_client(fetch_ip, 3.0) as client:
                    resp = await client.get(
                        f"http://{fetch_ip}:{BASEHUB_PORT}/health",
                        headers=headers,
                    )
                    reachable = resp.status_code == 200
        except Exception:
            pass

    if reachable:
        return HTMLResponse(
            '<p class="msg-err">Cannot remove an alive node.</p>',
            status_code=400,
        )

    # Remove WireGuard peer if a public key is registered
    wg_public_key = node.get("wg_public_key", "") or ""
    if wg_public_key.strip():
        try:
            pubkey = wg_public_key.strip()
            await asyncio.to_thread(
                subprocess.run,
                ["sudo", "/usr/bin/wg", "set", "wg0", "peer", pubkey, "remove"],
                check=False,
                capture_output=True,
            )
            # Remove peer block from wg0.conf directly — no wg-quick save (it resets to root:root 600)
            for _cmd in (
                ["sudo", "/bin/chown", "root:unvara", "/etc/wireguard/wg0.conf"],
                ["sudo", "/bin/chmod", "660", "/etc/wireguard/wg0.conf"],
            ):
                await asyncio.to_thread(
                    subprocess.run, _cmd, check=False, capture_output=True,
                )
            if WG_CONF.exists():
                content = WG_CONF.read_text()
                parts = re.split(r'(?=\n\[Peer\])', content)
                WG_CONF.write_text("".join(p for p in parts if pubkey not in p))
            logger.info(f"node_delete: WireGuard peer removed for {node_name}")
        except Exception as exc:
            logger.warning(f"node_delete: WireGuard peer removal failed for {node_name}: {exc}")

    # Remove SSH host key so re-onboarding the same IP works cleanly
    await asyncio.to_thread(_remove_known_host, node.get("ip", ""))

    # Remove from database
    try:
        database.delete_node(node_name)
    except Exception as exc:
        logger.warning(f"node_delete: DB delete failed for {node_name}: {exc}")

    # Remove the node's HMAC secret from DB and push the new map to peers
    try:
        database.delete_node_secret(node_name)
    except Exception as exc:
        logger.warning(f"node_delete: HMAC secret delete failed for {node_name}: {exc}")
    try:
        peer_map = hmac_auth.load_peer_secrets()
        if peer_map.pop(node_name, None) is not None:
            hmac_auth.save_peer_secrets(peer_map)
            await asyncio.to_thread(_push_peer_secrets_to_peers, peer_map, {node_name})
    except Exception as exc:
        logger.warning(f"node_delete: peer_secrets propagation failed: {exc}")

    actor = getattr(request.state, "session_user", {}).get("u", "unknown")
    database.log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="node_removed", target=node_name,
        details={"ip": node.get("ip", "")},
    )
    logger.info(f"node_delete: removed {node_name}")
    asyncio.create_task(_push_cluster_state_to_peers())
    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/nodes"
    return response


_VALID_ROLES = frozenset({"compute", "database", "backup", "vault"})


@router.post("/nodes/{node_name}/role", response_class=HTMLResponse)
async def node_set_role(
    request: Request,
    node_name: str,
    role: str = Form(...),
) -> HTMLResponse:
    session = getattr(request.state, "session_user", {})
    if session.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)
    if role not in _VALID_ROLES:
        return HTMLResponse('<p class="msg-err">Invalid role.</p>', status_code=400)

    node = database.get_node_by_name(node_name)
    if not node:
        return HTMLResponse('<p class="msg-err">Node not found.</p>', status_code=404)
    if node.get("is_leader"):
        return HTMLResponse('<p class="msg-err">Leader node role cannot be changed.</p>', status_code=400)

    prev_role = node.get("role", "")
    database.set_node_role(node_name, role)
    database.log_audit(
        actor=session.get("u", "unknown"),
        actor_ip=_request_ip(request),
        action="node_role_changed",
        target=node_name,
        details={"from": prev_role, "to": role},
    )
    logger.info(f"node_set_role: {node_name} {prev_role!r} → {role!r}")
    asyncio.create_task(_push_cluster_state_to_peers())
    return HTMLResponse(f'<p class="msg-ok">Role updated to <strong>{role}</strong>.</p>')


_STEP_DONE = {"ok", "changed", "failed", "skipped"}


def _normalize_job(raw) -> dict | None:
    """Normalise an OnboardingJob dataclass or a DB dict into a consistent template dict."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        steps = [
            {"name": s.get("step_name", ""), "status": s.get("status", "pending")}
            for s in raw.get("steps", [])
        ]
        return {
            "job_id":      str(raw.get("id", "")),
            "node_name":   raw.get("node_name", ""),
            "node_ip":     raw.get("node_ip", ""),
            "node_role":   raw.get("role", ""),
            "status":      raw.get("status", "unknown"),
            "error":       raw.get("error_message", "") or "",
            "steps":       steps,
            "steps_done":  sum(1 for s in steps if s["status"] in _STEP_DONE),
            "steps_total": len(steps),
        }
    # OnboardingJob dataclass
    steps = [{"name": s.step, "status": s.status} for s in raw.steps]
    return {
        "job_id":      raw.job_id,
        "node_name":   raw.node_name,
        "node_ip":     raw.node_ip,
        "node_role":   raw.node_role,
        "status":      raw.status,
        "error":       raw.error or "",
        "steps":       steps,
        "steps_done":  sum(1 for s in steps if s["status"] in _STEP_DONE),
        "steps_total": len(steps),
    }


@router.post("/nodes/add", response_class=HTMLResponse)
async def nodes_add(
    request: Request,
    ip: str = Form(""),
    password: str = Form(""),
    node_name: str = Form(""),
    role: str = Form(""),
    confirm_warnings: str = Form(""),
    pending_token: str = Form(""),
) -> HTMLResponse:
    session = getattr(request.state, "session_user", {})
    if session.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    if confirm_warnings == "yes":
        # Re-submission after reviewing preflight warnings — retrieve from server-side store
        pending = _pop_pending(pending_token)
        if pending is None:
            return HTMLResponse('<p class="msg-err">Session expired. Please try again.</p>')
        ip, password, node_name, role = pending
    else:
        # Initial submission — validate all required fields
        if not ip or not password or not node_name or not role:
            return HTMLResponse('<p class="msg-err">All fields are required.</p>')

    if not _has_ssh_key():
        return HTMLResponse('<p class="msg-err">No SSH key configured. Complete setup first.</p>')
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name. Use a–z, 0–9, hyphens, 2–12 chars.</p>')
    if role not in ("compute", "database", "backup", "vault"):
        return HTMLResponse(f'<p class="msg-err">Unknown role: {escape(role)}</p>')
    try:
        existing = [n for n in database.get_nodes() if n["name"] == node_name]
        if existing:
            return HTMLResponse(
                f'<p class="msg-err">Node "{node_name}" is already registered — '
                f'remove it first via the node detail page.</p>'
            )
    except Exception:
        pass

    actor = session.get("u", "unknown")

    # ── preflight ─────────────────────────────────────────────────────────
    # Skipped when the user explicitly confirms warnings from the previous round.
    if confirm_warnings != "yes":
        logger.info(f"Add node preflight: name={node_name!r} ip={ip!r}")
        result = await asyncio.to_thread(preflight_mod.run_preflight, ip, password)

        if result.error:
            database.log_audit(
                actor=actor, actor_ip=_request_ip(request),
                action="node_add_preflight_failed", target=node_name,
                details={"ip": ip, "role": role, "error": result.error}, success=False,
            )
            return templates.TemplateResponse(
                request=request,
                name="preflight_error.html",
                context={"error": result.error, "ip": ip},
            )

        if result.has_failures:
            database.log_audit(
                actor=actor, actor_ip=_request_ip(request),
                action="node_add_preflight_failed", target=node_name,
                details={
                    "ip": ip, "role": role,
                    "checks": [
                        {"name": c.name, "severity": c.severity, "message": c.message}
                        for c in result.checks
                    ],
                }, success=False,
            )
            return templates.TemplateResponse(
                request=request,
                name="preflight_failed.html",
                context={"checks": result.checks, "ip": ip},
            )

        if result.has_warnings:
            # Store credentials server-side; send only an opaque token to the client
            token = _store_pending(ip, password, node_name, role)
            return templates.TemplateResponse(
                request=request,
                name="preflight_warnings.html",
                context={
                    "checks": result.checks,
                    "ip": ip,
                    "pending_token": token,
                },
            )

    logger.info(f"Add node requested: name={node_name!r} ip={ip!r} role={role!r}")
    try:
        job_id = run_onboarding(ip, password, node_name, role)
    except Exception as exc:
        logger.error(f"Failed to start onboarding job: {exc}")
        database.log_audit(
            actor=actor, actor_ip=_request_ip(request),
            action="node_add_started", target=node_name,
            details={"ip": ip, "role": role, "error": str(exc)}, success=False,
        )
        return HTMLResponse(f'<p class="msg-err">Failed to start onboarding: {escape(str(exc))}</p>')
    database.log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="node_add_started", target=node_name,
        details={"ip": ip, "role": role, "job_id": job_id},
    )
    return HTMLResponse(
        f'<div id="onboarding-progress"'
        f' hx-get="/nodes/job/{job_id}/progress"'
        f' hx-trigger="load"'
        f' hx-swap="outerHTML">'
        f'<p>Starting onboarding...</p>'
        f'</div>'
    )


@router.get("/nodes/job/{job_id}/progress", response_class=HTMLResponse)
async def nodes_job_progress(request: Request, job_id: str) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse("", status_code=403)
    raw = await asyncio.to_thread(get_onboarding_job, job_id)
    job = _normalize_job(raw)
    if job is None:
        return HTMLResponse(f'<p class="msg-err">Job {escape(job_id)} not found.</p>')
    return templates.TemplateResponse(
        request=request,
        name="nodes_progress.html",
        context={"job": job},
    )


@router.get("/nodes/job/{job_id}/log", response_class=HTMLResponse)
async def nodes_job_log(request: Request, job_id: str) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse("", status_code=403)
    if not _JOB_ID_PATTERN.match(job_id):
        return HTMLResponse('<pre class="job-log">Invalid job ID.</pre>', status_code=400)
    log_path = Path(f"/opt/unvara/logs/onboard-{job_id}.log")
    if not log_path.exists():
        return HTMLResponse('<pre class="job-log">Log file not found.</pre>', status_code=404)
    content = log_path.read_text(errors="replace")
    return HTMLResponse(f'<pre class="job-log">{escape(content)}</pre>')
