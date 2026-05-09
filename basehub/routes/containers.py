"""Container lifecycle routes — deploy, start/stop/restart/remove, inter-node API."""

import asyncio
import json
import logging
import re
from html import escape
from pathlib import Path

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from config import BASEHUB_PORT, _load_config
from core import database
from core import docker_ops
from hmac_mw import _request_ip, _sign_request, _require_leader_peer
from node_info import _async_client
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()

_NODE_NAME_RE = re.compile(r"^[a-z][a-z0-9\-]{0,10}[a-z0-9]$")

# Docker input validation
_DOCKER_IMAGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-_./:@]*$")
_CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_\-.]*$")
_PORT_MAPPING_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:)?\d{1,5}:\d{1,5}(/(tcp|udp))?$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_VALID_RESTART = frozenset({"no", "always", "unless-stopped", "on-failure"})
_VOLUME_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_BLOCKED_VOLUME_PREFIXES = (
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/opt/unvara",
    "/run/unvara",
    "/var/run/docker.sock",
    "/",
)


def _validate_volume_source(volume: str) -> str | None:
    """Validate a Docker -v source, allowing named volumes and safe bind paths."""
    source = volume.split(":", 1)[0].strip()
    if not source:
        return f"Invalid volume mount: {volume!r}"

    if source.startswith("~"):
        return "Volume host path must be absolute; '~' is not allowed"

    # No slash means a Docker named volume, not a host path.
    if "/" not in source:
        if not _VOLUME_NAME_RE.match(source):
            return f"Invalid Docker volume name: {source!r}"
        return None

    if not source.startswith("/"):
        return "Relative host volume paths are not allowed"

    try:
        host_path = Path(source).resolve(strict=False)
    except Exception:
        return f"Invalid host volume path: {source!r}"

    for blocked in _BLOCKED_VOLUME_PREFIXES:
        blocked_path = Path(blocked)
        # `/` must only match an exact root mount — every absolute path is
        # "relative to" `/`, so the descendant check would reject all host binds.
        if blocked == "/":
            if host_path == blocked_path:
                return "Volume mount to / is not allowed"
            continue
        if host_path == blocked_path or host_path.is_relative_to(blocked_path):
            return f"Volume mount to {blocked} is not allowed"
    return None


def _validate_deploy_inputs(
    image: str,
    name: str | None,
    ports: list[str],
    env_vars: list[str],
    volumes: list[str],
    restart_policy: str,
) -> str | None:
    """Return an error message, or None if all inputs are valid."""
    if not image or not _DOCKER_IMAGE_RE.match(image) or len(image) > 256:
        return f"Invalid image name: {image!r}"
    if name and (not _CONTAINER_NAME_RE.match(name) or len(name) > 128):
        return f"Invalid container name: {name!r}"
    for p in ports:
        if not _PORT_MAPPING_RE.match(p):
            return f"Invalid port mapping: {p!r} — expected HOST:CONTAINER or HOST:CONTAINER/tcp"
    for e in env_vars:
        if not _ENV_KEY_RE.match(e):
            return f"Invalid env var: {e!r} — expected KEY=VALUE"
    for v in volumes:
        if err := _validate_volume_source(v):
            return err
    if restart_policy not in _VALID_RESTART:
        return f"Invalid restart policy: {restart_policy!r}"
    return None


def _compute_targets() -> list[dict]:
    """Return non-leader compute nodes from DB."""
    try:
        return [
            n for n in database.get_nodes()
            if n.get("role") == "compute" and not n.get("is_leader")
        ]
    except Exception:
        return []


async def _fetch_containers(node: dict) -> tuple[str, list[dict]]:
    """Fetch container list from a node via inter-node API."""
    fetch_ip = node.get("wg_ip") or node["ip"]
    try:
        headers = _sign_request("GET", "/api/containers")
        async with _async_client(fetch_ip, 5.0) as client:
            resp = await client.get(
                f"http://{fetch_ip}:{BASEHUB_PORT}/api/containers",
                headers=headers,
            )
            if resp.status_code == 200:
                return node["name"], resp.json().get("containers", [])
    except Exception as exc:
        logger.warning(f"containers: fetch failed for {node['name']}: {exc}")
    return node["name"], []


async def _pick_auto_target(nodes: list[dict]) -> dict | None:
    """Pick compute node with lowest weighted score (CPU 30%, RAM 40%, disk 30%).
    Hard floor: disqualify (return None score) if disk > 85% or RAM > 90%.
    Unreachable nodes score 100.0 and act as last-resort fallback.
    Tie-break order: score → 1m load average → alphabetical name.
    Returns None only when every reachable node fails the hard floor."""
    if not nodes:
        return None

    async def _score(node: dict) -> tuple[dict, float | None, float]:
        fetch_ip = node.get("wg_ip") or node["ip"]
        try:
            headers = _sign_request("GET", "/node")
            async with _async_client(fetch_ip, 3.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/node",
                    headers=headers,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    cpu  = float(data.get("cpu_percent") or 0.0)
                    mem  = float((data.get("ram") or {}).get("percent") or 0.0)
                    disk = float((data.get("disk") or {}).get("percent") or 0.0)
                    load = float(data.get("load_avg_1m") or 0.0)
                    if disk > 85.0 or mem > 90.0:
                        logger.info(
                            f"auto-placement: {node['name']} disqualified "
                            f"(disk={disk:.1f}%, mem={mem:.1f}%)"
                        )
                        return node, None, load  # hard floor — explicitly disqualified
                    return node, cpu * 0.3 + mem * 0.4 + disk * 0.3, load
        except Exception:
            pass
        logger.info(f"auto-placement: {node['name']} unreachable, using as fallback")
        # Sentinel high load so unreachable nodes lose tie-breaks against responsive ones
        return node, 100.0, 999.0

    results = await asyncio.gather(*[_score(n) for n in nodes])
    eligible = [(n, s, l) for n, s, l in results if s is not None]
    if not eligible:
        return None
    return min(eligible, key=lambda x: (x[1], x[2], x[0]["name"]))[0]


async def _proxy(
    node: dict, path: str, method: str = "POST", body: bytes = b"", timeout: float = 15.0
) -> tuple[bool, str]:
    """Forward a lifecycle action to a node's inter-node API."""
    fetch_ip = node.get("wg_ip") or node["ip"]
    try:
        headers = _sign_request(method, path, body)
        extra = {"content-type": "application/json"} if body else {}
        async with _async_client(fetch_ip, timeout) as client:
            if method == "DELETE":
                resp = await client.delete(
                    f"http://{fetch_ip}:{BASEHUB_PORT}{path}",
                    headers={**headers, **extra},
                )
            else:
                resp = await client.post(
                    f"http://{fetch_ip}:{BASEHUB_PORT}{path}",
                    content=body,
                    headers={**headers, **extra},
                )
        ok = resp.status_code in (200, 204)
        try:
            data = resp.json()
            msg = data.get("message") or data.get("error") or ""
        except Exception:
            msg = ""
        return ok, msg
    except Exception as exc:
        return False, str(exc)


# ── inter-node API (HMAC) ──────────────────────────────────────────────────────

@router.get("/api/containers")
async def api_list() -> JSONResponse:
    return JSONResponse({"containers": docker_ops.list_containers()})


@router.post("/api/containers")
async def api_deploy(request: Request) -> JSONResponse:
    if (err := _require_leader_peer(request)):
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    image = (body.get("image") or "").strip()
    name = (body.get("name") or "").strip() or None
    ports    = [p for p in (body.get("ports") or []) if str(p).strip()]
    env_vars = [e for e in (body.get("env_vars") or []) if str(e).strip()]
    volumes  = [v for v in (body.get("volumes") or []) if str(v).strip()]
    rp = (body.get("restart_policy") or "no").strip()

    err = _validate_deploy_inputs(image, name, ports, env_vars, volumes, rp)
    if err:
        return JSONResponse({"error": err}, status_code=400)

    ok, result = docker_ops.deploy(image, name, ports, env_vars, volumes, rp)
    if ok:
        return JSONResponse({"message": result})
    return JSONResponse({"error": result}, status_code=500)


@router.post("/api/containers/{name}/start")
async def api_start(request: Request, name: str) -> JSONResponse:
    if (err := _require_leader_peer(request)):
        return err
    ok, msg = docker_ops.start(name)
    return JSONResponse({"message": msg} if ok else {"error": msg}, status_code=200 if ok else 500)


@router.post("/api/containers/{name}/stop")
async def api_stop(request: Request, name: str) -> JSONResponse:
    if (err := _require_leader_peer(request)):
        return err
    ok, msg = docker_ops.stop(name)
    return JSONResponse({"message": msg} if ok else {"error": msg}, status_code=200 if ok else 500)


@router.post("/api/containers/{name}/restart")
async def api_restart(request: Request, name: str) -> JSONResponse:
    if (err := _require_leader_peer(request)):
        return err
    ok, msg = docker_ops.restart(name)
    return JSONResponse({"message": msg} if ok else {"error": msg}, status_code=200 if ok else 500)


@router.delete("/api/containers/{name}")
async def api_remove(request: Request, name: str) -> JSONResponse:
    if (err := _require_leader_peer(request)):
        return err
    ok, msg = docker_ops.remove(name, force=True)
    return JSONResponse({"message": msg} if ok else {"error": msg}, status_code=200 if ok else 500)


# ── browser routes (session) ───────────────────────────────────────────────────

@router.get("/containers", response_class=HTMLResponse)
async def containers_page(request: Request) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)
    targets = _compute_targets()
    results = await asyncio.gather(*[_fetch_containers(n) for n in targets])
    node_containers = dict(results)
    return templates.TemplateResponse(
        request=request,
        name="containers.html",
        context={
            "compute_nodes":   targets,
            "node_containers": node_containers,
        },
    )


@router.post("/containers/deploy", response_class=HTMLResponse)
async def containers_deploy(
    request:        Request,
    image:          str = Form(""),
    name:           str = Form(""),
    ports:          str = Form(""),
    env_vars:       str = Form(""),
    volumes:        str = Form(""),
    restart_policy: str = Form("no"),
    placement:      str = Form("auto"),
    target_node:    str = Form(""),
) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    image = image.strip()
    if not image:
        return HTMLResponse('<p class="msg-err">Image name is required.</p>')

    targets = _compute_targets()
    if not targets:
        return HTMLResponse('<p class="msg-err">No compute nodes available for deployment.</p>')

    node: dict | None = None
    if placement == "pin" and target_node:
        node = next((n for n in targets if n["name"] == target_node), None)
        if node is None:
            return HTMLResponse('<p class="msg-err">Selected node is not a valid compute target.</p>')
    else:
        node = await _pick_auto_target(targets)

    if node is None:
        return HTMLResponse('<p class="msg-err">No suitable node — all compute nodes exceed resource limits (disk &gt; 85% or RAM &gt; 90%). Free up space before deploying.</p>')

    parsed_ports    = [p for p in ports.splitlines() if p.strip()]
    parsed_env_vars = [e for e in env_vars.splitlines() if e.strip()]
    parsed_volumes  = [v for v in volumes.splitlines() if v.strip()]
    parsed_name     = name.strip() or None

    err = _validate_deploy_inputs(
        image, parsed_name, parsed_ports, parsed_env_vars, parsed_volumes, restart_policy,
    )
    if err:
        return HTMLResponse(f'<p class="msg-err">{escape(err)}</p>')

    payload = json.dumps({
        "image":          image,
        "name":           parsed_name,
        "ports":          parsed_ports,
        "env_vars":       parsed_env_vars,
        "volumes":        parsed_volumes,
        "restart_policy": restart_policy,
    }).encode()

    ok, msg = await _proxy(node, "/api/containers", method="POST", body=payload, timeout=120.0)

    actor = getattr(request.state, "session_user", {}).get("u", "unknown")
    database.log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="container_deployed",
        target=f"{node['name']}:{image}",
        details={"name": name or "(auto)", "node": node["name"], "image": image},
        success=ok,
    )

    if ok:
        resp = HTMLResponse(f'<p class="msg-ok">Deployed on <strong>{escape(node["name"])}</strong>.</p>')
        resp.headers["HX-Redirect"] = "/containers"
        return resp
    if "timeout" in msg.lower() or "timed out" in msg.lower():
        return HTMLResponse(
            f'<p class="msg-err">Deploy status unknown on <strong>{escape(node["name"])}</strong>'
            f' — the request timed out but the container may have started. Check the container list.</p>'
        )
    return HTMLResponse(f'<p class="msg-err">Deploy failed on {escape(node["name"])}: {escape(msg)}</p>')


async def _lifecycle(
    request: Request, node_name: str, container_name: str, action: str
) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)
    if not _NODE_NAME_RE.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)

    node = next((n for n in _compute_targets() if n["name"] == node_name), None)
    if node is None:
        return HTMLResponse('<p class="msg-err">Node not found or not a compute target.</p>', status_code=404)

    if action == "remove":
        ok, msg = await _proxy(node, f"/api/containers/{container_name}", method="DELETE")
    else:
        ok, msg = await _proxy(node, f"/api/containers/{container_name}/{action}")

    actor = getattr(request.state, "session_user", {}).get("u", "unknown")
    database.log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action=f"container_{action}",
        target=f"{node_name}:{container_name}",
        success=ok,
    )

    if ok:
        resp = HTMLResponse("")
        resp.headers["HX-Refresh"] = "true"
        return resp
    return HTMLResponse(f'<p class="msg-err">{action.capitalize()} failed: {escape(msg)}</p>')


@router.post("/containers/{node_name}/{container_name}/start", response_class=HTMLResponse)
async def container_start(request: Request, node_name: str, container_name: str) -> HTMLResponse:
    return await _lifecycle(request, node_name, container_name, "start")


@router.post("/containers/{node_name}/{container_name}/stop", response_class=HTMLResponse)
async def container_stop(request: Request, node_name: str, container_name: str) -> HTMLResponse:
    return await _lifecycle(request, node_name, container_name, "stop")


@router.post("/containers/{node_name}/{container_name}/restart", response_class=HTMLResponse)
async def container_restart(request: Request, node_name: str, container_name: str) -> HTMLResponse:
    return await _lifecycle(request, node_name, container_name, "restart")


@router.delete("/containers/{node_name}/{container_name}", response_class=HTMLResponse)
async def container_remove(request: Request, node_name: str, container_name: str) -> HTMLResponse:
    return await _lifecycle(request, node_name, container_name, "remove")


# ── inter-node detail + logs API (HMAC) ───────────────────────────────────────

@router.get("/api/containers/{name}/detail")
async def api_detail(name: str) -> JSONResponse:
    detail = docker_ops.inspect(name)
    container_stats = docker_ops.stats(name) if detail and detail.get("state") == "running" else {}
    if detail is None:
        return JSONResponse({"error": "container not found"}, status_code=404)
    return JSONResponse({"detail": detail, "stats": container_stats})


@router.get("/api/containers/{name}/logs")
async def api_logs(name: str, tail: int = 100) -> JSONResponse:
    return JSONResponse({"logs": docker_ops.logs(name, tail)})


# ── container detail page (browser) ───────────────────────────────────────────

async def _fetch_detail(node: dict, container_name: str) -> tuple[dict | None, dict]:
    """Fetch inspect + stats for a container from a node."""
    fetch_ip = node.get("wg_ip") or node["ip"]
    path = f"/api/containers/{container_name}/detail"
    try:
        headers = _sign_request("GET", path)
        async with _async_client(fetch_ip, 8.0) as client:
            resp = await client.get(
                f"http://{fetch_ip}:{BASEHUB_PORT}{path}",
                headers=headers,
            )
            if resp.status_code == 200:
                data = resp.json()
                return data.get("detail"), data.get("stats", {})
    except Exception as exc:
        logger.warning(f"container_detail: fetch failed for {node['name']}/{container_name}: {exc}")
    return None, {}


@router.get("/containers/{node_name}/{container_name}", response_class=HTMLResponse)
async def container_detail_page(
    request: Request, node_name: str, container_name: str
) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)
    if not _NODE_NAME_RE.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)

    try:
        node = database.get_node_by_name(node_name)
    except Exception:
        node = None
    if node is None:
        return HTMLResponse('<p class="msg-err">Node not found.</p>', status_code=404)

    local_name = _load_config().get("node_name", "")
    if node_name == local_name:
        detail = docker_ops.inspect(container_name)
        container_stats = docker_ops.stats(container_name) if detail and detail.get("state") == "running" else {}
    else:
        detail, container_stats = await _fetch_detail(node, container_name)

    if detail is None:
        return HTMLResponse(
            f'<div style="padding:40px;"><p class="msg-err">Container {escape(container_name)!r} not found on {escape(node_name)}.</p>'
            f'<a href="/containers" style="color:#58a6ff;">← Back to Containers</a></div>',
            status_code=404,
        )

    return templates.TemplateResponse(
        request=request,
        name="container_detail.html",
        context={
            "node_name": node_name,
            "container": detail,
            "stats":     container_stats,
        },
    )


@router.get("/containers/{node_name}/{container_name}/logs", response_class=HTMLResponse)
async def container_logs_fragment(
    request: Request, node_name: str, container_name: str, tail: int = 100
) -> HTMLResponse:
    if getattr(request.state, "session_user", {}).get("r") != "admin":
        return HTMLResponse("", status_code=403)
    if not _NODE_NAME_RE.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name.</p>', status_code=400)

    local_name = _load_config().get("node_name", "")
    if node_name == local_name:
        log_text = docker_ops.logs(container_name, tail)
    else:
        try:
            node = database.get_node_by_name(node_name)
        except Exception:
            node = None
        if node is None:
            log_text = "Node not found."
        else:
            fetch_ip = node.get("wg_ip") or node["ip"]
            path = f"/api/containers/{container_name}/logs"
            try:
                headers = _sign_request("GET", path)
                async with _async_client(fetch_ip, 10.0) as client:
                    resp = await client.get(
                        f"http://{fetch_ip}:{BASEHUB_PORT}{path}",
                        params={"tail": tail},
                        headers=headers,
                    )
                    log_text = resp.json().get("logs", "") if resp.status_code == 200 else "Failed to fetch logs."
            except Exception as exc:
                log_text = f"Error: {exc}"

    return HTMLResponse(f'<pre class="container-logs">{escape(log_text)}</pre>')
