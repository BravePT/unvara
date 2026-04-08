"""BaseHub HTTP server — node status and health endpoints."""

import asyncio
import json
import logging
import platform
import re
import socket
import time
from pathlib import Path

if not Path("core/heartbeat.py").exists():
    print("error: server.py must be run from the highcloud/basehub/ directory.")
    print("  correct: cd highcloud/basehub && python server.py")
    raise SystemExit(1)

import psutil
import uvicorn
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from core.heartbeat import check_nodes

logger = logging.getLogger(__name__)

HOST = "0.0.0.0"
PORT = 7700
NODE_ROLE = "compute"
KNOWN_NODE_IPS: list[str] = ["127.0.0.1"]
BASEHUB_PORT = 7700
CONFIG_PATH = Path("/opt/unvara/config.json")
_config_cache: dict = {}
_config_mtime: float = 0.0

_templates_path = Path(__file__).parent / "templates"
_static_path = Path(__file__).parent / "static"

app = FastAPI(title="Unvara BaseHub", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=_static_path), name="static")
templates = Jinja2Templates(directory=_templates_path)

# register a `min` filter so templates can do {{ value | min(100) }}
templates.env.filters["min"] = lambda value, cap: min(value, cap)


# ── response models ────────────────────────────────────────────────────────────

class RamInfo(BaseModel):
    used_gb: float
    total_gb: float
    percent: float


class DiskInfo(BaseModel):
    used_gb: float
    total_gb: float
    percent: float


class NodeStatus(BaseModel):
    ip: str
    status: str


class ClusterInfo(BaseModel):
    nodes: list[NodeStatus]


class NodeInfo(BaseModel):
    node_name: str
    hostname: str
    ip: str
    os: str
    arch: str
    uptime: str
    cpu_percent: float
    ram: RamInfo
    disk: DiskInfo
    role: str


# ── helpers ────────────────────────────────────────────────────────────────────

def _load_config() -> dict:
    global _config_cache, _config_mtime
    if not CONFIG_PATH.exists():
        return {}
    mtime = CONFIG_PATH.stat().st_mtime
    if mtime != _config_mtime:
        with CONFIG_PATH.open() as f:
            _config_cache = json.load(f)
        _config_mtime = mtime
    return _config_cache


def _primary_ip() -> str:
    for addrs in psutil.net_if_addrs().values():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                return addr.address
    return "127.0.0.1"


def _format_uptime(boot_time: float) -> str:
    total_seconds = int(time.time() - boot_time)
    days, remainder = divmod(total_seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, seconds = divmod(remainder, 60)
    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    return f"{hours}h {minutes}m {seconds}s"


def _collect_node_info() -> NodeInfo:
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    config = _load_config()
    return NodeInfo(
        node_name=config.get("node_name", "basehub"),
        hostname=socket.gethostname(),
        ip=_primary_ip(),
        os=f"{platform.system()} {platform.release()}",
        arch=platform.machine(),
        uptime=_format_uptime(psutil.boot_time()),
        cpu_percent=psutil.cpu_percent(interval=None),
        ram=RamInfo(
            used_gb=round(ram.used / 1024 ** 3, 2),
            total_gb=round(ram.total / 1024 ** 3, 2),
            percent=ram.percent,
        ),
        disk=DiskInfo(
            used_gb=round(disk.used / 1024 ** 3, 2),
            total_gb=round(disk.total / 1024 ** 3, 2),
            percent=disk.percent,
        ),
        role=config.get("role", NODE_ROLE),
    )


async def _collect_cluster() -> ClusterInfo:
    config = _load_config()
    node_ips = [n["ip"] for n in config.get("known_nodes", []) if n.get("ip")]
    if not node_ips:
        node_ips = KNOWN_NODE_IPS
    logger.info(f"check_nodes called with: {node_ips!r}")
    results = await asyncio.to_thread(check_nodes, node_ips, BASEHUB_PORT)
    nodes = [NodeStatus(ip=ip, status=status) for ip, status in results.items()]
    return ClusterInfo(nodes=sorted(nodes, key=lambda n: n.ip))


# ── routes ─────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def root(request: Request) -> HTMLResponse:
    node_data = _collect_node_info()
    cluster = await _collect_cluster()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "node": node_data.model_dump(),
            "cluster": cluster.model_dump(),
        },
    )


@app.get("/dashboard/fragment", response_class=HTMLResponse)
async def dashboard_fragment(request: Request) -> HTMLResponse:
    node_data = _collect_node_info()
    cluster = await _collect_cluster()
    return templates.TemplateResponse(
        request=request,
        name="dashboard_fragment.html",
        context={
            "node": node_data.model_dump(),
            "cluster": cluster.model_dump(),
        },
    )


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/node", response_model=NodeInfo)
async def node() -> NodeInfo:
    return _collect_node_info()


@app.get("/cluster", response_model=ClusterInfo)
async def cluster() -> ClusterInfo:
    return await _collect_cluster()


_NODE_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9\-]{0,10}[a-z0-9]$")


@app.get("/nodes/check-name")
async def nodes_check_name(name: str) -> dict:
    config = _load_config()
    taken = {n.get("name") for n in config.get("known_nodes", [])}
    if name in taken:
        return {"available": False, "reason": "name already taken"}
    return {"available": True}


@app.get("/nodes", response_class=HTMLResponse)
async def nodes_page(request: Request) -> HTMLResponse:
    config = _load_config()
    known = config.get("known_nodes", [])
    ips = [n["ip"] for n in known if n.get("ip")]
    statuses: dict[str, str] = {}
    if ips:
        statuses = await asyncio.to_thread(check_nodes, ips, BASEHUB_PORT)
    nodes = [
        {
            "name": n.get("name", ""),
            "ip": n.get("ip", ""),
            "role": n.get("role", "compute"),
            "status": statuses.get(n.get("ip", ""), "unreachable"),
        }
        for n in known
    ]
    return templates.TemplateResponse(
        request=request,
        name="nodes.html",
        context={"nodes": nodes},
    )


@app.get("/nodes/table", response_class=HTMLResponse)
async def nodes_table(request: Request) -> HTMLResponse:
    config = _load_config()
    known = config.get("known_nodes", [])
    ips = [n["ip"] for n in known if n.get("ip")]
    statuses: dict[str, str] = {}
    if ips:
        statuses = await asyncio.to_thread(check_nodes, ips, BASEHUB_PORT)
    nodes = [
        {
            "name": n.get("name", ""),
            "ip": n.get("ip", ""),
            "role": n.get("role", "compute"),
            "status": statuses.get(n.get("ip", ""), "unreachable"),
        }
        for n in known
    ]
    return templates.TemplateResponse(
        request=request,
        name="nodes_table.html",
        context={"nodes": nodes},
    )


@app.post("/nodes/add", response_class=HTMLResponse)
async def nodes_add(
    ip: str = Form(...),
    password: str = Form(...),
    node_name: str = Form(...),
    role: str = Form(...),
) -> HTMLResponse:
    if not _NODE_NAME_PATTERN.match(node_name):
        return HTMLResponse('<p class="msg-err">Invalid node name. Use a–z, 0–9, hyphens, 2–12 chars.</p>')
    if role not in ("compute", "database", "backup"):
        return HTMLResponse(f'<p class="msg-err">Unknown role: {role}</p>')
    logger.info(f"Add node requested: name={node_name!r} ip={ip!r} role={role!r}")
    return HTMLResponse(f'<p class="msg-ok">Node {node_name} ({ip}) accepted.</p>')


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    logger.info(f"Starting BaseHub server on {HOST}:{PORT}")
    uvicorn.run(app, host=HOST, port=PORT)
