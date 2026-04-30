"""Node info collectors, HTTP client, misc helpers."""

import asyncio
import logging
import os
import platform
import socket
import subprocess
import time

import httpx
import psutil
from fastapi import Request

from core import database
from core.heartbeat import check_nodes
from config import (
    BASEHUB_PORT,
    KNOWN_NODE_IPS,
    NODE_ROLE,
    _KNOWN_HOSTS,
    _load_config,
    _load_version,
)
from hmac_mw import _sign_request
from models import ClusterInfo, DiskInfo, NodeInfo, NodeStatus, RamInfo


logger = logging.getLogger(__name__)


def _async_client(target_ip: str, timeout: float) -> httpx.AsyncClient:
    """Return an AsyncClient that binds to the local WG interface for 10.99.x.x targets.

    Without binding, the kernel sends traffic to WireGuard addresses through the
    default gateway (eth0) instead of wg0, causing every remote node check to
    appear unreachable.  Binding to the local wg_ip forces correct routing.
    Falls back to an unbound client for public IPs or when WireGuard is not
    configured on this node.
    """
    local_wg_ip = _load_config().get("wg_ip", "")
    if local_wg_ip and target_ip.startswith("10.99."):
        return httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(local_address=local_wg_ip),
            timeout=timeout,
        )
    return httpx.AsyncClient(timeout=timeout)


def _remove_known_host(ip: str) -> None:
    """Remove the SSH host key for ip from the unvara user's known_hosts.

    Logs a warning but does not raise if the key is absent or the file missing.
    The server runs as the unvara user, so no sudo is needed.
    """
    if not ip:
        return
    try:
        result = subprocess.run(
            ["ssh-keygen", "-f", str(_KNOWN_HOSTS), "-R", ip],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            logger.info(f"_remove_known_host: removed entry for {ip}")
        else:
            logger.warning(f"_remove_known_host: ssh-keygen -R {ip}: {result.stderr.strip()}")
    except Exception as exc:
        logger.warning(f"_remove_known_host: failed for {ip}: {exc}")


def _has_ssh_key() -> bool:
    try:
        if database.count_active_ssh_keys() > 0:
            return True
    except Exception:
        pass
    return bool(_load_config().get("ssh_public_key", "").strip())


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


def _count_containers() -> int:
    try:
        from core.docker_ops import count_running
        return count_running()
    except Exception:
        return 0


def _detect_docker() -> tuple[bool, str | None]:
    try:
        result = subprocess.run(
            ["docker", "--version"],
            capture_output=True, text=True, timeout=3,
        )
        if result.returncode == 0:
            return True, result.stdout.strip()
    except Exception:
        pass
    return False, None


def _collect_node_info() -> NodeInfo:
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    config = _load_config()
    docker_installed, docker_version = _detect_docker()
    try:
        load_1m = round(os.getloadavg()[0], 2)
    except (AttributeError, OSError):
        load_1m = 0.0
    return NodeInfo(
        node_name=config.get("node_name", "basehub"),
        hostname=socket.gethostname(),
        ip=_primary_ip(),
        os=f"{platform.system()} {platform.release()}",
        arch=platform.machine(),
        uptime=_format_uptime(psutil.boot_time()),
        cpu_percent=psutil.cpu_percent(interval=None),
        load_avg_1m=load_1m,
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
        version=_load_version(),
        docker_installed=docker_installed,
        docker_version=docker_version,
        container_count=_count_containers() if docker_installed else 0,
    )


async def _collect_cluster() -> ClusterInfo:
    try:
        node_records = [n for n in database.get_nodes() if n.get("ip")]
    except Exception:
        node_records = []
    if not node_records:
        node_records = [{"ip": ip} for ip in KNOWN_NODE_IPS]
    logger.info(f"check_nodes called with: {[n['ip'] for n in node_records]!r}")
    results = await asyncio.to_thread(check_nodes, node_records, BASEHUB_PORT)

    # Persist heartbeat results to DB
    ip_to_name = {n["ip"]: n.get("name", "") for n in node_records if n.get("name")}
    for ip, status in results.items():
        name = ip_to_name.get(ip)
        if not name:
            continue
        try:
            if status == "alive":
                database.update_last_seen(name)
            else:
                database.mark_unreachable(name)
        except Exception:
            pass

    nodes = [NodeStatus(ip=ip, status=status) for ip, status in results.items()]
    return ClusterInfo(nodes=sorted(nodes, key=lambda n: n.ip))


async def _collect_all_nodes() -> list[dict]:
    """Fetch live status for every known cluster node. Local node always first."""
    local_ip   = _primary_ip()
    config     = _load_config()
    local_name = config.get("node_name", "")

    # Build deduplicated record list: DB first, config fills gaps
    seen_names: set[str] = set()
    all_records: list[dict] = []
    try:
        for n in database.get_nodes():
            all_records.append({
                "name":   n["name"],
                "ip":     n["ip"],
                "role":   n.get("role", "compute"),
                "wg_ip":  n.get("wg_ip") or "",
            })
            seen_names.add(n["name"])
    except Exception:
        pass
    # Ensure local node is present even on a fresh install
    if local_name and local_name not in seen_names:
        all_records.insert(0, {"name": local_name, "ip": local_ip, "role": config.get("role", NODE_ROLE)})

    # Local node first, DB order preserved among the rest
    all_records.sort(key=lambda n: 0 if (n["ip"] == local_ip or n["name"] == local_name) else 1)

    async def fetch_one(record: dict) -> dict:
        is_local = record["ip"] == local_ip or record["name"] == local_name
        if is_local:
            info = _collect_node_info()
            return {
                "name":             info.node_name,
                "ip":               info.ip,
                "role":             info.role,
                "status":           "alive",
                "reachable":        True,
                "is_local":         True,
                "cpu_percent":      info.cpu_percent,
                "ram":              info.ram.model_dump(),
                "disk":             info.disk.model_dump(),
                "uptime":           info.uptime,
                "version":          info.version,
                "docker_installed": info.docker_installed,
                "docker_version":   info.docker_version,
                "container_count":  info.container_count,
            }
        try:
            fetch_ip = record.get("wg_ip") or record["ip"]
            headers = _sign_request("GET", "/node")
            async with _async_client(fetch_ip, 3.0) as client:
                resp = await client.get(
                    f"http://{fetch_ip}:{BASEHUB_PORT}/node",
                    headers=headers,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return {
                        "name":             record["name"],
                        "ip":               record["ip"],
                        "role":             data.get("role", record["role"]),
                        "status":           "alive",
                        "reachable":        True,
                        "is_local":         False,
                        "cpu_percent":      data.get("cpu_percent"),
                        "ram":              data.get("ram"),
                        "disk":             data.get("disk"),
                        "uptime":           data.get("uptime"),
                        "version":          data.get("version", "unknown"),
                        "docker_installed": data.get("docker_installed", False),
                        "docker_version":   data.get("docker_version"),
                        "container_count":  data.get("container_count", 0),
                    }
        except Exception:
            pass
        return {
            "name":             record["name"],
            "ip":               record["ip"],
            "role":             record["role"],
            "status":           "unreachable",
            "reachable":        False,
            "is_local":         False,
            "cpu_percent":      None,
            "ram":              None,
            "disk":             None,
            "uptime":           None,
            "version":          "unknown",
            "docker_installed": False,
            "docker_version":   None,
            "container_count":  0,
        }

    return list(await asyncio.gather(*[fetch_one(r) for r in all_records]))


def _process_list(limit: int = 15) -> list[dict]:
    """Top processes by memory (CPU accurate only after first HTMX refresh)."""
    procs = []
    for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']):
        try:
            procs.append({
                "pid":  p.info['pid'],
                "name": p.info['name'] or "",
                "cpu":  round(p.info.get('cpu_percent') or 0.0, 1),
                "mem":  round(p.info.get('memory_percent') or 0.0, 2),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return sorted(procs, key=lambda p: (p["cpu"], p["mem"]), reverse=True)[:limit]


_REAL_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "exfat", "ntfs"})


def _system_snapshot() -> dict:
    """Safe system summary: load avg, memory breakdown, disk per mount."""
    mem = psutil.virtual_memory()
    try:
        load = os.getloadavg()
    except (AttributeError, OSError):
        load = (0.0, 0.0, 0.0)
    disks = []
    for part in psutil.disk_partitions(all=False):
        if part.fstype not in _REAL_FS:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
            disks.append({
                "mount":    part.mountpoint,
                "total_gb": round(usage.total / 1024**3, 1),
                "used_gb":  round(usage.used / 1024**3, 1),
                "percent":  round(usage.percent, 1),
            })
        except (PermissionError, OSError):
            pass
    return {
        "load_1":           round(load[0], 2),
        "load_5":           round(load[1], 2),
        "load_15":          round(load[2], 2),
        "mem_total_gb":     round(mem.total / 1024**3, 2),
        "mem_used_gb":      round(mem.used / 1024**3, 2),
        "mem_available_gb": round(mem.available / 1024**3, 2),
        "mem_percent":      round(mem.percent, 1),
        "disks":            disks,
    }


def _get_node_stubs() -> list[dict]:
    """Return a lightweight node list (no live checks) suitable for placeholder rendering.

    Reads from DB first, fills gaps from config.json. Always places the local
    node first. No HTTP calls are made.
    """
    local_ip   = _primary_ip()
    config     = _load_config()
    local_name = config.get("node_name", "")

    seen_names: set[str] = set()
    stubs: list[dict] = []
    try:
        for n in database.get_nodes():
            stubs.append({
                "name":     n["name"],
                "ip":       n["ip"],
                "role":     n.get("role", "compute"),
                "wg_ip":    n.get("wg_ip") or "",
                "is_local": n["name"] == local_name or n["ip"] == local_ip,
            })
            seen_names.add(n["name"])
    except Exception:
        pass
    if local_name and local_name not in seen_names:
        stubs.insert(0, {
            "name":     local_name,
            "ip":       local_ip,
            "role":     config.get("role", NODE_ROLE),
            "wg_ip":    config.get("wg_ip", ""),
            "is_local": True,
        })
    stubs.sort(key=lambda n: 0 if n["is_local"] else 1)
    return stubs
