"""Per-node metrics: in-memory sparkline ring buffer + 60-second sampling loop."""

import asyncio
import collections
import logging
import time

import psutil

logger = logging.getLogger(__name__)

# node_name → deque of {cpu, mem, disk} — last 60 samples (1 per minute = 1 h of data)
_sparkline: dict[str, collections.deque] = {}

# net I/O counters from the previous sample — used to compute delta kbps
_prev_net = None
_prev_net_time: float = 0.0

# tracks when we last ran the daily cleanup (monotonic seconds)
_last_cleanup: float = 0.0


def record_sample(node_name: str, cpu: float, mem: float, disk: float) -> None:
    """Append a sample to the in-memory ring buffer for a node."""
    if node_name not in _sparkline:
        _sparkline[node_name] = collections.deque(maxlen=60)
    _sparkline[node_name].append({
        "cpu": round(cpu, 1),
        "mem": round(mem, 1),
        "disk": round(disk, 1),
    })


def get_sparkline(node_name: str) -> list[dict]:
    """Return the ring buffer for a node as a list, oldest first."""
    return list(_sparkline.get(node_name, []))


def _net_kbps() -> tuple[float, float]:
    """Return (in_kbps, out_kbps) since the previous call. Returns (0, 0) on first call."""
    global _prev_net, _prev_net_time
    now = time.monotonic()
    try:
        cur = psutil.net_io_counters()
        if cur is None:
            return 0.0, 0.0
    except Exception:
        return 0.0, 0.0
    if _prev_net is None:
        _prev_net = cur
        _prev_net_time = now
        return 0.0, 0.0
    elapsed = now - _prev_net_time
    if elapsed < 0.5:
        return 0.0, 0.0
    in_kbps = max(0.0, (cur.bytes_recv - _prev_net.bytes_recv) * 8 / elapsed / 1000)
    out_kbps = max(0.0, (cur.bytes_sent - _prev_net.bytes_sent) * 8 / elapsed / 1000)
    _prev_net = cur
    _prev_net_time = now
    return round(in_kbps, 1), round(out_kbps, 1)


async def _metrics_sample_loop() -> None:
    """Background task: sample local metrics every 60 s, write to DB and ring buffer."""
    global _last_cleanup
    from config import _load_config
    from core import database

    await asyncio.sleep(15)  # let startup settle before first sample
    while True:
        try:
            cfg = _load_config()
            node_name = cfg.get("node_name", "")
            if node_name:
                cpu = psutil.cpu_percent(interval=None)
                mem = psutil.virtual_memory().percent
                disk = psutil.disk_usage("/").percent
                net_in, net_out = _net_kbps()

                record_sample(node_name, cpu, mem, disk)
                try:
                    database.insert_metric(node_name, cpu, mem, disk, net_in, net_out)
                except Exception as exc:
                    logger.warning(f"metrics: DB insert failed: {exc}")

            # Daily cleanup (every 24 h)
            now = time.monotonic()
            if now - _last_cleanup > 86400:
                try:
                    deleted = database.delete_old_metrics()
                    logger.info(f"metrics: daily cleanup removed {deleted} rows")
                    _last_cleanup = now
                except Exception as exc:
                    logger.warning(f"metrics: daily cleanup failed: {exc}")

        except Exception as exc:
            logger.warning(f"metrics: sample loop error: {exc}")

        await asyncio.sleep(60)
