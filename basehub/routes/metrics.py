"""Metrics endpoints — history query (inter-node, HMAC) and chart rendering (browser)."""

import datetime
import logging
import re

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, JSONResponse

from config import BASEHUB_PORT, _load_config
from core import database
from hmac_mw import _sign_request
from node_info import _async_client

logger = logging.getLogger(__name__)
router = APIRouter()

_NODE_NAME_RE = re.compile(r"^[a-z][a-z0-9\-]{0,10}[a-z0-9]$")

_RANGE_HOURS: dict[str, int] = {
    "1h":  1,
    "6h":  6,
    "24h": 24,
    "7d":  168,
    "14d": 336,
}


# ── SVG chart rendering ────────────────────────────────────────────────────────

def _render_chart_svg(rows: list[dict], hours: int = 1) -> str:
    """Render an SVG line chart (CPU, RAM, Disk) from metrics_history rows."""
    if not rows:
        return '<p class="chart-empty">No data for this time range.</p>'

    W, H = 700, 200
    ML, MR, MT, MB = 44, 16, 12, 28
    CW = W - ML - MR   # 640
    CH = H - MT - MB   # 160
    n = len(rows)

    def px(i: int) -> float:
        return ML + (i / (n - 1)) * CW if n > 1 else ML + CW / 2

    def py(v: float) -> float:
        return MT + (1.0 - v / 100.0) * CH

    def polyline(key: str, css: str) -> str:
        pts = " ".join(f"{px(i):.1f},{py(r[key]):.1f}" for i, r in enumerate(rows))
        return f'<polyline points="{pts}" class="chart-line {css}"/>'

    # Y-axis grid lines and labels
    grid = ""
    for pct in (100, 75, 50, 25, 0):
        yg = py(pct)
        grid += (
            f'<line x1="{ML}" y1="{yg:.1f}" x2="{W - MR}" y2="{yg:.1f}" class="chart-grid"/>'
            f'<text x="{ML - 4}" y="{yg + 4:.1f}" class="chart-label-y">{pct}</text>'
        )

    # X-axis time labels — ~6 evenly spaced
    label_count = min(6, n)
    if label_count > 1:
        step = (n - 1) // (label_count - 1)
        label_idxs = list(range(0, n, step))
        if label_idxs[-1] != n - 1:
            label_idxs.append(n - 1)
    else:
        label_idxs = [0]

    xlabels = ""
    for i in label_idxs:
        ts = rows[i]["sampled_at"]
        if hours > 24:
            label = ts.strftime("%b %d") if hasattr(ts, "strftime") else str(ts)[:10]
        else:
            label = ts.strftime("%H:%M") if hasattr(ts, "strftime") else str(ts)[11:16]
        xlabels += f'<text x="{px(i):.1f}" y="{H - 4}" class="chart-label-x">{label}</text>'

    # Legend (top-right corner with semi-transparent background)
    lx, ly = W - MR - 58, MT + 4
    legend = (
        f'<rect x="{lx - 4}" y="{ly - 4}" width="58" height="46" class="chart-legend-bg" rx="3"/>'
        f'<line x1="{lx}" y1="{ly + 4}" x2="{lx + 12}" y2="{ly + 4}" class="chart-line cpu-line chart-legend-line"/>'
        f'<text x="{lx + 16}" y="{ly + 8}" class="chart-legend-text">CPU</text>'
        f'<line x1="{lx}" y1="{ly + 18}" x2="{lx + 12}" y2="{ly + 18}" class="chart-line ram-line chart-legend-line"/>'
        f'<text x="{lx + 16}" y="{ly + 22}" class="chart-legend-text">RAM</text>'
        f'<line x1="{lx}" y1="{ly + 32}" x2="{lx + 12}" y2="{ly + 32}" class="chart-line disk-line chart-legend-line"/>'
        f'<text x="{lx + 16}" y="{ly + 36}" class="chart-legend-text">Disk</text>'
    )

    return (
        f'<svg class="metrics-chart-svg" viewBox="0 0 {W} {H}" '
        f'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
        f'{grid}'
        f'{polyline("cpu_pct", "cpu-line")}'
        f'{polyline("mem_pct", "ram-line")}'
        f'{polyline("disk_pct", "disk-line")}'
        f'{xlabels}'
        f'{legend}'
        f'</svg>'
    )


# ── endpoints ─────────────────────────────────────────────────────────────────

@router.get("/api/metrics/history")
async def metrics_history(range: str = "1h") -> JSONResponse:
    """Return this node's local metrics history. HMAC-signed inter-node endpoint."""
    hours = _RANGE_HOURS.get(range, 1)
    cfg = _load_config()
    node_name = cfg.get("node_name", "")
    rows: list[dict] = []
    try:
        rows = database.get_metrics_history(node_name, hours)
    except Exception as exc:
        logger.warning(f"metrics_history: DB query failed: {exc}")
    out = [
        {
            "sampled_at":   r["sampled_at"].isoformat() if hasattr(r["sampled_at"], "isoformat") else str(r["sampled_at"]),
            "cpu_pct":      r["cpu_pct"],
            "mem_pct":      r["mem_pct"],
            "disk_pct":     r["disk_pct"],
            "net_in_kbps":  r.get("net_in_kbps"),
            "net_out_kbps": r.get("net_out_kbps"),
        }
        for r in rows
    ]
    return JSONResponse({"metrics": out})


@router.get("/nodes/{node_name}/metrics-chart", response_class=HTMLResponse)
async def metrics_chart(node_name: str, range: str = "1h") -> HTMLResponse:
    """Return an SVG chart fragment for a node's metrics history. Browser-facing, session-gated."""
    if not _NODE_NAME_RE.match(node_name):
        return HTMLResponse('<p class="chart-empty">Invalid node name.</p>', status_code=400)
    if range not in _RANGE_HOURS:
        range = "1h"

    local_name = _load_config().get("node_name", "")
    rows: list[dict] = []

    hours = _RANGE_HOURS[range]
    if node_name == local_name:
        try:
            rows = database.get_metrics_history(node_name, hours)
        except Exception as exc:
            logger.warning(f"metrics_chart: local query failed for {node_name}: {exc}")
    else:
        try:
            record = database.get_node_by_name(node_name)
            if record:
                fetch_ip = record.get("wg_ip") or record["ip"]
                headers = _sign_request("GET", "/api/metrics/history")
                async with _async_client(fetch_ip, 8.0) as client:
                    resp = await client.get(
                        f"http://{fetch_ip}:{BASEHUB_PORT}/api/metrics/history",
                        params={"range": range},
                        headers=headers,
                    )
                    if resp.status_code == 200:
                        for r in resp.json().get("metrics", []):
                            try:
                                ts = datetime.datetime.fromisoformat(r["sampled_at"])
                            except Exception:
                                ts = r["sampled_at"]
                            rows.append({
                                "sampled_at": ts,
                                "cpu_pct":    r["cpu_pct"],
                                "mem_pct":    r["mem_pct"],
                                "disk_pct":   r["disk_pct"],
                            })
        except Exception as exc:
            logger.warning(f"metrics_chart: remote fetch failed for {node_name}: {exc}")

    return HTMLResponse(_render_chart_svg(rows, hours))
