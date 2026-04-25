"""Health + liveness + single-node info endpoints."""

import logging

from fastapi import APIRouter

from models import ClusterInfo, NodeInfo
from node_info import _collect_cluster, _collect_node_info


logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ping")
async def ping() -> dict[str, str]:
    """Browser liveness check — not in SIGNED_PATHS, no HMAC required."""
    return {"status": "ok"}


@router.get("/node", response_model=NodeInfo)
async def node() -> NodeInfo:
    from metrics import get_sparkline
    from config import _load_config
    info = _collect_node_info()
    logger.info(f"[/node] version={info.version!r}")
    node_name = _load_config().get("node_name", "")
    d = info.model_dump()
    d["sparkline"] = get_sparkline(node_name)
    return NodeInfo(**d)


@router.get("/cluster", response_model=ClusterInfo)
async def cluster() -> ClusterInfo:
    return await _collect_cluster()
