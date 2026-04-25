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
    info = _collect_node_info()
    logger.info(f"[/node] version={info.version!r}")
    return info


@router.get("/cluster", response_model=ClusterInfo)
async def cluster() -> ClusterInfo:
    return await _collect_cluster()
