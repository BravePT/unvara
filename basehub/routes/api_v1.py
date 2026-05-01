"""Public read-only API v1 — authenticated via API key (Bearer token)."""

import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from core import database


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1")


def _fmt(dt) -> str | None:
    return dt.isoformat() if dt else None


@router.get("/nodes")
async def api_v1_nodes(request: Request) -> JSONResponse:
    try:
        nodes = database.get_nodes()
    except Exception as exc:
        logger.error(f"api_v1_nodes: {exc}")
        return JSONResponse({"error": "database error"}, status_code=500)
    return JSONResponse({
        "nodes": [
            {
                "name":          n["name"],
                "role":          n["role"],
                "status":        n["status"],
                "wg_ip":         n.get("wg_ip"),
                "is_leader":     n.get("is_leader", False),
                "registered_at": _fmt(n.get("registered_at")),
                "last_seen":     _fmt(n.get("last_seen")),
            }
            for n in nodes
        ],
        "total": len(nodes),
    })


@router.get("/nodes/{name}")
async def api_v1_node(request: Request, name: str) -> JSONResponse:
    try:
        node = database.get_node_by_name(name)
    except Exception as exc:
        logger.error(f"api_v1_node: {exc}")
        return JSONResponse({"error": "database error"}, status_code=500)
    if node is None:
        return JSONResponse({"error": "node not found"}, status_code=404)
    return JSONResponse({
        "name":          node["name"],
        "role":          node["role"],
        "status":        node["status"],
        "wg_ip":         node.get("wg_ip"),
        "is_leader":     node.get("is_leader", False),
        "registered_at": _fmt(node.get("registered_at")),
        "last_seen":     _fmt(node.get("last_seen")),
    })
