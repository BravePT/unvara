"""Audit log viewer."""

import json
import logging

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from core import database
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()


_PER_PAGE = 50


_KNOWN_AUDIT_ACTIONS = [
    "admin_created", "login", "login_failed", "logout",
    "ssh_key_set", "ssh_key_added", "ssh_key_deactivated", "ssh_key_reactivated", "ssh_key_deleted",
    "node_add_started", "node_added", "node_add_failed", "node_add_preflight_failed", "node_removed",
    "hmac_secret_generated", "hmac_secret_rotated", "hmac_violation",
    "emergency_access_opened", "emergency_access_closed", "emergency_access_leader_recovered",
]


@router.get("/audit", response_class=HTMLResponse)
async def audit_page(
    request: Request,
    page: int = 1,
    actor: str = "",
    action: str = "",
    since: str = "",
) -> HTMLResponse:
    session = request.state.session_user
    if session.get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)

    page = max(1, page)
    offset = (page - 1) * _PER_PAGE

    try:
        rows, total = database.get_audit_log(
            limit=_PER_PAGE,
            offset=offset,
            actor=actor or None,
            action=action or None,
            since=since or None,
        )
    except Exception as exc:
        logger.error(f"audit_page: DB error: {exc}")
        rows, total = [], 0

    # Normalise rows for the template
    for row in rows:
        ts = row.get("timestamp")
        row["timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S") if ts else "—"
        row["details"] = json.dumps(row["details"], indent=2) if row.get("details") else ""

    # Build query strings for pagination, preserving active filters
    def _qs(p: int) -> str:
        parts = [f"page={p}"]
        if actor:
            parts.append(f"actor={actor}")
        if action:
            parts.append(f"action={action}")
        if since:
            parts.append(f"since={since}")
        return "&".join(parts)

    return templates.TemplateResponse(
        request=request,
        name="audit.html",
        context={
            "active":        "audit",
            "rows":          rows,
            "total":         total,
            "offset":        offset,
            "per_page":      _PER_PAGE,
            "prev_qs":       _qs(max(1, page - 1)),
            "next_qs":       _qs(page + 1),
            "filters":       {"actor": actor, "action": action, "since": since},
            "known_actions": _KNOWN_AUDIT_ACTIONS,
        },
    )
