"""Secure playbook runner UI under /runbooks."""

import asyncio
import json
import logging

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from core import database, runbook as runbook_engine
from hmac_mw import _request_ip
from inter_node import _log_audit, _push_audit_to_peers
from templating import templates


logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/runbooks", response_class=HTMLResponse)
async def runbooks_list(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)

    jobs = database.list_runbook_jobs(limit=30)
    for j in jobs:
        for field in ("created_at", "started_at", "finished_at"):
            ts = j.get(field)
            j[f"{field}_fmt"] = ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "—"

    compute_nodes = [n for n in database.get_nodes()
                     if n.get("role") == "compute" and not n.get("is_leader")]
    secrets = database.list_workload_secrets()
    preselect_node = request.query_params.get("node", "")

    return templates.TemplateResponse(
        request=request,
        name="runbooks.html",
        context={
            "active": "runbooks",
            "jobs": jobs,
            "compute_nodes": compute_nodes,
            "secrets": secrets,
            "preselect_node": preselect_node,
        },
    )


@router.post("/runbooks/run", response_class=HTMLResponse)
async def runbooks_run(request: Request) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    form = await request.form()
    target_node = (form.get("target_node") or "").strip()
    playbook    = (form.get("playbook") or "").strip()

    if not target_node:
        return HTMLResponse('<p class="msg-err">Target node is required.</p>')
    if not playbook:
        return HTMLResponse('<p class="msg-err">Playbook YAML is required.</p>')

    allowed_nodes = {
        n["name"] for n in database.get_nodes()
        if n.get("role") == "compute" and not n.get("is_leader")
    }
    if target_node not in allowed_nodes:
        return HTMLResponse('<p class="msg-err">Invalid target — must be a non-leader compute node.</p>')

    # Parse key/value variable pairs submitted as var_key_0, var_val_0, ...
    variables: list[dict] = []
    i = 0
    while True:
        key = (form.get(f"var_key_{i}") or "").strip()
        val = (form.get(f"var_val_{i}") or "").strip()
        if key == "" and val == "" and i > 0:
            break
        if i > 50:
            break
        if key:
            variables.append({"key": key, "value": val})
        i += 1

    # Collect checked secret names
    secrets_used = [
        v.strip()
        for k, v in form.multi_items()
        if k == "secrets_used" and v.strip()
    ]

    actor = request.state.session_user.get("u", "unknown")

    job_id = runbook_engine.submit(
        target_node=target_node,
        playbook=playbook,
        variables=variables,
        secrets_used=secrets_used,
        created_by=actor,
    )

    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="runbook_submitted",
        target=target_node,
        details={"job_id": job_id, "secrets": secrets_used},
    )
    asyncio.create_task(_push_audit_to_peers(entry))
    logger.info(f"runbooks_run: {actor!r} submitted job {job_id} for {target_node!r}")

    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = f"/runbooks/{job_id}"
    return response


@router.get("/runbooks/{job_id}", response_class=HTMLResponse)
async def runbook_job_detail(request: Request, job_id: int) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return RedirectResponse(url="/", status_code=302)

    job = database.get_runbook_job(job_id)
    if job is None:
        return HTMLResponse("<p>Job not found.</p>", status_code=404)

    for field in ("created_at", "started_at", "finished_at"):
        ts = job.get(field)
        job[f"{field}_fmt"] = ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "—"

    return templates.TemplateResponse(
        request=request,
        name="runbook_job.html",
        context={"active": "runbooks", "job": job},
    )


@router.post("/runbooks/{job_id}/delete", response_class=HTMLResponse)
async def runbook_job_delete(request: Request, job_id: int) -> HTMLResponse:
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse('<p class="msg-err">Admin access required.</p>', status_code=403)

    job = database.get_runbook_job(job_id)
    if job is None:
        return HTMLResponse('<p class="msg-err">Job not found.</p>', status_code=404)
    if job["status"] in ("pending", "running"):
        return HTMLResponse('<p class="msg-err">Cannot delete a job that is still running.</p>')

    database.delete_runbook_job(job_id)

    actor = request.state.session_user.get("u", "unknown")
    entry = _log_audit(
        actor=actor, actor_ip=_request_ip(request),
        action="runbook_deleted",
        target=job["target_node"],
        details={"job_id": job_id},
    )
    asyncio.create_task(_push_audit_to_peers(entry))

    response = HTMLResponse(content="", status_code=200)
    response.headers["HX-Redirect"] = "/runbooks"
    return response


@router.get("/runbooks/{job_id}/tail", response_class=HTMLResponse)
async def runbook_job_tail(request: Request, job_id: int) -> HTMLResponse:
    """HTMX polling fragment — returns output div. Stops auto-refresh when job is done."""
    if request.state.session_user.get("r") != "admin":
        return HTMLResponse("", status_code=403)

    job = database.get_runbook_job(job_id)
    if job is None:
        return HTMLResponse("<p>Job not found.</p>", status_code=404)

    still_running = job["status"] in ("pending", "running")

    output_html = (job.get("output") or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    status = job["status"]
    if status == "success":
        badge = '<span style="color:#3fb950; font-weight:600;">&#10003; success</span>'
    elif status == "failed":
        badge = '<span style="color:#f85149; font-weight:600;">&#10007; failed</span>'
    elif status == "running":
        badge = '<span style="color:#d29922;">&#x27F3; running…</span>'
    else:
        badge = '<span style="color:#8b949e;">pending</span>'

    hx_attrs = (
        'hx-get="/runbooks/{}/tail" hx-trigger="every 2s" hx-swap="outerHTML"'.format(job_id)
        if still_running else ""
    )

    return HTMLResponse(f"""
<div id="runbook-tail" {hx_attrs}>
  <div style="margin-bottom:10px; display:flex; align-items:center; gap:12px;">
    <span style="color:#8b949e; font-size:12px;">Status:</span> {badge}
    {"" if still_running else ""}
  </div>
  <pre class="container-logs" style="min-height:200px; max-height:600px; overflow-y:auto;">{output_html}</pre>
</div>
""")
