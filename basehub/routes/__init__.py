"""Route registration for the BaseHub FastAPI app.

Each submodule exposes an `APIRouter` named `router`. `register(app)` mounts
all of them on the FastAPI instance.
"""

from fastapi import FastAPI

from routes import (
    account,
    api_keys,
    api_v1,
    audit,
    auth,
    cluster_api,
    containers,
    dashboard,
    health,
    https_settings,
    metrics,
    nodes,
    runbooks,
    secrets,
    sessions,
    ssh_keys,
    sync_api,
    users,
    wg_api,
)


def register(app: FastAPI) -> None:
    app.include_router(dashboard.router)
    app.include_router(health.router)
    app.include_router(nodes.router)
    app.include_router(metrics.router)
    app.include_router(containers.router)
    app.include_router(auth.router)
    app.include_router(audit.router)
    app.include_router(account.router)
    app.include_router(sessions.router)
    app.include_router(api_keys.router)
    app.include_router(api_v1.router)
    app.include_router(https_settings.router)
    app.include_router(users.router)
    app.include_router(ssh_keys.router)
    app.include_router(runbooks.router)
    app.include_router(secrets.router)
    app.include_router(wg_api.router)
    app.include_router(cluster_api.router)
    app.include_router(sync_api.router)
