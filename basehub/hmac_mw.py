"""HMAC middleware, outgoing request signing, signed-path registry.

Also hosts `_request_ip` — a small helper used by the middleware to record
client IP on HMAC violation audits. Routes import it from here too.
"""

import logging
import time

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from core import database, hmac_auth
from config import _load_config


logger = logging.getLogger(__name__)


# Inter-node endpoints that must carry an HMAC signature.
SIGNED_PATHS = frozenset({
    "/node",
    "/health",
    "/api/wg/peer",
    "/api/wg/peers",
    "/api/cluster/secrets/sync",
    "/api/cluster/sync",
    "/api/ssh-keys/sync",
    "/api/audit/sync",
    "/api/metrics/history",
})


# Rate-limit hmac_violation audit entries: at most one per (sender, path) per minute.
_HMAC_VIOLATION_LAST: dict[tuple[str, str], float] = {}
_HMAC_VIOLATION_WINDOW = 60.0


def _request_ip(request: Request) -> str:
    """Best-effort client IP — respects X-Forwarded-For for reverse-proxied deployments."""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else ""


def _record_hmac_violation(
    sender: str | None, path: str, reason: str, request: Request
) -> None:
    """Log an audit row for a failed signature, rate-limited per (sender, path)."""
    key = (sender or "?", path)
    now = time.time()
    last = _HMAC_VIOLATION_LAST.get(key, 0.0)
    if now - last < _HMAC_VIOLATION_WINDOW:
        return
    _HMAC_VIOLATION_LAST[key] = now
    try:
        database.log_audit(
            actor=sender or "unknown",
            actor_ip=_request_ip(request),
            action="hmac_violation",
            target=path,
            details={"reason": reason},
            success=False,
        )
    except Exception as exc:
        logger.warning(f"hmac_violation audit failed: {exc}")


class HMACMiddleware(BaseHTTPMiddleware):
    """Verify HMAC signatures on inter-node endpoints.

    Fail-closed by default: unsigned requests are rejected with HTTP 401 unless
    config.json explicitly sets ``hmac_enforce: false`` (for migration windows).
    All nodes running 0.4.5+ have hmac_enforce: true set by update.sh.
    """

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if (path not in SIGNED_PATHS
                and not path.startswith("/api/wg/peer/")
                and not path.startswith("/api/containers")
                and not path.startswith("/api/node/")):
            return await call_next(request)

        # Loopback is trusted for direct connections only. If X-Forwarded-For
        # is present the request came through nginx — real client is not
        # localhost and loopback trust must not apply.
        forwarded_for = request.headers.get("x-forwarded-for", "")
        client_host = request.client.host if request.client else ""
        if not forwarded_for and client_host in ("127.0.0.1", "::1", "localhost"):
            return await call_next(request)

        cfg = _load_config()
        enforce = bool(cfg.get("hmac_enforce", True))

        sender = request.headers.get(hmac_auth.NODE_HEADER)
        ts_raw = request.headers.get(hmac_auth.TIMESTAMP_HEADER)
        sig    = request.headers.get(hmac_auth.SIGNATURE_HEADER)

        peer_host = request.client.host if request.client else "?"

        if not (sender and ts_raw and sig):
            reason = "unsigned request"
            msg = f"{reason} to {path} from {peer_host}"
            _record_hmac_violation(sender, path, reason, request)
            if enforce:
                logger.warning(f"[HMAC] REJECTED — {msg}")
                return JSONResponse({"error": "unsigned request"}, status_code=401)
            logger.warning(f"[HMAC] WARN-ONLY — {msg}")
            request.state.hmac_untrusted = True
            return await call_next(request)

        try:
            timestamp = int(ts_raw)
        except ValueError:
            reason = "malformed timestamp"
            _record_hmac_violation(sender, path, reason, request)
            logger.warning(f"[HMAC] {reason} from {sender}")
            if enforce:
                return JSONResponse({"error": "bad timestamp"}, status_code=401)
            request.state.hmac_untrusted = True
            return await call_next(request)

        peers = hmac_auth.load_peer_secrets()
        sender_secret = peers.get(sender)
        if not sender_secret:
            reason = f"unknown sender {sender!r}"
            msg = f"{reason} in signed request to {path}"
            _record_hmac_violation(sender, path, reason, request)
            if enforce:
                logger.warning(f"[HMAC] REJECTED — {msg}")
                return JSONResponse({"error": "unknown sender"}, status_code=401)
            logger.warning(f"[HMAC] WARN-ONLY — {msg}")
            request.state.hmac_untrusted = True
            return await call_next(request)

        body = await request.body()
        ok, reason = hmac_auth.verify_signature(
            sender_secret, timestamp, request.method, path, body, sig
        )
        if not ok:
            msg = f"signature verification failed from {sender}: {reason}"
            _record_hmac_violation(sender, path, reason, request)
            if enforce:
                logger.warning(f"[HMAC] REJECTED — {msg}")
                return JSONResponse(
                    {"error": f"verification failed: {reason}"},
                    status_code=401,
                )
            logger.warning(f"[HMAC] WARN-ONLY — {msg}")
            request.state.hmac_untrusted = True
        else:
            # Signature verified — expose the peer identity for route-level
            # authorization checks (e.g. leader-only routes).
            request.state.hmac_sender = sender

        # Re-inject the body so the downstream handler can read it.
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        request = Request(request.scope, receive)
        return await call_next(request)


def _require_leader_peer(request: Request):
    """Return a 403 JSONResponse if the verified HMAC sender is not the cluster leader.

    Loopback-trusted requests (no hmac_sender set) are allowed through only if
    middleware did not mark the request as warn-only/untrusted.
    """
    if getattr(request.state, "hmac_untrusted", False):
        logger.warning(
            f"[HMAC] leader-only route rejected for unverified request "
            f"to {request.url.path}"
        )
        return JSONResponse({"error": "forbidden: verified leader required"}, status_code=403)

    sender = getattr(request.state, "hmac_sender", None)
    if sender is None:
        return None
    try:
        leader = database.get_leader()
    except Exception as exc:
        logger.warning(f"[HMAC] leader lookup failed: {exc}")
        return JSONResponse({"error": "leader unknown"}, status_code=503)
    leader_name = leader.get("name") if leader else None
    if leader_name is None:
        # Bootstrap: fresh or rebuilt node has no leader row in its local DB.
        # Without this allowance, the very first /api/cluster/sync that would
        # populate the leader row gets rejected — deadlock. The caller has
        # already passed HMAC verification with a peer secret enrolled by the
        # leader at onboarding, so trust still holds for this one-time window.
        logger.info(
            f"[HMAC] bootstrap: no leader row yet — accepting verified peer "
            f"{sender!r} for {request.url.path}"
        )
        return None
    if sender != leader_name:
        logger.warning(
            f"[HMAC] leader-only route rejected for peer {sender!r} "
            f"(leader={leader_name!r})"
        )
        return JSONResponse({"error": "forbidden: leader only"}, status_code=403)
    return None


def _sign_request(method: str, path: str, body: bytes = b"") -> dict[str, str]:
    """Build the X-Unvara-* headers for an outgoing inter-node request.

    Returns an empty dict if no secret has been provisioned yet — callers
    should still send the request unsigned in warn-only mode so existing
    flows keep working before the cutover.
    """
    my_name = _load_config().get("node_name", "unknown")
    headers = hmac_auth.sign_headers(my_name, method, path, body)
    if not headers:
        logger.warning("No HMAC secret available — sending unsigned request")
    return headers
