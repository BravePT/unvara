"""Leader watchdog + emergency access open/close.

Module-level globals here are read by other modules — DO NOT import them
via `from watchdog import _leader_fail_count`. Use `import watchdog` and
read `watchdog._leader_fail_count` so the live value is observed.
"""

import asyncio
import logging
import subprocess
from datetime import datetime, timezone

from core import database
from config import (
    BASEHUB_PORT,
    _EMERGENCY_CLOSE_DELAY,
    _EMERGENCY_PORT,
    _LEADER_WG_IP,
    _WATCHDOG_FAIL_THRESHOLD,
    _WATCHDOG_INTERVAL,
    _load_config,
)
from hmac_mw import _sign_request
from inter_node import _log_audit, _push_audit_to_peers
from node_info import _async_client


logger = logging.getLogger(__name__)


_leader_fail_count: int = 0
_leader_down_since: "datetime | None" = None
_emergency_active: bool = False
_emergency_close_task: "asyncio.Task | None" = None


def _get_leader_wg_ip() -> str:
    """Return the WG IP of the preferred leader from DB, falling back to the constant."""
    try:
        leader = database.get_leader()
        if leader and leader.get("wg_ip"):
            return leader["wg_ip"]
    except Exception:
        pass
    return _LEADER_WG_IP


async def _open_emergency_access() -> None:
    global _emergency_active
    logger.warning(f"Opening emergency access on port {_EMERGENCY_PORT}")
    for cmd in (
        ["sudo", "/usr/sbin/ufw", "allow", f"{_EMERGENCY_PORT}/tcp"],
        ["sudo", "/bin/systemctl", "start", "unvara-emergency-sshd"],
    ):
        await asyncio.to_thread(subprocess.run, cmd, check=False, capture_output=True)
    _emergency_active = True
    entry = _log_audit(
        actor="system", actor_ip=None,
        action="emergency_access_opened",
        details={"port": _EMERGENCY_PORT, "reason": "leader_unreachable"},
    )
    asyncio.create_task(_push_audit_to_peers(entry))


async def _close_emergency_access() -> None:
    global _emergency_active
    logger.warning(f"Closing emergency access on port {_EMERGENCY_PORT}")
    for cmd in (
        ["sudo", "/bin/systemctl", "stop", "unvara-emergency-sshd"],
        ["sudo", "/usr/sbin/ufw", "delete", "allow", f"{_EMERGENCY_PORT}/tcp"],
    ):
        await asyncio.to_thread(subprocess.run, cmd, check=False, capture_output=True)
    _emergency_active = False
    entry = _log_audit(
        actor="system", actor_ip=None,
        action="emergency_access_closed",
        details={"port": _EMERGENCY_PORT, "reason": "leader_recovered"},
    )
    asyncio.create_task(_push_audit_to_peers(entry))


async def _emergency_close_countdown() -> None:
    await asyncio.sleep(_EMERGENCY_CLOSE_DELAY)
    await _close_emergency_access()


async def _watchdog_loop() -> None:
    """Check leader health every 5 min; open emergency access after 2 failures."""
    global _leader_fail_count, _leader_down_since, _emergency_active, _emergency_close_task
    await asyncio.sleep(60)  # let startup settle
    while True:
        try:
            cfg = _load_config()
            # Only non-leaders run the watchdog
            if cfg.get("leader", False):
                await asyncio.sleep(_WATCHDOG_INTERVAL)
                continue

            leader_wg_ip = _get_leader_wg_ip()

            # Check leader /health
            leader_alive = False
            try:
                headers = _sign_request("GET", "/health")
                async with _async_client(leader_wg_ip, 8.0) as client:
                    resp = await client.get(
                        f"http://{leader_wg_ip}:{BASEHUB_PORT}/health",
                        headers=headers,
                    )
                    leader_alive = resp.status_code == 200
            except Exception:
                pass

            if leader_alive:
                if _leader_fail_count > 0:
                    logger.info("Leader health check recovered")
                _leader_fail_count = 0
                _leader_down_since = None
                if _emergency_active:
                    if _emergency_close_task is None or _emergency_close_task.done():
                        entry = _log_audit(
                            actor="system", actor_ip=None,
                            action="emergency_access_leader_recovered",
                            details={"closing_in_seconds": _EMERGENCY_CLOSE_DELAY},
                        )
                        asyncio.create_task(_push_audit_to_peers(entry))
                        logger.warning(
                            f"Leader recovered — emergency access closing in "
                            f"{_EMERGENCY_CLOSE_DELAY // 60} minutes"
                        )
                        _emergency_close_task = asyncio.create_task(_emergency_close_countdown())
            else:
                _leader_fail_count += 1
                if _leader_fail_count == 1:
                    _leader_down_since = datetime.now(timezone.utc)
                logger.warning(f"Leader health check failed (consecutive={_leader_fail_count})")
                # Cancel any pending close countdown — leader is still down
                if _emergency_close_task and not _emergency_close_task.done():
                    _emergency_close_task.cancel()
                    _emergency_close_task = None
                    logger.info("Leader down again — emergency close countdown cancelled")
                if _leader_fail_count >= _WATCHDOG_FAIL_THRESHOLD and not _emergency_active:
                    await _open_emergency_access()

        except Exception as exc:
            logger.warning(f"_watchdog_loop: {exc}")

        await asyncio.sleep(_WATCHDOG_INTERVAL)
