"""Config file access, path constants, version lookup."""

import json
import re
from pathlib import Path


HOST = "0.0.0.0"
PORT = 7700
NODE_ROLE = "compute"
KNOWN_NODE_IPS: list[str] = ["127.0.0.1"]
BASEHUB_PORT = 7700
_LEADER_WG_IP = "10.99.0.1"   # fallback when DB is unavailable
_EMERGENCY_PORT = 65456
_WATCHDOG_INTERVAL = 300          # 5 minutes between leader health checks
_WATCHDOG_FAIL_THRESHOLD = 2      # consecutive failures before emergency access opens
_EMERGENCY_CLOSE_DELAY = 600      # 10 minutes after leader recovery before closing
_CLUSTER_SYNC_INTERVAL = 300      # 5 minutes between periodic state reconciliation
_AUTH_KEYS_PATH = Path("/opt/unvara/data/authorized_keys")
CONFIG_PATH     = Path("/opt/unvara/config.json")
SESSION_CONF    = Path("/opt/unvara/data/auth.conf")
WG_DIR          = Path("/opt/unvara/data/wg")
WG_PUB_KEY      = WG_DIR / "public.key"
WG_CONF         = Path("/etc/wireguard/wg0.conf")
_KNOWN_HOSTS    = Path("/opt/unvara/home/.ssh/known_hosts")
WG_PORT         = 51820
_SESSION_COOKIE = "unvara_session"
_SESSION_MAX_AGE = 86400 * 7  # 7 days
VERSION_PATH  = Path("/opt/unvara/VERSION")

_SSH_KEY_PATTERN = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521"
    r"|sk-ssh-\S+|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r"\s+[A-Za-z0-9+/]{40,}=*(\s+\S+)?$"
)

_config_cache: dict = {}
_config_mtime: float = 0.0


def _load_config() -> dict:
    global _config_cache, _config_mtime
    if not CONFIG_PATH.exists():
        return {}
    mtime = CONFIG_PATH.stat().st_mtime
    if mtime != _config_mtime:
        with CONFIG_PATH.open() as f:
            _config_cache = json.load(f)
        _config_mtime = mtime
    return _config_cache


def _save_config(updates: dict) -> None:
    """Merge updates into the existing config and write atomically."""
    current = _load_config()
    current.update(updates)
    tmp = CONFIG_PATH.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(current, f, indent=2)
    tmp.chmod(0o600)
    tmp.rename(CONFIG_PATH)


def _get_host_port() -> tuple[str, int]:
    """Return (host, port) for Uvicorn based on config.

    When HTTPS is enabled nginx listens on 7700 (TLS) and proxies to Uvicorn
    on loopback:7701. Without HTTPS Uvicorn binds publicly on 7700.
    """
    if _load_config().get("https_enabled"):
        return "127.0.0.1", 7701
    return "0.0.0.0", 7700


def _load_version() -> str:
    try:
        return VERSION_PATH.read_text().strip()
    except OSError:
        return "unknown"
