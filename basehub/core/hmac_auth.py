"""HMAC signing and verification for inter-node requests."""

import hmac
import hashlib
import json
import logging
import secrets as _secrets
import time
from pathlib import Path

from core import crypto

logger = logging.getLogger(__name__)

SIGNATURE_HEADER  = "X-Unvara-Signature"
TIMESTAMP_HEADER  = "X-Unvara-Timestamp"
NODE_HEADER       = "X-Unvara-Node"
TIMESTAMP_WINDOW  = 60  # seconds

MY_SECRET_PATH    = Path("/opt/unvara/data/my_secret")
PEER_SECRETS_PATH = Path("/opt/unvara/data/peer_secrets.json")


def generate_secret() -> str:
    """Return a 64-hex-character (256-bit) random secret."""
    return _secrets.token_hex(32)


def compute_signature(
    secret: str, timestamp: int, method: str, path: str, body: bytes
) -> str:
    """Compute HMAC-SHA256 signature.

    Payload: timestamp\nMETHOD\npath\nsha256(body)
    """
    body_hash = hashlib.sha256(body or b"").hexdigest()
    payload = f"{timestamp}\n{method.upper()}\n{path}\n{body_hash}"
    return hmac.new(
        secret.encode(),
        payload.encode(),
        hashlib.sha256,
    ).hexdigest()


def verify_signature(
    secret: str,
    timestamp: int,
    method: str,
    path: str,
    body: bytes,
    received_signature: str,
) -> tuple[bool, str]:
    """Verify a request signature. Returns (ok, reason_if_not_ok)."""
    now = int(time.time())
    if abs(now - timestamp) > TIMESTAMP_WINDOW:
        return False, f"timestamp skew too large: {abs(now - timestamp)}s"
    expected = compute_signature(secret, timestamp, method, path, body)
    if not hmac.compare_digest(expected, received_signature):
        return False, "signature mismatch"
    return True, "ok"


def load_my_secret() -> str | None:
    """Read and decrypt this node's HMAC secret.

    Pre-0.7.3 plaintext files are migrated to encrypted format on first read.
    """
    if not MY_SECRET_PATH.exists():
        return None
    raw = MY_SECRET_PATH.read_text().strip()
    if not raw:
        return None
    if raw.startswith("enc:"):
        try:
            return crypto.decrypt(raw)
        except Exception as exc:
            logger.warning("load_my_secret: decrypt failed: %s", exc)
            return None
    # Plaintext (pre-0.7.3) — encrypt in place and return
    try:
        MY_SECRET_PATH.write_text(crypto.encrypt(raw))
        logger.info("load_my_secret: migrated plaintext secret to encrypted format")
    except Exception as exc:
        logger.warning("load_my_secret: migration encrypt failed: %s", exc)
    return raw


def save_my_secret(secret: str) -> None:
    """Encrypt and write this node's HMAC secret to disk."""
    MY_SECRET_PATH.parent.mkdir(parents=True, exist_ok=True)
    MY_SECRET_PATH.write_text(crypto.encrypt(secret))
    MY_SECRET_PATH.chmod(0o600)


def load_peer_secrets() -> dict[str, str]:
    """Read and decrypt the peer secrets map.

    Pre-0.7.3 plaintext JSON files are migrated to encrypted format on first read.
    """
    if not PEER_SECRETS_PATH.exists():
        return {}
    raw = PEER_SECRETS_PATH.read_text()
    stripped = raw.strip()
    if stripped.startswith("enc:"):
        try:
            return json.loads(crypto.decrypt(stripped))
        except Exception as exc:
            logger.warning("load_peer_secrets: decrypt failed: %s", exc)
            return {}
    # Plaintext JSON (pre-0.7.3) — encrypt in place and return
    try:
        data = json.loads(stripped)
        PEER_SECRETS_PATH.write_text(crypto.encrypt(stripped))
        logger.info("load_peer_secrets: migrated plaintext peer secrets to encrypted format")
    except Exception as exc:
        logger.warning("load_peer_secrets: migration failed: %s", exc)
        data = {}
    return data


def save_peer_secrets(secrets_map: dict[str, str]) -> None:
    """Encrypt and write the peer secrets map to disk."""
    PEER_SECRETS_PATH.parent.mkdir(parents=True, exist_ok=True)
    PEER_SECRETS_PATH.write_text(crypto.encrypt(json.dumps(secrets_map, indent=2)))
    PEER_SECRETS_PATH.chmod(0o600)


def sign_headers(
    node_name: str, method: str, path: str, body: bytes = b""
) -> dict[str, str]:
    """Build X-Unvara-* headers for an outgoing inter-node request.

    Returns an empty dict if this node has no secret on disk yet
    (e.g. before the startup migration has run).
    """
    secret = load_my_secret()
    if not secret:
        return {}
    timestamp = int(time.time())
    signature = compute_signature(secret, timestamp, method, path, body)
    return {
        NODE_HEADER:      node_name,
        TIMESTAMP_HEADER: str(timestamp),
        SIGNATURE_HEADER: signature,
    }
