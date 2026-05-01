"""AES-256-GCM encryption for secrets at rest.

Master key lives at /opt/unvara/data/master.key (32 bytes, hex-encoded).
Auto-generated on first access if the file does not exist.

Encrypted values are formatted as:   enc:<base64(12-byte-nonce + ciphertext)>

The 'enc:' prefix lets callers detect whether a stored value is encrypted
or plaintext (pre-0.7.3), enabling transparent migration on read.
"""

import base64
import logging
import secrets as _secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


logger = logging.getLogger(__name__)

MASTER_KEY_PATH = Path("/opt/unvara/data/master.key")

_key_cache: bytes | None = None


def _get_master_key() -> bytes:
    global _key_cache
    if _key_cache is not None:
        return _key_cache
    if MASTER_KEY_PATH.exists():
        _key_cache = bytes.fromhex(MASTER_KEY_PATH.read_text().strip())
    else:
        raw = _secrets.token_bytes(32)
        MASTER_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        MASTER_KEY_PATH.write_text(raw.hex())
        MASTER_KEY_PATH.chmod(0o600)
        _key_cache = raw
        logger.info("Generated new master encryption key at %s", MASTER_KEY_PATH)
    return _key_cache


def encrypt(plaintext: str) -> str:
    """Return 'enc:<b64(nonce|ciphertext)>' using AES-256-GCM."""
    key = _get_master_key()
    aesgcm = AESGCM(key)
    nonce = _secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return "enc:" + base64.b64encode(nonce + ct).decode()


def decrypt(token: str) -> str:
    """Decrypt a token produced by encrypt(). Raises ValueError on bad input."""
    if not token.startswith("enc:"):
        raise ValueError("not an encrypted token")
    key = _get_master_key()
    aesgcm = AESGCM(key)
    data = base64.b64decode(token[4:])
    if len(data) < 13:
        raise ValueError("ciphertext too short")
    nonce, ct = data[:12], data[12:]
    return aesgcm.decrypt(nonce, ct, None).decode()


def maybe_decrypt(value: str) -> str:
    """Decrypt if 'enc:...' format; return as-is for plaintext (migration helper)."""
    if value.startswith("enc:"):
        return decrypt(value)
    return value
