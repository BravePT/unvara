"""Database connection and schema management for BaseHub."""

import base64
import hashlib
import json
import logging
import uuid
from pathlib import Path

import psycopg2
import psycopg2.extras

from core import crypto

logger = logging.getLogger(__name__)

DB_CONF_PATH = Path("/opt/unvara/data/db.conf")
_db_url: str | None = None


# ── connection ─────────────────────────────────────────────────────────────────

def _get_db_url() -> str:
    global _db_url
    if _db_url is not None:
        return _db_url
    if not DB_CONF_PATH.exists():
        raise RuntimeError(f"db.conf not found at {DB_CONF_PATH}")
    for line in DB_CONF_PATH.read_text().splitlines():
        line = line.strip()
        if line.startswith("DB_URL="):
            _db_url = line[len("DB_URL="):]
            return _db_url
    raise RuntimeError("DB_URL not found in db.conf")


def _connect():
    return psycopg2.connect(_get_db_url())


# ── schema ─────────────────────────────────────────────────────────────────────

def _role_subnet(role: str) -> str:
    if role == "database":
        return "10.99.2"
    if role == "backup":
        return "10.99.3"
    return "10.99.0"  # compute, basehub, unknown


def _find_free_wg_ip(role: str, cur) -> str:
    """Return the lowest unused WireGuard IP in the role subnet.

    Starts at .2 — .1 is reserved for BaseHub 1.
    Raises RuntimeError if the /24 is exhausted (unlikely in practice).
    """
    subnet = _role_subnet(role)
    cur.execute(
        "SELECT wg_ip FROM nodes WHERE wg_ip IS NOT NULL AND wg_ip LIKE %s",
        (f"{subnet}.%",),
    )
    used = {row[0] for row in cur.fetchall()}
    for i in range(2, 255):
        candidate = f"{subnet}.{i}"
        if candidate not in used:
            return candidate
    raise RuntimeError(f"No free WireGuard IPs in {subnet}.0/24")


def init_db() -> None:
    """Create tables if they do not exist."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS nodes (
                    id             SERIAL PRIMARY KEY,
                    name           TEXT NOT NULL UNIQUE,
                    ip             TEXT NOT NULL,
                    role           TEXT NOT NULL,
                    status         TEXT NOT NULL DEFAULT 'unknown',
                    registered_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
                    last_seen      TIMESTAMPTZ,
                    wg_ip          VARCHAR(20),
                    wg_public_key  VARCHAR(100)
                )
            """)
            # safe migration — adds columns to existing tables
            cur.execute("ALTER TABLE nodes ADD COLUMN IF NOT EXISTS wg_ip VARCHAR(20)")
            cur.execute("ALTER TABLE nodes ADD COLUMN IF NOT EXISTS wg_public_key VARCHAR(100)")
            cur.execute("ALTER TABLE nodes ADD COLUMN IF NOT EXISTS is_leader BOOLEAN NOT NULL DEFAULT false")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS onboarding_jobs (
                    id             UUID PRIMARY KEY,
                    node_name      TEXT NOT NULL,
                    node_ip        TEXT NOT NULL,
                    node_role      TEXT NOT NULL,
                    status         TEXT NOT NULL DEFAULT 'pending',
                    started_at     TIMESTAMPTZ,
                    finished_at    TIMESTAMPTZ,
                    error_message  TEXT
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS onboarding_steps (
                    id           SERIAL PRIMARY KEY,
                    job_id       UUID NOT NULL REFERENCES onboarding_jobs(id) ON DELETE CASCADE,
                    step_name    TEXT NOT NULL,
                    status       TEXT NOT NULL DEFAULT 'pending',
                    log          TEXT,
                    started_at   TIMESTAMPTZ,
                    finished_at  TIMESTAMPTZ
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id            SERIAL PRIMARY KEY,
                    username      TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role          TEXT NOT NULL DEFAULT 'admin',
                    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
                    last_login    TIMESTAMPTZ
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id          SERIAL PRIMARY KEY,
                    timestamp   TIMESTAMPTZ NOT NULL DEFAULT now(),
                    actor       VARCHAR(64)  NOT NULL DEFAULT 'system',
                    actor_ip    VARCHAR(45),
                    action      VARCHAR(64)  NOT NULL,
                    target      VARCHAR(128),
                    details     JSONB,
                    success     BOOLEAN      NOT NULL DEFAULT true,
                    source_node VARCHAR(64)
                )
            """)
            # safe migration for source_node column on existing installs
            cur.execute("ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS source_node VARCHAR(64)")
            # 0.8.3: TOTP 2FA columns on users
            cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT")
            cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS backup_codes TEXT")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS ssh_keys (
                    id           SERIAL PRIMARY KEY,
                    name         VARCHAR(64)  NOT NULL,
                    public_key   TEXT         NOT NULL,
                    key_type     VARCHAR(32)  NOT NULL,
                    fingerprint  VARCHAR(64)  NOT NULL UNIQUE,
                    added_by     VARCHAR(64)  NOT NULL,
                    added_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
                    last_used_at TIMESTAMPTZ,
                    is_active    BOOLEAN      NOT NULL DEFAULT true
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS node_secrets (
                    node_name  VARCHAR(64) PRIMARY KEY,
                    secret     VARCHAR(128) NOT NULL,
                    created_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
                    updated_at TIMESTAMPTZ  NOT NULL DEFAULT now()
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit_sync_queue (
                    id          SERIAL PRIMARY KEY,
                    target_node VARCHAR(64)  NOT NULL,
                    payload     JSONB        NOT NULL,
                    queued_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_sync_queue_target_id "
                "ON audit_sync_queue (target_node, id)"
            )
            cur.execute("""
                CREATE TABLE IF NOT EXISTS cluster_state (
                    id            INTEGER PRIMARY KEY DEFAULT 1,
                    state_version INTEGER NOT NULL DEFAULT 0,
                    CHECK (id = 1)
                )
            """)
            # safe migration — adds state_hash column to existing installs
            cur.execute("ALTER TABLE cluster_state ADD COLUMN IF NOT EXISTS state_hash TEXT")
            cur.execute("""
                INSERT INTO cluster_state (id, state_version)
                VALUES (1, 0)
                ON CONFLICT (id) DO NOTHING
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS cluster_conflicts (
                    id              SERIAL PRIMARY KEY,
                    peer_name       VARCHAR(64)  NOT NULL,
                    detected_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
                    leader_version  INTEGER      NOT NULL,
                    leader_hash     TEXT         NOT NULL,
                    peer_version    INTEGER      NOT NULL,
                    peer_hash       TEXT         NOT NULL,
                    resolved_at     TIMESTAMPTZ,
                    resolution      TEXT,
                    resolved_by     VARCHAR(64)
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_cluster_conflicts_unresolved "
                "ON cluster_conflicts (peer_name) WHERE resolved_at IS NULL"
            )
            cur.execute("""
                CREATE TABLE IF NOT EXISTS metrics_history (
                    id           SERIAL PRIMARY KEY,
                    node_name    VARCHAR(64) NOT NULL,
                    sampled_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
                    cpu_pct      REAL NOT NULL,
                    mem_pct      REAL NOT NULL,
                    disk_pct     REAL NOT NULL,
                    net_in_kbps  REAL,
                    net_out_kbps REAL
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_metrics_history_node_time "
                "ON metrics_history (node_name, sampled_at DESC)"
            )
            cur.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    id           TEXT PRIMARY KEY,
                    username     VARCHAR(64) NOT NULL,
                    role         VARCHAR(32) NOT NULL,
                    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
                    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    ip           VARCHAR(45),
                    user_agent   VARCHAR(200),
                    is_active    BOOLEAN NOT NULL DEFAULT true
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_sessions_username_active "
                "ON sessions (username) WHERE is_active = true"
            )
            cur.execute("""
                CREATE TABLE IF NOT EXISTS api_keys (
                    id           SERIAL PRIMARY KEY,
                    key_hash     VARCHAR(64) NOT NULL UNIQUE,
                    name         VARCHAR(64) NOT NULL,
                    created_by   VARCHAR(64) NOT NULL,
                    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
                    last_used_at TIMESTAMPTZ,
                    is_active    BOOLEAN NOT NULL DEFAULT true
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS workload_secrets (
                    id           SERIAL PRIMARY KEY,
                    name         VARCHAR(64) NOT NULL UNIQUE,
                    description  VARCHAR(256),
                    ciphertext   TEXT NOT NULL,
                    created_by   VARCHAR(64) NOT NULL,
                    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
                    last_used_at TIMESTAMPTZ
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS runbook_jobs (
                    id            SERIAL PRIMARY KEY,
                    target_node   VARCHAR(64) NOT NULL,
                    playbook      TEXT NOT NULL,
                    playbook_hash VARCHAR(64) NOT NULL,
                    variables     JSONB NOT NULL DEFAULT '[]',
                    secrets_used  JSONB NOT NULL DEFAULT '[]',
                    status        VARCHAR(16) NOT NULL DEFAULT 'pending',
                    output        TEXT NOT NULL DEFAULT '',
                    exit_code     INTEGER,
                    created_by    VARCHAR(64) NOT NULL,
                    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
                    started_at    TIMESTAMPTZ,
                    finished_at   TIMESTAMPTZ
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_runbook_jobs_created "
                "ON runbook_jobs (created_at DESC)"
            )
        conn.commit()
    cleanup_expired_sessions(86400 * 7)
    logger.info("Database tables initialised")


# ── nodes ──────────────────────────────────────────────────────────────────────

def register_local_node(name: str, ip: str, role: str, node_id: int,
                        wg_ip: str, wg_public_key: str, is_leader: bool = False) -> None:
    """Register the local BaseHub node using its known identity from config.json.

    Uses an explicit node_id so assign_node_identity() cannot assign the same
    id to an onboarded node. Advances the SERIAL sequence so all future
    auto-assigned ids are higher than node_id.
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO nodes (id, name, ip, role, status, wg_ip, wg_public_key, is_leader)
                VALUES (%s, %s, %s, %s, 'alive', %s, %s, %s)
                ON CONFLICT (name) DO UPDATE
                  SET ip            = EXCLUDED.ip,
                      status        = 'alive',
                      wg_ip         = EXCLUDED.wg_ip,
                      wg_public_key = EXCLUDED.wg_public_key,
                      is_leader     = EXCLUDED.is_leader,
                      last_seen     = now()
            """, (node_id, name, ip, role, wg_ip, wg_public_key or "", is_leader))
            # Advance the sequence so the next auto-assigned id starts above node_id
            cur.execute("SELECT setval('nodes_id_seq', (SELECT MAX(id) FROM nodes))")
        conn.commit()
    logger.info(f"Local node registered in DB: {name} id={node_id} wg_ip={wg_ip} is_leader={is_leader}")


def register_node(name: str, ip: str, role: str) -> None:
    """Upsert a node record."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO nodes (name, ip, role, status, registered_at)
                VALUES (%s, %s, %s, 'alive', now())
                ON CONFLICT (name) DO UPDATE
                  SET ip        = EXCLUDED.ip,
                      role      = EXCLUDED.role,
                      status    = 'alive',
                      last_seen = now()
            """, (name, ip, role))
        conn.commit()


def get_nodes() -> list[dict]:
    """Return all known nodes ordered by id."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, name, ip, role, status, registered_at, last_seen,
                       wg_ip, wg_public_key, is_leader
                FROM nodes ORDER BY id
            """)
            return [dict(row) for row in cur.fetchall()]


def get_leader() -> dict | None:
    """Return the node marked as preferred leader, or None if none is set."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, name, ip, wg_ip, wg_public_key, role, status, last_seen, is_leader
                FROM nodes WHERE is_leader = true LIMIT 1
            """)
            row = cur.fetchone()
            return dict(row) if row else None


# ── cluster state replication ──────────────────────────────────────────────────

def get_state_version() -> int:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT state_version FROM cluster_state WHERE id = 1")
            row = cur.fetchone()
            return row[0] if row else 0


def increment_state_version() -> int:
    """Atomically increment and return the new state_version. Leader-only."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO cluster_state (id, state_version) VALUES (1, 1)
                ON CONFLICT (id) DO UPDATE
                  SET state_version = cluster_state.state_version + 1
                RETURNING state_version
            """)
            version = cur.fetchone()[0]
        conn.commit()
    return version


def set_state_version(version: int) -> None:
    """Store the state_version received from the leader. Standby-only."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO cluster_state (id, state_version) VALUES (1, %s)
                ON CONFLICT (id) DO UPDATE SET state_version = EXCLUDED.state_version
            """, (version,))
        conn.commit()


def get_state_hash() -> str | None:
    """Return the stored hash of the last successfully applied cluster state."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT state_hash FROM cluster_state WHERE id = 1")
            row = cur.fetchone()
            return row[0] if row else None


def set_state_hash(state_hash: str) -> None:
    """Persist the hash of the current cluster state."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO cluster_state (id, state_version, state_hash)
                VALUES (1, 0, %s)
                ON CONFLICT (id) DO UPDATE SET state_hash = EXCLUDED.state_hash
            """, (state_hash,))
        conn.commit()


# ── cluster conflicts ──────────────────────────────────────────────────────────

def record_conflict(peer_name: str, leader_version: int, leader_hash: str,
                    peer_version: int, peer_hash: str) -> int | None:
    """Insert an unresolved conflict row for a peer.

    If an unresolved conflict already exists for this peer, returns its id
    without inserting a duplicate — avoids a new row on every retry.
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM cluster_conflicts "
                "WHERE peer_name = %s AND resolved_at IS NULL LIMIT 1",
                (peer_name,),
            )
            existing = cur.fetchone()
            if existing:
                return existing[0]
            cur.execute("""
                INSERT INTO cluster_conflicts
                    (peer_name, leader_version, leader_hash, peer_version, peer_hash)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id
            """, (peer_name, leader_version, leader_hash, peer_version, peer_hash))
            new_id = cur.fetchone()[0]
        conn.commit()
    return new_id


def list_unresolved_conflicts() -> list[dict]:
    """Return all unresolved conflicts ordered by detection time."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, peer_name, detected_at,
                       leader_version, leader_hash, peer_version, peer_hash
                FROM cluster_conflicts
                WHERE resolved_at IS NULL
                ORDER BY detected_at
            """)
            return [dict(row) for row in cur.fetchall()]


def has_unresolved_conflict_for(peer_name: str) -> bool:
    """Return True if peer_name has any unresolved conflict."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM cluster_conflicts "
                "WHERE peer_name = %s AND resolved_at IS NULL LIMIT 1",
                (peer_name,),
            )
            return cur.fetchone() is not None


def count_unresolved_conflicts() -> int:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT count(*) FROM cluster_conflicts WHERE resolved_at IS NULL"
            )
            return cur.fetchone()[0]


def resolve_conflicts_for(peer_name: str, resolution: str, resolved_by: str) -> int:
    """Mark all unresolved conflicts for a peer as resolved. Returns rows updated."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE cluster_conflicts
                   SET resolved_at = now(),
                       resolution  = %s,
                       resolved_by = %s
                 WHERE peer_name = %s AND resolved_at IS NULL
            """, (resolution, resolved_by, peer_name))
            updated = cur.rowcount
        conn.commit()
    return updated


def list_users_for_sync() -> list[dict]:
    """Return all users for inclusion in a cluster state push."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT username, password_hash, role, created_at, last_login FROM users"
            )
            return [dict(row) for row in cur.fetchall()]


def upsert_nodes_from_sync(nodes: list[dict]) -> None:
    """Upsert the node registry received from the leader.

    Does not touch registered_at or last_seen — those are local to each node.
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            for n in nodes:
                cur.execute("""
                    INSERT INTO nodes (name, ip, role, status, wg_ip, wg_public_key, is_leader)
                    VALUES (%(name)s, %(ip)s, %(role)s, %(status)s,
                            %(wg_ip)s, %(wg_public_key)s, %(is_leader)s)
                    ON CONFLICT (name) DO UPDATE SET
                        ip           = EXCLUDED.ip,
                        role         = EXCLUDED.role,
                        status       = EXCLUDED.status,
                        wg_ip        = EXCLUDED.wg_ip,
                        wg_public_key= EXCLUDED.wg_public_key,
                        is_leader    = EXCLUDED.is_leader
                """, n)
        conn.commit()


def upsert_users_from_sync(users: list[dict]) -> None:
    """Upsert users received from the leader.

    Does not touch created_at — preserve original timestamp.
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            for u in users:
                cur.execute("""
                    INSERT INTO users (username, password_hash, role, created_at, last_login)
                    VALUES (%(username)s, %(password_hash)s, %(role)s,
                            %(created_at)s, %(last_login)s)
                    ON CONFLICT (username) DO UPDATE SET
                        password_hash = EXCLUDED.password_hash,
                        role          = EXCLUDED.role,
                        last_login    = EXCLUDED.last_login
                """, u)
        conn.commit()


def assign_node_identity(name: str, ip: str, role: str) -> dict:
    """Atomically assign node_id and wg_ip. Returns {node_id, wg_ip}.

    If the node already exists, returns its existing identity without change.
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO nodes (name, ip, role)
                VALUES (%s, %s, %s)
                ON CONFLICT (name) DO UPDATE
                  SET ip = EXCLUDED.ip, role = EXCLUDED.role
                RETURNING id, wg_ip
            """, (name, ip, role))
            node_id, existing_wg_ip = cur.fetchone()
            if existing_wg_ip:
                conn.commit()
                return {"node_id": node_id, "wg_ip": existing_wg_ip}
            # Scan for the lowest free IP so deleted nodes' addresses are reused.
            wg_ip = _find_free_wg_ip(role, cur)
            cur.execute("UPDATE nodes SET wg_ip = %s WHERE id = %s", (wg_ip, node_id))
        conn.commit()
    return {"node_id": node_id, "wg_ip": wg_ip}


def save_wg_key(node_name: str, wg_public_key: str) -> None:
    """Persist the WireGuard public key for a node."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE nodes SET wg_public_key = %s WHERE name = %s",
                (wg_public_key, node_name),
            )
        conn.commit()


def get_wg_peers() -> list[dict]:
    """Return all nodes that have a WireGuard public key, ordered by id."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT name, wg_ip, wg_public_key, ip AS public_ip
                FROM nodes
                WHERE wg_public_key IS NOT NULL AND wg_public_key != ''
                ORDER BY id
            """)
            return [dict(row) for row in cur.fetchall()]


def set_node_role(name: str, role: str) -> bool:
    """Update the role for a node by name. Returns True if a row was updated."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE nodes SET role = %s WHERE name = %s", (role, name))
            updated = cur.rowcount > 0
        conn.commit()
    return updated


def delete_node(name: str) -> bool:
    """Delete a node record and its onboarding jobs by name. Returns True if a row was deleted."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM onboarding_jobs WHERE node_name = %s", (name,))
            cur.execute("DELETE FROM nodes WHERE name = %s", (name,))
            deleted = cur.rowcount > 0
        conn.commit()
    return deleted


def update_last_seen(name: str) -> None:
    """Set last_seen = now() and status = 'alive' for a node."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE nodes SET last_seen = now(), status = 'alive' WHERE name = %s",
                (name,),
            )
        conn.commit()


def mark_unreachable(name: str) -> None:
    """Set status = 'unreachable' for a node."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE nodes SET status = 'unreachable' WHERE name = %s",
                (name,),
            )
        conn.commit()


def get_node_by_name(name: str) -> dict | None:
    """Return a single node record by name, or None if not found."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, name, ip, role, status, registered_at, last_seen,
                       wg_ip, wg_public_key, is_leader
                FROM nodes WHERE name = %s
            """, (name,))
            row = cur.fetchone()
            return dict(row) if row else None


def get_latest_job_for_node(node_name: str) -> str | None:
    """Return the UUID of the most recent onboarding job for a node, or None."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id FROM onboarding_jobs
                WHERE node_name = %s
                ORDER BY started_at DESC
                LIMIT 1
            """, (node_name,))
            row = cur.fetchone()
            return str(row[0]) if row else None


# ── users ─────────────────────────────────────────────────────────────────────

def create_user(username: str, password_hash: str, role: str) -> int:
    """Insert a new user. Returns the new user's id."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO users (username, password_hash, role)
                VALUES (%s, %s, %s)
                RETURNING id
            """, (username, password_hash, role))
            user_id: int = cur.fetchone()[0]
        conn.commit()
    logger.info(f"User created: {username!r} role={role!r}")
    return user_id


def get_user_by_username(username: str) -> dict | None:
    """Return a user record by username, or None if not found."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, username, password_hash, role, created_at, last_login,
                       totp_secret, backup_codes
                FROM users WHERE username = %s
            """, (username,))
            row = cur.fetchone()
            return dict(row) if row else None


def count_users() -> int:
    """Return the total number of registered users."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM users")
            return cur.fetchone()[0]


def update_last_login(username: str) -> None:
    """Set last_login = now() for the given user."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET last_login = now() WHERE username = %s",
                (username,),
            )
        conn.commit()


def list_users() -> list[dict]:
    """Return all users ordered by creation date."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, username, role, created_at, last_login FROM users ORDER BY created_at ASC"
            )
            return [dict(r) for r in cur.fetchall()]


def delete_user(username: str) -> None:
    """Delete a user by username."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM users WHERE username = %s", (username,))
        conn.commit()
    logger.info(f"User deleted: {username!r}")


def count_admins() -> int:
    """Return the number of users with admin role."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'")
            return cur.fetchone()[0]


def set_user_totp(username: str, encrypted_secret: str, encrypted_backup_codes: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET totp_secret = %s, backup_codes = %s WHERE username = %s",
                (encrypted_secret, encrypted_backup_codes, username),
            )
        conn.commit()


def clear_user_totp(username: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET totp_secret = NULL, backup_codes = NULL WHERE username = %s",
                (username,),
            )
        conn.commit()


def consume_backup_code(username: str, code: str) -> bool:
    """Remove a backup code if present. Returns True if the code was valid."""
    user = get_user_by_username(username)
    if not user or not user.get("backup_codes"):
        return False
    try:
        codes = json.loads(crypto.maybe_decrypt(user["backup_codes"]))
    except Exception:
        return False
    if code not in codes:
        return False
    codes.remove(code)
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET backup_codes = %s WHERE username = %s",
                (crypto.encrypt(json.dumps(codes)), username),
            )
        conn.commit()
    return True


def update_password(username: str, new_hash: str) -> bool:
    """Update the password hash for a user. Returns True if a row was updated."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET password_hash = %s WHERE username = %s",
                (new_hash, username),
            )
            updated = cur.rowcount > 0
        conn.commit()
    return updated


# ── sessions ──────────────────────────────────────────────────────────────────

def create_session(session_id: str, username: str, role: str,
                   ip: str, user_agent: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO sessions (id, username, role, ip, user_agent)
                VALUES (%s, %s, %s, %s, %s)
            """, (
                session_id, username, role,
                ip[:45] if ip else None,
                user_agent[:200] if user_agent else None,
            ))
        conn.commit()


def get_session(session_id: str) -> dict | None:
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, username, role, created_at, last_seen_at, ip, user_agent, is_active "
                "FROM sessions WHERE id = %s",
                (session_id,),
            )
            row = cur.fetchone()
            return dict(row) if row else None


def touch_session(session_id: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE sessions SET last_seen_at = now() WHERE id = %s AND is_active = true",
                (session_id,),
            )
        conn.commit()


def deactivate_session(session_id: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE sessions SET is_active = false WHERE id = %s",
                (session_id,),
            )
        conn.commit()


def deactivate_all_sessions_for_user(username: str) -> int:
    """Deactivate all active sessions for a user. Returns count deactivated."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE sessions SET is_active = false "
                "WHERE username = %s AND is_active = true",
                (username,),
            )
            count = cur.rowcount
        conn.commit()
    return count


def list_sessions(username: str | None = None) -> list[dict]:
    """Return active sessions ordered by last_seen_at descending.

    If username is given, only that user's sessions; otherwise all sessions.
    """
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if username:
                cur.execute("""
                    SELECT id, username, role, created_at, last_seen_at, ip, user_agent
                    FROM sessions WHERE is_active = true AND username = %s
                    ORDER BY last_seen_at DESC
                """, (username,))
            else:
                cur.execute("""
                    SELECT id, username, role, created_at, last_seen_at, ip, user_agent
                    FROM sessions WHERE is_active = true
                    ORDER BY last_seen_at DESC
                """)
            return [dict(r) for r in cur.fetchall()]


def cleanup_expired_sessions(max_age_seconds: int) -> int:
    """Delete inactive sessions and sessions not seen within max_age_seconds."""
    try:
        with _connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    DELETE FROM sessions
                    WHERE is_active = false
                       OR last_seen_at < now() - make_interval(secs => %s)
                """, (max_age_seconds,))
                count = cur.rowcount
            conn.commit()
        return count
    except Exception as exc:
        logger.warning(f"cleanup_expired_sessions: {exc}")
        return 0


# ── api keys ──────────────────────────────────────────────────────────────────

def create_api_key(name: str, key_hash: str, created_by: str) -> dict:
    """Insert a new API key record. Returns the inserted row."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                INSERT INTO api_keys (name, key_hash, created_by)
                VALUES (%s, %s, %s)
                RETURNING id, name, key_hash, created_by, created_at, last_used_at, is_active
            """, (name[:64], key_hash, created_by[:64]))
            row = dict(cur.fetchone())
        conn.commit()
    return row


def get_api_key_by_hash(key_hash: str) -> dict | None:
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, name, key_hash, created_by, created_at, last_used_at, is_active "
                "FROM api_keys WHERE key_hash = %s",
                (key_hash,),
            )
            row = cur.fetchone()
            return dict(row) if row else None


def list_api_keys() -> list[dict]:
    """Return all API keys ordered by creation date."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, name, created_by, created_at, last_used_at, is_active "
                "FROM api_keys ORDER BY created_at DESC"
            )
            return [dict(r) for r in cur.fetchall()]


def deactivate_api_key(key_id: int) -> bool:
    """Revoke an API key. Returns True if a row was updated."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE api_keys SET is_active = false WHERE id = %s",
                (key_id,),
            )
            updated = cur.rowcount > 0
        conn.commit()
    return updated


def touch_api_key(key_id: int) -> None:
    """Update last_used_at for an API key."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE api_keys SET last_used_at = now() WHERE id = %s",
                (key_id,),
            )
        conn.commit()


# ── jobs ───────────────────────────────────────────────────────────────────────

def create_job(job_id: str, node_name: str, node_ip: str, node_role: str) -> None:
    """Insert a new onboarding job with the given id."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO onboarding_jobs (id, node_name, node_ip, node_role, status, started_at)
                VALUES (%s, %s, %s, %s, 'pending', now())
            """, (job_id, node_name, node_ip, node_role))
        conn.commit()


def update_job_status(job_id: str, status: str, error: str | None = None) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE onboarding_jobs
                SET status        = %s,
                    finished_at   = CASE WHEN %s IN ('success', 'failed') THEN now()
                                         ELSE finished_at END,
                    error_message = %s
                WHERE id = %s
            """, (status, status, error, job_id))
        conn.commit()


def add_job_step(job_id: str, step_name: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO onboarding_steps (job_id, step_name, status, started_at)
                VALUES (%s, %s, 'running', now())
            """, (job_id, step_name))
        conn.commit()


def update_step(job_id: str, step_name: str, status: str, log: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE onboarding_steps
                SET status      = %s,
                    log         = %s,
                    finished_at = now()
                WHERE job_id = %s AND step_name = %s
            """, (status, log, job_id, step_name))
        conn.commit()


def get_job(job_id: str) -> dict | None:
    """Return a job dict with its steps, or None if not found."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, node_name, node_ip, node_role, status,
                       started_at, finished_at, error_message
                FROM onboarding_jobs WHERE id = %s
            """, (job_id,))
            row = cur.fetchone()
            if row is None:
                return None
            job = dict(row)
            cur.execute("""
                SELECT id, step_name, status, log, started_at, finished_at
                FROM onboarding_steps WHERE job_id = %s ORDER BY id
            """, (job_id,))
            job["steps"] = [dict(r) for r in cur.fetchall()]
            return job


# ── audit log ──────────────────────────────────────────────────────────────────

def log_audit(
    actor: str,
    actor_ip: str | None,
    action: str,
    target: str | None = None,
    details: dict | None = None,
    success: bool = True,
) -> None:
    """Insert a row into audit_log.

    Never raises — audit failures are logged as warnings and swallowed so
    they cannot break the calling route.
    """
    try:
        details_val = json.dumps(details) if details is not None else None
        with _connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_log (actor, actor_ip, action, target, details, success)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        (actor or "system")[:64],
                        (actor_ip or None) and actor_ip[:45],
                        action[:64],
                        target[:128] if target else None,
                        details_val,
                        success,
                    ),
                )
            conn.commit()
    except Exception as exc:
        logger.warning(f"log_audit failed ({action!r}): {exc}")


def log_audit_external(
    timestamp: str,
    actor: str,
    actor_ip: str | None,
    action: str,
    target: str | None,
    details: dict | None,
    success: bool,
    source_node: str | None,
) -> None:
    """Insert an audit entry received from another node, preserving its original timestamp."""
    try:
        details_val = json.dumps(details) if details is not None else None
        with _connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 1 FROM audit_log
                    WHERE timestamp = %s::timestamptz
                      AND actor = %s
                      AND action = %s
                      AND target IS NOT DISTINCT FROM %s
                      AND source_node IS NOT DISTINCT FROM %s
                      AND details IS NOT DISTINCT FROM %s::jsonb
                    LIMIT 1
                    """,
                    (
                        timestamp,
                        (actor or "system")[:64],
                        action[:64],
                        target[:128] if target else None,
                        source_node[:64] if source_node else None,
                        details_val,
                    ),
                )
                if cur.fetchone():
                    return
                cur.execute(
                    """
                    INSERT INTO audit_log
                        (timestamp, actor, actor_ip, action, target, details, success, source_node)
                    VALUES (%s::timestamptz, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        timestamp,
                        (actor or "system")[:64],
                        (actor_ip or None) and actor_ip[:45],
                        action[:64],
                        target[:128] if target else None,
                        details_val,
                        success,
                        source_node[:64] if source_node else None,
                    ),
                )
            conn.commit()
    except Exception as exc:
        logger.warning(f"log_audit_external failed ({action!r}): {exc}")


def add_audit_sync_pending(target_node: str, payload_json: str) -> None:
    """Queue an audit entry for delivery to a currently-unreachable node."""
    try:
        with _connect() as conn:
            with conn.cursor() as cur:
                target = target_node[:64]
                cur.execute(
                    """
                    SELECT 1 FROM audit_sync_queue
                    WHERE target_node = %s AND payload = %s::jsonb
                    LIMIT 1
                    """,
                    (target, payload_json),
                )
                if cur.fetchone():
                    return
                cur.execute(
                    "INSERT INTO audit_sync_queue (target_node, payload) VALUES (%s, %s::jsonb)",
                    (target, payload_json),
                )
                cur.execute(
                    """
                    DELETE FROM audit_sync_queue
                    WHERE target_node = %s
                      AND id NOT IN (
                          SELECT id FROM audit_sync_queue
                          WHERE target_node = %s
                          ORDER BY id DESC
                          LIMIT 1000
                      )
                    """,
                    (target, target),
                )
            conn.commit()
    except Exception as exc:
        logger.warning(f"add_audit_sync_pending failed: {exc}")


def get_audit_sync_pending(target_node: str) -> list[dict]:
    """Return up to 100 queued audit entries for a node, oldest first."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """SELECT id, payload FROM audit_sync_queue
                   WHERE target_node = %s ORDER BY id LIMIT 100""",
                (target_node,),
            )
            return [{"id": row["id"], "payload": json.dumps(row["payload"])} for row in cur.fetchall()]


def clear_audit_sync_pending(ids: list[int]) -> None:
    """Delete successfully delivered queue entries by id."""
    if not ids:
        return
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM audit_sync_queue WHERE id = ANY(%s)", (ids,))
        conn.commit()


def get_audit_log(
    limit: int = 50,
    offset: int = 0,
    actor: str | None = None,
    action: str | None = None,
    since: str | None = None,
) -> tuple[list[dict], int]:
    """Return (rows, total_count) from audit_log, newest first.

    Optional filters: actor (exact), action (exact), since (ISO date string).
    """
    conditions: list[str] = []
    params: list = []

    if actor:
        conditions.append("actor = %s")
        params.append(actor)
    if action:
        conditions.append("action = %s")
        params.append(action)
    if since:
        conditions.append("timestamp >= %s::timestamptz")
        params.append(since)

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(f"SELECT COUNT(*) AS total FROM audit_log {where}", params)
            total: int = cur.fetchone()["total"]

            cur.execute(
                f"""
                SELECT id, timestamp, actor, actor_ip, action, target, details, success
                FROM audit_log {where}
                ORDER BY timestamp DESC
                LIMIT %s OFFSET %s
                """,
                params + [limit, offset],
            )
            rows = [dict(r) for r in cur.fetchall()]

    return rows, total


def get_recent_audit_entries(limit: int = 8) -> list[dict]:
    """Return the most recent audit log entries, newest first."""
    rows, _ = get_audit_log(limit=limit)
    return rows


# ── ssh keys ───────────────────────────────────────────────────────────────────

def _compute_ssh_fingerprint(public_key: str) -> str:
    """Return SHA256 fingerprint in the same format as ssh-keygen -lf."""
    parts = public_key.strip().split()
    if len(parts) < 2:
        raise ValueError("Invalid SSH public key: expected at least type and key fields")
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    key_bytes = base64.b64decode(padded)
    digest = hashlib.sha256(key_bytes).digest()
    fp = base64.b64encode(digest).rstrip(b"=").decode()
    return f"SHA256:{fp}"


def add_ssh_key(name: str, public_key: str, added_by: str) -> dict:
    """Parse, fingerprint, and insert a new SSH public key. Returns the inserted record.

    Raises ValueError for malformed keys.
    Raises psycopg2.errors.UniqueViolation if the fingerprint already exists.
    """
    pub = public_key.strip()
    parts = pub.split()
    if len(parts) < 2:
        raise ValueError("Invalid SSH public key format")
    key_type = parts[0]
    fingerprint = _compute_ssh_fingerprint(pub)
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO ssh_keys (name, public_key, key_type, fingerprint, added_by)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, name, public_key, key_type, fingerprint,
                          added_by, added_at, last_used_at, is_active
                """,
                (name[:64], pub, key_type[:32], fingerprint, added_by[:64]),
            )
            row = dict(cur.fetchone())
        conn.commit()
    logger.info(f"SSH key added: {name!r} {fingerprint} by {added_by!r}")
    return row


def list_ssh_keys(active_only: bool = True) -> list[dict]:
    """Return SSH key records ordered by id. Filters to active keys when active_only=True."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if active_only:
                cur.execute("""
                    SELECT id, name, public_key, key_type, fingerprint,
                           added_by, added_at, last_used_at, is_active
                    FROM ssh_keys WHERE is_active = true ORDER BY id
                """)
            else:
                cur.execute("""
                    SELECT id, name, public_key, key_type, fingerprint,
                           added_by, added_at, last_used_at, is_active
                    FROM ssh_keys ORDER BY id
                """)
            return [dict(r) for r in cur.fetchall()]


def get_ssh_key(key_id: int) -> dict | None:
    """Return a single SSH key record by id, or None if not found."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, name, public_key, key_type, fingerprint,
                       added_by, added_at, last_used_at, is_active
                FROM ssh_keys WHERE id = %s
            """, (key_id,))
            row = cur.fetchone()
            return dict(row) if row else None


def count_active_ssh_keys() -> int:
    """Return the number of currently active SSH keys."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ssh_keys WHERE is_active = true")
            return cur.fetchone()[0]


def deactivate_ssh_key(key_id: int) -> bool:
    """Set is_active=false for a key. Returns True if a row was updated.

    Caller is responsible for checking the last-key safeguard before calling this.
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE ssh_keys SET is_active = false WHERE id = %s",
                (key_id,),
            )
            updated = cur.rowcount > 0
        conn.commit()
    return updated


def reactivate_ssh_key(key_id: int) -> bool:
    """Set is_active=true for a key. Returns True if a row was updated."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE ssh_keys SET is_active = true WHERE id = %s",
                (key_id,),
            )
            updated = cur.rowcount > 0
        conn.commit()
    return updated


def delete_ssh_key(key_id: int) -> bool:
    """Hard-delete an SSH key record. Returns True if a row was deleted.

    Caller MUST verify the key is inactive before calling this.
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM ssh_keys WHERE id = %s",
                (key_id,),
            )
            deleted = cur.rowcount > 0
        conn.commit()
    return deleted


def upsert_ssh_keys_from_sync(keys: list[dict]) -> None:
    """Apply a key list received from the leader.

    Upserts by fingerprint (the stable deduplication key). Updates name and
    is_active from the leader; never duplicates an existing fingerprint.
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            for key in keys:
                cur.execute(
                    """
                    INSERT INTO ssh_keys
                        (name, public_key, key_type, fingerprint, added_by, is_active)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (fingerprint) DO UPDATE
                        SET name      = EXCLUDED.name,
                            is_active = EXCLUDED.is_active,
                            public_key = EXCLUDED.public_key
                    """,
                    (
                        key["name"][:64],
                        key["public_key"],
                        key["key_type"][:32],
                        key["fingerprint"][:64],
                        key["added_by"][:64],
                        key["is_active"],
                    ),
                )
        conn.commit()


# ── node secrets (HMAC) ────────────────────────────────────────────────────────

def get_node_secret(node_name: str) -> str | None:
    """Return the (decrypted) HMAC secret for a node, or None if not found."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT secret FROM node_secrets WHERE node_name = %s",
                (node_name,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return crypto.maybe_decrypt(row[0])


def set_node_secret(node_name: str, secret: str) -> None:
    """Encrypt and upsert a node's HMAC secret."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO node_secrets (node_name, secret)
                VALUES (%s, %s)
                ON CONFLICT (node_name) DO UPDATE
                  SET secret     = EXCLUDED.secret,
                      updated_at = now()
                """,
                (node_name, crypto.encrypt(secret)),
            )
        conn.commit()


def list_node_secrets() -> dict[str, str]:
    """Return {node_name: plaintext_secret} for all nodes."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT node_name, secret FROM node_secrets")
            return {row[0]: crypto.maybe_decrypt(row[1]) for row in cur.fetchall()}


# ── metrics history ────────────────────────────────────────────────────────────

def insert_metric(
    node_name: str,
    cpu_pct: float,
    mem_pct: float,
    disk_pct: float,
    net_in_kbps: float,
    net_out_kbps: float,
) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO metrics_history
                    (node_name, cpu_pct, mem_pct, disk_pct, net_in_kbps, net_out_kbps)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (node_name, cpu_pct, mem_pct, disk_pct, net_in_kbps, net_out_kbps),
            )
        conn.commit()


def get_metrics_history(node_name: str, hours: int) -> list[dict]:
    """Return metrics rows for node_name over the last `hours` hours, oldest first.

    Downsampled to at most 720 points so the SVG chart stays manageable.
    """
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT sampled_at, cpu_pct, mem_pct, disk_pct, net_in_kbps, net_out_kbps
                FROM metrics_history
                WHERE node_name = %s
                  AND sampled_at >= now() - make_interval(hours => %s)
                ORDER BY sampled_at ASC
                """,
                (node_name, hours),
            )
            rows = [dict(r) for r in cur.fetchall()]
    if len(rows) > 720:
        step = len(rows) // 720
        rows = rows[::step]
    return rows


def delete_old_metrics(days: int = 14) -> int:
    """Delete metrics older than `days` days. Returns the number of rows removed."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM metrics_history WHERE sampled_at < now() - make_interval(days => %s)",
                (days,),
            )
            deleted = cur.rowcount
        conn.commit()
    return deleted


def delete_node_secret(node_name: str) -> None:
    """Remove a node's HMAC secret (called on node removal)."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM node_secrets WHERE node_name = %s",
                (node_name,),
            )
        conn.commit()


# ── workload secrets ───────────────────────────────────────────────────────────

def create_workload_secret(
    name: str, ciphertext: str, created_by: str, description: str = ""
) -> int:
    """Store an encrypted workload secret. Returns the new row id."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO workload_secrets (name, description, ciphertext, created_by)
                VALUES (%s, %s, %s, %s)
                RETURNING id
                """,
                (name, description or None, ciphertext, created_by),
            )
            row_id = cur.fetchone()[0]
        conn.commit()
    return row_id


def list_workload_secrets() -> list[dict]:
    """Return all secrets — name, description, metadata. No ciphertext."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, name, description, created_by, created_at, last_used_at
                FROM workload_secrets
                ORDER BY created_at DESC
            """)
            return [dict(r) for r in cur.fetchall()]


def get_workload_secret(secret_id: int) -> dict | None:
    """Return a secret including decrypted value. Returns None if not found."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, name, description, ciphertext, created_by, created_at "
                "FROM workload_secrets WHERE id = %s",
                (secret_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            r = dict(row)
            r["value"] = crypto.decrypt(r.pop("ciphertext"))
            return r


def get_workload_secret_by_name(name: str) -> dict | None:
    """Return a secret by name including decrypted value. Returns None if not found."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, name, description, ciphertext, created_by, created_at "
                "FROM workload_secrets WHERE name = %s",
                (name,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            r = dict(row)
            r["value"] = crypto.decrypt(r.pop("ciphertext"))
            return r


def delete_workload_secret(secret_id: int) -> bool:
    """Hard-delete a secret. Returns True if a row was deleted."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM workload_secrets WHERE id = %s",
                (secret_id,),
            )
            deleted = cur.rowcount > 0
        conn.commit()
    return deleted


def touch_workload_secret(secret_id: int) -> None:
    """Update last_used_at for a secret (called at injection time)."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE workload_secrets SET last_used_at = now() WHERE id = %s",
                (secret_id,),
            )
        conn.commit()


# ── runbook jobs ───────────────────────────────────────────────────────────────

def create_runbook_job(
    target_node: str,
    playbook: str,
    playbook_hash: str,
    variables: list,
    secrets_used: list,
    created_by: str,
) -> int:
    """Insert a new runbook job and return its id."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO runbook_jobs
                    (target_node, playbook, playbook_hash, variables, secrets_used, created_by)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    target_node, playbook, playbook_hash,
                    json.dumps(variables), json.dumps(secrets_used),
                    created_by,
                ),
            )
            row_id = cur.fetchone()[0]
        conn.commit()
    return row_id


def get_runbook_job(job_id: int) -> dict | None:
    """Return a single runbook job by id."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM runbook_jobs WHERE id = %s",
                (job_id,),
            )
            row = cur.fetchone()
            return dict(row) if row else None


def list_runbook_jobs(limit: int = 30) -> list[dict]:
    """Return recent runbook jobs, newest first."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, target_node, playbook_hash, variables, secrets_used, "
                "status, exit_code, created_by, created_at, started_at, finished_at "
                "FROM runbook_jobs ORDER BY created_at DESC LIMIT %s",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]


def set_runbook_job_started(job_id: int) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE runbook_jobs SET status = 'running', started_at = now() WHERE id = %s",
                (job_id,),
            )
        conn.commit()


def set_runbook_job_finished(job_id: int, status: str, exit_code: int | None) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE runbook_jobs SET status = %s, exit_code = %s, finished_at = now() WHERE id = %s",
                (status, exit_code, job_id),
            )
        conn.commit()


def append_runbook_job_output(job_id: int, chunk: str) -> None:
    """Append a chunk of text to the job output column."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE runbook_jobs SET output = output || %s WHERE id = %s",
                (chunk, job_id),
            )
        conn.commit()


def set_runbook_job_output(job_id: int, output: str) -> None:
    """Overwrite the full output column (used for post-job redaction sweep)."""
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE runbook_jobs SET output = %s WHERE id = %s",
                (output, job_id),
            )
        conn.commit()


def delete_runbook_job(job_id: int) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM runbook_jobs WHERE id = %s", (job_id,))
        conn.commit()


def get_runbook_count_for_node(node_name: str) -> int:
    """Count of all runbook_jobs for a given node."""
    try:
        with _connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) FROM runbook_jobs WHERE target_node = %s",
                    (node_name,),
                )
                return cur.fetchone()[0]
    except Exception:
        return 0
