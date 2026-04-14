"""Database connection and schema management for BaseHub."""

import logging
import uuid
from pathlib import Path

import psycopg2
import psycopg2.extras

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
                    last_seen      TIMESTAMPTZ
                )
            """)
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
        conn.commit()
    logger.info("Database tables initialised")


# ── nodes ──────────────────────────────────────────────────────────────────────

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
                SELECT id, name, ip, role, status, registered_at, last_seen
                FROM nodes ORDER BY id
            """)
            return [dict(row) for row in cur.fetchall()]


def get_node_by_name(name: str) -> dict | None:
    """Return a single node record by name, or None if not found."""
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT id, name, ip, role, status, registered_at, last_seen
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


# ── jobs ───────────────────────────────────────────────────────────────────────

def create_job(node_name: str, node_ip: str, node_role: str) -> str:
    """Insert a new onboarding job and return its UUID."""
    job_id = str(uuid.uuid4())
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO onboarding_jobs (id, node_name, node_ip, node_role, status, started_at)
                VALUES (%s, %s, %s, %s, 'pending', now())
            """, (job_id, node_name, node_ip, node_role))
        conn.commit()
    return job_id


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
