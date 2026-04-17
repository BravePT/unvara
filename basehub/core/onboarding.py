"""Node onboarding — runs Ansible playbook and streams job status."""

import json
import logging
import os
from datetime import datetime
import re
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import httpx

from core import hmac_auth

logger = logging.getLogger(__name__)

try:
    from core import database as _db
    _DB_AVAILABLE = True
except Exception:
    _DB_AVAILABLE = False

CONFIG_PATH      = Path("/opt/unvara/config.json")
PLAYBOOK_PATH    = Path("/opt/unvara/ansible/playbooks/onboard_node.yml")
_KNOWN_HOSTS     = Path("/opt/unvara/home/.ssh/known_hosts")
BASEHUB_PORT     = 7700
ANSIBLE_PLAYBOOK = "/opt/unvara/venv/bin/ansible-playbook"

JobStatus  = Literal["pending", "running", "success", "failed"]
StepStatus = Literal["pending", "running", "ok", "changed", "failed", "skipped"]

# protects config read-modify-write when multiple jobs finish concurrently
_config_lock: threading.Lock = threading.Lock()

# in-memory job store
_jobs: dict[str, "OnboardingJob"] = {}


# ── data classes ───────────────────────────────────────────────────────────────

@dataclass
class Step:
    step:      str
    status:    StepStatus = "pending"
    log:       str        = ""
    timestamp: float      = field(default_factory=time.time)


@dataclass
class OnboardingJob:
    job_id:    str
    node_ip:   str
    node_name: str
    node_role: str
    status:    JobStatus       = "pending"
    steps:     list[Step]      = field(default_factory=list)
    error:     str             = ""
    started_at:  float | None  = None
    finished_at: float | None  = None
    log_path:    str           = ""
    wg_ip:       str           = ""


# ── public API ─────────────────────────────────────────────────────────────────

def run_onboarding(
    ip:       str,
    password: str,
    name:     str,
    role:     str,
) -> str:
    """Start an onboarding job in a background thread and return the job_id."""
    job_id = str(uuid.uuid4())
    job = OnboardingJob(job_id=job_id, node_ip=ip, node_name=name, node_role=role)
    _jobs[job_id] = job
    if _DB_AVAILABLE:
        try:
            _db.create_job(job_id, name, ip, role)
        except Exception as exc:
            logger.warning(f"[{job_id}] DB job create failed: {exc}")

    thread = threading.Thread(
        target=_run_job,
        args=(job, password),
        daemon=True,
        name=f"onboard-{name}",
    )
    thread.start()
    logger.info(f"[{job_id}] Onboarding job queued for {name} ({ip})")
    return job_id


def get_job(job_id: str) -> OnboardingJob | None:
    """Return the job with the given id. Tries DB first, falls back to in-memory store."""
    if _DB_AVAILABLE:
        try:
            db_job = _db.get_job(job_id)
            if db_job:
                return db_job
        except Exception:
            pass
    return _jobs.get(job_id)


# ── internals ─────────────────────────────────────────────────────────────────

def _run_job(job: OnboardingJob, password: str) -> None:
    job.status     = "running"
    job.started_at = time.time()
    inv_path: str | None = None
    log_file = None

    log_path = f"/opt/unvara/logs/onboard-{job.job_id}.log"
    job.log_path = log_path

    try:
        try:
            log_file = open(log_path, "w")
        except OSError as exc:
            logger.warning(f"[{job.job_id}] Cannot open log file {log_path}: {exc}")

        inv_path = _write_inventory(job.node_ip, password)

        # Assign node identity atomically before starting Ansible
        wg_ip = ""
        if _DB_AVAILABLE:
            try:
                identity = _db.assign_node_identity(job.node_name, job.node_ip, job.node_role)
                wg_ip    = identity["wg_ip"]
                job.wg_ip = wg_ip
            except Exception as exc:
                logger.warning(f"[{job.job_id}] assign_node_identity failed: {exc}")

        # Generate the new node's HMAC secret and update the local peer map
        # before Ansible runs — Ansible writes both files onto the new node.
        peer_map: dict[str, str] = {}
        if _DB_AVAILABLE:
            try:
                existing_secret = _db.get_node_secret(job.node_name)
                if existing_secret:
                    new_secret = existing_secret
                else:
                    new_secret = hmac_auth.generate_secret()
                    _db.set_node_secret(job.node_name, new_secret)
                    try:
                        _db.log_audit(
                            actor="system", actor_ip=None,
                            action="hmac_secret_generated", target=job.node_name,
                            details={"reason": "onboarding", "job_id": job.job_id},
                        )
                    except Exception:
                        pass
                peer_map = hmac_auth.load_peer_secrets()
                peer_map[job.node_name] = new_secret
                hmac_auth.save_peer_secrets(peer_map)
            except Exception as exc:
                logger.warning(f"[{job.job_id}] HMAC secret provisioning failed: {exc}")

        # Load all active SSH public keys from DB; fall back to config.json
        ssh_public_keys = ""
        if _DB_AVAILABLE:
            try:
                active_keys = _db.list_ssh_keys(active_only=True)
                ssh_public_keys = "\n".join(k["public_key"] for k in active_keys)
            except Exception as exc:
                logger.warning(f"[{job.job_id}] Failed to load SSH keys from DB: {exc}")
        if not ssh_public_keys:
            ssh_public_keys = _load_config().get("ssh_public_key", "")
        if not ssh_public_keys:
            raise RuntimeError("No SSH public keys configured — complete setup first")

        config              = _load_config()
        basehub1_public_ip  = config.get("node_ip", "")
        basehub1_api        = f"http://{basehub1_public_ip}:7700" if basehub1_public_ip else ""
        basehub1_pubkey     = _read_wg_pubkey()
        basehub1_token      = _read_auth_token()

        logger.info(
            f"[{job.job_id}] basehub1_api = {basehub1_api} (from config.json node_ip)"
        )

        if log_file:
            try:
                log_file.write(
                    f"=== Unvara Onboarding Log ===\n"
                    f"Job:    {job.job_id}\n"
                    f"Node:   {job.node_name} ({job.node_ip})\n"
                    f"Role:   {job.node_role}\n"
                    f"WG IP:  {job.wg_ip}\n"
                    f"Started: {datetime.utcnow().isoformat()}\n"
                    f"BaseHub: {basehub1_api}\n"
                    f"=============================\n\n"
                )
                log_file.flush()
            except OSError as exc:
                logger.warning(f"[{job.job_id}] Cannot write log header: {exc}")

        new_node_secret = peer_map.get(job.node_name, "")
        cmd = [
            ANSIBLE_PLAYBOOK,
            "-v",
            str(PLAYBOOK_PATH),
            "-i", inv_path,
            "--extra-vars", json.dumps({
                "node_name":        job.node_name,
                "node_role":        job.node_role,
                "ssh_public_keys":  ssh_public_keys,
                "wg_ip":            wg_ip,
                "basehub1_ip":      basehub1_public_ip,
                "basehub1_wg_ip":   "10.99.0.1",
                "basehub1_pubkey":  basehub1_pubkey,
                "basehub1_api":     basehub1_api,
                "basehub1_token":   basehub1_token,
                "hmac_secret":      new_node_secret,
                "hmac_peer_map":    json.dumps(peer_map),
            }),
        ]

        logger.info(f"[{job.job_id}] Starting: {job.node_name} ({job.node_ip}) role={job.node_role}")

        proc = subprocess.Popen(
            cmd,
            cwd=PLAYBOOK_PATH.parent.parent,  # ansible/ — so ansible.cfg is found
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        _stream_output(job, proc, log_file)
        proc.wait()

        if proc.returncode == 0:
            job.status = "success"
            logger.info(f"[{job.job_id}] Onboarding succeeded: {job.node_name} ({job.node_ip})")
            _register_node(job)
            if _DB_AVAILABLE:
                try:
                    _db.update_job_status(job.job_id, "success")
                    _db.register_node(job.node_name, job.node_ip, job.node_role)
                except Exception as exc:
                    logger.warning(f"[{job.job_id}] DB register failed: {exc}")
            # Push the updated peer_secrets map to all already-onboarded peers
            # so they accept signed requests from the new node. The new node
            # itself already has the map from Ansible.
            try:
                _push_peer_secrets(peer_map, exclude={job.node_name})
            except Exception as exc:
                logger.warning(f"[{job.job_id}] Peer secret broadcast failed: {exc}")
            _db.log_audit(
                actor="system", actor_ip=None,
                action="node_added", target=job.node_name,
                details={"ip": job.node_ip, "role": job.node_role,
                         "wg_ip": job.wg_ip, "job_id": job.job_id},
            )
        else:
            job.status = "failed"
            last_err = _last_error(job)
            job.error = last_err or f"ansible-playbook exited with code {proc.returncode}"
            logger.error(
                f"[{job.job_id}] Onboarding failed: {job.node_name} ({job.node_ip}) — {job.error}"
            )
            # Clean up the host key so re-onboarding the same IP won't hit a known_hosts conflict
            _remove_known_host(job.node_ip)
            _db.log_audit(
                actor="system", actor_ip=None,
                action="node_add_failed", target=job.node_name,
                details={"ip": job.node_ip, "role": job.node_role,
                         "job_id": job.job_id, "error": job.error},
                success=False,
            )
            if _DB_AVAILABLE:
                try:
                    _db.update_job_status(job.job_id, "failed", job.error)
                except Exception as exc:
                    logger.warning(f"[{job.job_id}] DB update failed: {exc}")

    except FileNotFoundError:
        job.status = "failed"
        job.error  = "ansible-playbook not found — is Ansible installed?"
        logger.error(f"[{job.job_id}] {job.error}")

    except Exception as exc:
        job.status = "failed"
        job.error  = str(exc)
        logger.error(f"[{job.job_id}] Unexpected error: {exc}", exc_info=True)

    finally:
        job.finished_at = time.time()
        if log_file:
            try:
                log_file.write(f"\n--- Job {job.job_id} finished: {job.status} ---\n")
                log_file.close()
            except OSError:
                pass
        if inv_path and os.path.exists(inv_path):
            os.unlink(inv_path)


# ── inventory ──────────────────────────────────────────────────────────────────

def _write_inventory(ip: str, password: str) -> str:
    """Write a temporary YAML inventory file and return its path.

    mkstemp creates the file with mode 0600, so credentials are not world-readable.
    """
    fd, path = tempfile.mkstemp(suffix=".yml", prefix="unvara-inv-")
    try:
        content = (
            "all:\n"
            "  hosts:\n"
            f"    {ip}:\n"
            f"      ansible_user: root\n"
            f"      ansible_password: {json.dumps(password)}\n"
            f"      ansible_ssh_common_args: '-o StrictHostKeyChecking=accept-new'\n"
        )
        with os.fdopen(fd, "w") as f:
            f.write(content)
    except Exception:
        os.unlink(path)
        raise
    return path


# ── output streaming ───────────────────────────────────────────────────────────

_TASK_RE    = re.compile(r"^TASK \[(.+?)\]")
_OK_RE      = re.compile(r"^ok: \[")
_CHANGED_RE = re.compile(r"^changed: \[")
_FAILED_RE  = re.compile(r"^(failed|fatal): \[")
_SKIPPED_RE = re.compile(r"^skipping: \[")


def _stream_output(job: OnboardingJob, proc: subprocess.Popen, log_file=None) -> None:
    """Read ansible-playbook stdout line by line, building job.steps in real time."""
    current_step: Step | None = None
    current_lines: list[str] = []

    for raw in proc.stdout:
        line = raw.rstrip()
        if log_file:
            log_file.write(line + "\n")
            log_file.flush()

        if m := _TASK_RE.match(line):
            # close out the previous step before starting the next
            if current_step is not None and current_step.status == "running":
                current_step.log    = "\n".join(current_lines)
                current_step.status = "ok"

            task_name    = m.group(1)
            current_step = Step(step=task_name, status="running", timestamp=time.time())
            job.steps.append(current_step)
            current_lines = []
            logger.info(f"[{job.job_id}] TASK [{task_name}]")

        elif _OK_RE.match(line):
            current_lines.append(line)
            if current_step:
                current_step.status = "ok"
                current_step.log    = "\n".join(current_lines)
                if _DB_AVAILABLE:
                    try:
                        _db.update_step(job.job_id, current_step.step, current_step.status, current_step.log)
                    except Exception:
                        pass

        elif _CHANGED_RE.match(line):
            current_lines.append(line)
            if current_step:
                current_step.status = "changed"
                current_step.log    = "\n".join(current_lines)
                if _DB_AVAILABLE:
                    try:
                        _db.update_step(job.job_id, current_step.step, current_step.status, current_step.log)
                    except Exception:
                        pass

        elif _FAILED_RE.match(line):
            current_lines.append(line)
            if current_step:
                current_step.status = "failed"
                current_step.log    = "\n".join(current_lines)
                if _DB_AVAILABLE:
                    try:
                        _db.update_step(job.job_id, current_step.step, current_step.status, current_step.log)
                    except Exception:
                        pass
            logger.error(f"[{job.job_id}] FAILED: {line}")

        elif _SKIPPED_RE.match(line):
            current_lines.append(line)
            if current_step:
                current_step.status = "skipped"
                current_step.log    = "\n".join(current_lines)
                if _DB_AVAILABLE:
                    try:
                        _db.update_step(job.job_id, current_step.step, current_step.status, current_step.log)
                    except Exception:
                        pass

        else:
            current_lines.append(line)

    # finalize the last step if it never got an explicit result line
    if current_step is not None and current_step.status == "running":
        current_step.log    = "\n".join(current_lines)
        current_step.status = "ok"


def _last_error(job: OnboardingJob) -> str:
    """Return the log of the last failed step, if any."""
    for step in reversed(job.steps):
        if step.status == "failed":
            return step.log.strip() or step.step
    return ""


# ── config helpers ─────────────────────────────────────────────────────────────

_WG_PUB_KEY  = Path("/opt/unvara/data/wg/public.key")
_AUTH_CONF   = Path("/opt/unvara/data/auth.conf")


def _load_config() -> dict:
    if not CONFIG_PATH.exists():
        return {}
    with CONFIG_PATH.open() as f:
        return json.load(f)


def _read_wg_pubkey() -> str:
    """Read this node's WireGuard public key, or empty string if not generated yet."""
    try:
        return _WG_PUB_KEY.read_text().strip()
    except OSError:
        return ""


def _read_auth_token() -> str:
    """Read the BaseHub auth token from auth.conf."""
    try:
        for line in _AUTH_CONF.read_text().splitlines():
            line = line.strip()
            if line.startswith("BASEHUB_TOKEN="):
                return line[len("BASEHUB_TOKEN="):]
    except OSError:
        pass
    return ""


def _remove_known_host(ip: str) -> None:
    """Remove the SSH host key for ip from known_hosts so retrying onboarding works cleanly."""
    if not ip:
        return
    try:
        result = subprocess.run(
            ["ssh-keygen", "-f", str(_KNOWN_HOSTS), "-R", ip],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            logger.info(f"Removed known_hosts entry for {ip}")
        else:
            logger.warning(f"ssh-keygen -R {ip}: {result.stderr.strip()}")
    except Exception as exc:
        logger.warning(f"Failed to remove known_hosts entry for {ip}: {exc}")


def _save_config(config: dict) -> None:
    tmp = CONFIG_PATH.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(config, f, indent=2)
    tmp.chmod(0o600)
    tmp.rename(CONFIG_PATH)


def _push_peer_secrets(peer_map: dict, exclude: set[str] | None = None) -> None:
    """Sync the peer_secrets map to every other onboarded peer over WireGuard.

    Skips this node and any names in ``exclude`` (typically the just-onboarded
    node, which already received the map via Ansible). Failures are logged but
    do not raise — peers that miss the push will catch up on next change or
    be reconciled by their own startup migration.
    """
    if not _DB_AVAILABLE:
        return
    cfg       = _load_config()
    my_name   = cfg.get("node_name", "")
    my_wg_ip  = cfg.get("wg_ip", "")
    excluded  = (exclude or set()) | {my_name}

    body    = json.dumps(peer_map).encode()
    headers = hmac_auth.sign_headers(my_name, "POST", "/api/cluster/secrets/sync", body)
    headers["Content-Type"] = "application/json"

    try:
        peers = _db.get_nodes()
    except Exception as exc:
        logger.warning(f"_push_peer_secrets: cannot list nodes: {exc}")
        return

    transport = httpx.HTTPTransport(local_address=my_wg_ip) if my_wg_ip else None
    for peer in peers:
        name = peer.get("name", "")
        if name in excluded:
            continue
        peer_wg_ip = peer.get("wg_ip") or ""
        if not peer_wg_ip:
            continue
        try:
            with httpx.Client(transport=transport, timeout=5.0) as client:
                resp = client.post(
                    f"http://{peer_wg_ip}:{BASEHUB_PORT}/api/cluster/secrets/sync",
                    content=body,
                    headers=headers,
                )
                if resp.status_code != 200:
                    logger.warning(
                        f"_push_peer_secrets: {name} returned HTTP {resp.status_code}"
                    )
        except Exception as exc:
            logger.warning(f"_push_peer_secrets: {name} failed: {exc}")


def _register_node(job: OnboardingJob) -> None:
    # Read WG public key from DB (set by save_wg_key during ansible)
    wg_public_key = ""
    if _DB_AVAILABLE:
        try:
            node_db = _db.get_node_by_name(job.node_name)
            if node_db:
                wg_public_key = node_db.get("wg_public_key") or ""
        except Exception:
            pass

    with _config_lock:
        config = _load_config()
        known  = config.get("known_nodes", [])

        existing = next((n for n in known if n.get("name") == job.node_name), None)
        if existing:
            existing["ip"]   = job.node_ip
            existing["role"] = job.node_role
            if job.wg_ip:
                existing["wg_ip"] = job.wg_ip
            if wg_public_key:
                existing["wg_public_key"] = wg_public_key
            logger.info(f"[{job.job_id}] Updated existing node {job.node_name} in config.json")
        else:
            next_id = max((n.get("id", 0) for n in known), default=0) + 1
            entry: dict = {
                "name": job.node_name,
                "id":   next_id,
                "ip":   job.node_ip,
                "role": job.node_role,
            }
            if job.wg_ip:
                entry["wg_ip"] = job.wg_ip
            if wg_public_key:
                entry["wg_public_key"] = wg_public_key
            known.append(entry)
            logger.info(
                f"[{job.job_id}] Registered {job.node_name} (id={next_id}) "
                f"at {job.node_ip} wg_ip={job.wg_ip} in config.json"
            )

        config["known_nodes"] = known
        _save_config(config)
