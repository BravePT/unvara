"""Secure playbook runner — executes Ansible playbooks against cluster nodes."""

import hashlib
import json
import logging
import os
import subprocess
import tempfile
import threading
from pathlib import Path

from core import database

logger = logging.getLogger(__name__)

ANSIBLE_PLAYBOOK = "/opt/unvara/venv/bin/ansible-playbook"
ANSIBLE_CWD      = Path("/opt/unvara/ansible")
SSH_KEY          = Path("/opt/unvara/data/id_unvara")
KNOWN_HOSTS      = Path("/opt/unvara/data/runbook_known_hosts")
SECRETS_DIR      = "/run/unvara/secrets"
JOB_TIMEOUT      = 1800  # seconds
_REDACT_MIN_LEN  = 8     # don't redact values shorter than this (avoids false positives)


def submit(
    target_node: str,
    playbook: str,
    variables: list,
    secrets_used: list,
    created_by: str,
) -> int:
    """Create a runbook job and start execution in a background thread. Returns job_id."""
    playbook_hash = hashlib.sha256(playbook.encode()).hexdigest()
    job_id = database.create_runbook_job(
        target_node=target_node,
        playbook=playbook,
        playbook_hash=playbook_hash,
        variables=variables,
        secrets_used=secrets_used,
        created_by=created_by,
    )
    thread = threading.Thread(
        target=_run,
        args=(job_id, target_node, playbook, variables, secrets_used),
        daemon=True,
        name=f"runbook-{job_id}",
    )
    thread.start()
    logger.info(f"[runbook-{job_id}] submitted for {target_node} by {created_by}")
    return job_id


# ── internals ──────────────────────────────────────────────────────────────────

def _ssh(wg_ip: str, cmd: str, stdin_data: bytes | None = None) -> subprocess.CompletedProcess:
    KNOWN_HOSTS.touch(mode=0o600, exist_ok=True)
    return subprocess.run(
        [
            "ssh", "-i", str(SSH_KEY),
            "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=10",
            f"root@{wg_ip}", cmd,
        ],
        input=stdin_data,
        capture_output=True,
        timeout=30,
    )


def _inject_secrets(
    wg_ip: str,
    secret_names: list,
    job_id: int,
) -> tuple[list[str], set[str]]:
    """Decrypt and write each secret to /run/unvara/secrets/<name> on the target node.

    The secret value travels via stdin — it never appears in command args or logs.
    Returns (injected_names, plaintext_values_for_redaction).
    """
    injected: list[str] = []
    redact_values: set[str] = set()
    _ssh(wg_ip, f"mkdir -p {SECRETS_DIR} && chmod 700 {SECRETS_DIR}")

    for name in secret_names:
        try:
            row = database.get_workload_secret_by_name(name)
            if row is None:
                database.append_runbook_job_output(
                    job_id, f"[warn] secret '{name}' not found — skipped\n"
                )
                continue
            value = row["value"]
            result = _ssh(
                wg_ip,
                f"cat > {SECRETS_DIR}/{name} && chmod 600 {SECRETS_DIR}/{name}",
                stdin_data=value.encode(),
            )
            if result.returncode != 0:
                database.append_runbook_job_output(
                    job_id,
                    f"[warn] failed to inject '{name}': {result.stderr.decode()[:200]}\n",
                )
            else:
                injected.append(name)
                # Collect for output redaction — value never logged, used only for string matching
                if len(value) >= _REDACT_MIN_LEN:
                    redact_values.add(value)
                database.touch_workload_secret(row["id"])
        except Exception as exc:
            database.append_runbook_job_output(
                job_id, f"[warn] secret injection error for '{name}': {exc}\n"
            )

    return injected, redact_values


def _apply_redaction(text: str, redact_values: set[str]) -> str:
    for val in redact_values:
        if val in text:
            text = text.replace(val, "[REDACTED]")
    return text


def _finalize_output_redaction(job_id: int, redact_values: set[str]) -> None:
    """Final sweep of the full accumulated output after the job ends.

    Catches any values that were split across batch boundaries during streaming.
    """
    if not redact_values:
        return
    job = database.get_runbook_job(job_id)
    if not job:
        return
    output = job.get("output") or ""
    modified = _apply_redaction(output, redact_values)
    if modified != output:
        database.set_runbook_job_output(job_id, modified)
        logger.info(f"[runbook-{job_id}] redacted secret values from accumulated output")


def _cleanup_secrets(wg_ip: str, secret_names: list) -> None:
    if not secret_names or not wg_ip:
        return
    targets = " ".join(f"{SECRETS_DIR}/{n}" for n in secret_names)
    try:
        _ssh(wg_ip, f"rm -f {targets}")
    except Exception as exc:
        logger.warning(f"secret cleanup on {wg_ip} failed: {exc}")


def _run(
    job_id: int,
    target_node: str,
    playbook: str,
    variables: list,
    secrets_used: list,
) -> None:
    """Background thread: execute ansible-playbook and stream output to the DB."""
    database.set_runbook_job_started(job_id)

    # _redact_values is populated after secret injection; _out() reads it on every call.
    # Mutate in-place so the closure always sees the current state.
    _redact_values: set[str] = set()

    def _out(chunk: str) -> None:
        database.append_runbook_job_output(
            job_id,
            _apply_redaction(chunk, _redact_values) if _redact_values else chunk,
        )

    _wg_ip: str = ""
    _injected: list[str] = []
    _tmpfiles: list[str] = []
    proc = None
    timer = None

    try:
        node = database.get_node_by_name(target_node)
        if node is None:
            _out(f"[error] node '{target_node}' not found in cluster\n")
            database.set_runbook_job_finished(job_id, "failed", None)
            return

        if node.get("role") != "compute" or node.get("is_leader"):
            _out(f"[error] node '{target_node}' is not a valid runbook target (must be a non-leader compute node)\n")
            database.set_runbook_job_finished(job_id, "failed", None)
            return

        _wg_ip = node.get("wg_ip") or ""
        if not _wg_ip:
            _out(f"[error] node '{target_node}' has no WireGuard IP assigned\n")
            database.set_runbook_job_finished(job_id, "failed", None)
            return

        # Inject secrets and collect plaintext values for redaction
        if secrets_used:
            _out(f"[info] injecting {len(secrets_used)} secret(s) to {SECRETS_DIR}/\n")
            _injected, new_redact = _inject_secrets(_wg_ip, secrets_used, job_id)
            _redact_values.update(new_redact)  # mutate in-place — _out() sees this immediately
            _out(f"[info] {len(_injected)} secret(s) ready\n\n")

        # Write temp inventory
        fd, inv_path = tempfile.mkstemp(suffix=".ini", prefix="runbook-inv-")
        os.close(fd)
        _tmpfiles.append(inv_path)
        KNOWN_HOSTS.touch(mode=0o600, exist_ok=True)
        Path(inv_path).write_text(
            f"[all]\n"
            f"{target_node} ansible_host={_wg_ip} ansible_user=root "
            f"ansible_ssh_private_key_file={SSH_KEY} "
            f"ansible_ssh_common_args='-o StrictHostKeyChecking=accept-new"
            f" -o UserKnownHostsFile={KNOWN_HOSTS} -o ConnectTimeout=30'\n"
        )

        # Write temp playbook
        fd, pb_path = tempfile.mkstemp(suffix=".yml", prefix="runbook-pb-")
        os.close(fd)
        _tmpfiles.append(pb_path)
        Path(pb_path).write_text(playbook)

        cmd = [ANSIBLE_PLAYBOOK, "-i", inv_path, pb_path]

        # Write extra-vars file if variables provided
        if variables:
            extra = {v["key"]: v["value"] for v in variables if v.get("key")}
            if extra:
                fd, vars_path = tempfile.mkstemp(suffix=".yml", prefix="runbook-vars-")
                os.close(fd)
                _tmpfiles.append(vars_path)
                Path(vars_path).write_text(
                    "".join(f"{k}: {json.dumps(val)}\n" for k, val in extra.items())
                )
                cmd += ["--extra-vars", f"@{vars_path}"]

        _out(f"[info] ansible-playbook starting against {target_node} ({_wg_ip})\n\n")

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            cwd=str(ANSIBLE_CWD),
        )

        def _kill() -> None:
            _out(f"\n[error] job timed out after {JOB_TIMEOUT}s — killed\n")
            try:
                proc.kill()
            except Exception:
                pass

        timer = threading.Timer(JOB_TIMEOUT, _kill)
        timer.start()

        # Stream output in 10-line batches, redacting on every write
        batch: list[str] = []
        for line in proc.stdout:
            batch.append(line)
            if len(batch) >= 10:
                _out("".join(batch))
                batch.clear()
        if batch:
            _out("".join(batch))

        proc.wait()
        timer.cancel()

        exit_code = proc.returncode
        status = "success" if exit_code == 0 else "failed"
        _out(f"\n[info] finished — exit code {exit_code}\n")
        database.set_runbook_job_finished(job_id, status, exit_code)

        # Final sweep — catches anything that spanned batch boundaries
        _finalize_output_redaction(job_id, _redact_values)

    except Exception as exc:
        logger.exception(f"[runbook-{job_id}] unhandled error: {exc}")
        _out(f"\n[error] unexpected error: {exc}\n")
        database.set_runbook_job_finished(job_id, "failed", None)
        _finalize_output_redaction(job_id, _redact_values)
        if timer:
            try:
                timer.cancel()
            except Exception:
                pass

    finally:
        _cleanup_secrets(_wg_ip, _injected)
        for p in _tmpfiles:
            try:
                os.unlink(p)
            except Exception:
                pass
