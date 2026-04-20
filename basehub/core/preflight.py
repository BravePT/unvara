"""Onboarding preflight — SSH-based sanity checks against a target VPS.

Runs before Ansible to surface broken VPS images (e.g. minimal cloud images
without python3, locked apt, no public DNS) so the user can decide whether
to proceed instead of watching Ansible fail 8 minutes in.
"""

from __future__ import annotations

import logging
import socket
from dataclasses import dataclass, field
from typing import Literal

import paramiko

logger = logging.getLogger(__name__)

Severity = Literal["ok", "warn", "fail"]

SUPPORTED_OS_KEYWORDS = ("ubuntu",)
MIN_DISK_GB = 5
SSH_TIMEOUT = 10
COMMAND_TIMEOUT = 15


@dataclass
class CheckResult:
    name: str
    severity: Severity
    message: str
    detail: str = ""


@dataclass
class PreflightResult:
    checks: list[CheckResult] = field(default_factory=list)
    error: str = ""

    @property
    def ok(self) -> bool:
        """True if no failures and no warnings."""
        return not self.error and not any(
            c.severity in ("fail", "warn") for c in self.checks
        )

    @property
    def has_warnings(self) -> bool:
        return not self.error and not self.has_failures and any(
            c.severity == "warn" for c in self.checks
        )

    @property
    def has_failures(self) -> bool:
        return bool(self.error) or any(c.severity == "fail" for c in self.checks)


def _run(client: paramiko.SSHClient, cmd: str) -> tuple[int, str, str]:
    """Run a command on the remote host. Returns (exit_code, stdout, stderr)."""
    _, stdout, stderr = client.exec_command(cmd, timeout=COMMAND_TIMEOUT)
    out = stdout.read().decode(errors="replace").strip()
    err = stderr.read().decode(errors="replace").strip()
    code = stdout.channel.recv_exit_status()
    return code, out, err


def run_preflight(ip: str, password: str) -> PreflightResult:
    """Connect to the target via SSH as root and run preflight checks.

    Connection errors are returned via PreflightResult.error so the caller
    can render a single error page rather than a checklist of warnings.
    """
    result = PreflightResult()
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    # ── ssh_connect ────────────────────────────────────────────────────────
    try:
        client.connect(
            hostname=ip,
            username="root",
            password=password,
            timeout=SSH_TIMEOUT,
            allow_agent=False,
            look_for_keys=False,
            banner_timeout=SSH_TIMEOUT,
            auth_timeout=SSH_TIMEOUT,
        )
    except paramiko.AuthenticationException:
        result.error = "SSH authentication failed — wrong root password."
        return result
    except (socket.timeout, socket.gaierror, OSError) as exc:
        result.error = f"Could not connect to {ip} on port 22: {exc}"
        return result
    except paramiko.SSHException as exc:
        result.error = f"SSH error: {exc}"
        return result

    result.checks.append(CheckResult(
        name="SSH connectivity",
        severity="ok",
        message=f"Connected to {ip} as root.",
    ))

    try:
        # ── root_access ────────────────────────────────────────────────────
        code, out, _ = _run(client, "id -u")
        if code == 0 and out == "0":
            result.checks.append(CheckResult(
                name="Root access",
                severity="ok",
                message="Logged in as root.",
            ))
        else:
            result.checks.append(CheckResult(
                name="Root access",
                severity="fail",
                message="Connected user is not root.",
                detail=f"id -u returned {out!r}",
            ))

        # ── os_detection / os_supported ────────────────────────────────────
        code, out, _ = _run(client, "cat /etc/os-release")
        os_pretty = ""
        os_id = ""
        for line in out.splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("ID="):
                os_id = line.split("=", 1)[1].strip().strip('"').lower()

        if not os_id:
            result.checks.append(CheckResult(
                name="OS detection",
                severity="fail",
                message="Could not read /etc/os-release.",
            ))
        else:
            result.checks.append(CheckResult(
                name="OS detection",
                severity="ok",
                message=f"Detected: {os_pretty or os_id}",
            ))
            if os_id in SUPPORTED_OS_KEYWORDS:
                result.checks.append(CheckResult(
                    name="OS supported",
                    severity="ok",
                    message="Ubuntu is fully supported.",
                ))
            else:
                result.checks.append(CheckResult(
                    name="OS supported",
                    severity="warn",
                    message=f"OS '{os_id}' is not officially supported.",
                    detail="Onboarding may fail. Only Ubuntu LTS is tested.",
                ))

        # ── disk_space ─────────────────────────────────────────────────────
        code, out, _ = _run(client, "df -BG --output=avail / | tail -1")
        try:
            free_gb = int(out.replace("G", "").strip())
            if free_gb >= MIN_DISK_GB:
                result.checks.append(CheckResult(
                    name="Disk space",
                    severity="ok",
                    message=f"{free_gb} GB free on /.",
                ))
            else:
                result.checks.append(CheckResult(
                    name="Disk space",
                    severity="warn",
                    message=f"Only {free_gb} GB free on / (recommended >= {MIN_DISK_GB} GB).",
                    detail="Onboarding may run out of space during apt install.",
                ))
        except (ValueError, AttributeError):
            result.checks.append(CheckResult(
                name="Disk space",
                severity="warn",
                message="Could not determine free disk space.",
                detail=f"df output: {out!r}",
            ))

        # ── apt_lock ───────────────────────────────────────────────────────
        code, _, _ = _run(client, "fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1")
        if code == 0:
            result.checks.append(CheckResult(
                name="APT lock",
                severity="warn",
                message="APT is currently locked by another process.",
                detail="Likely unattended-upgrades. Onboarding will wait but may time out.",
            ))
        else:
            result.checks.append(CheckResult(
                name="APT lock",
                severity="ok",
                message="APT is free.",
            ))

        # ── python_health ──────────────────────────────────────────────────
        code, out, _ = _run(client, "command -v python3 && python3 --version")
        if code == 0 and "Python 3" in out:
            result.checks.append(CheckResult(
                name="Python 3",
                severity="ok",
                message=out.splitlines()[-1] if out else "Python 3 present.",
            ))
        else:
            result.checks.append(CheckResult(
                name="Python 3",
                severity="warn",
                message="python3 is not installed.",
                detail="Ansible playbook will install it before fact-gathering.",
            ))

        # ── ubuntu_archive ─────────────────────────────────────────────────
        if os_id == "ubuntu":
            # Try port 443 first (apt uses HTTPS); fall back to port 80.
            # Some VPS providers block outbound port 80 on fresh installs
            # while apt-get update works fine over HTTPS.
            code, _, err = _run(
                client,
                "timeout 8 bash -c '</dev/tcp/archive.ubuntu.com/443' 2>/dev/null"
                " || timeout 8 bash -c '</dev/tcp/archive.ubuntu.com/80' 2>/dev/null",
            )
            if code == 0:
                result.checks.append(CheckResult(
                    name="Ubuntu archive",
                    severity="ok",
                    message="archive.ubuntu.com is reachable.",
                ))
            else:
                result.checks.append(CheckResult(
                    name="Ubuntu archive",
                    severity="warn",
                    message="Cannot reach archive.ubuntu.com on port 443 or 80.",
                    detail="apt-get update may fail. Check DNS and outbound connectivity.",
                ))

        # ── public_ip ──────────────────────────────────────────────────────
        code, out, _ = _run(
            client,
            "ip -4 -o addr show scope global | awk '{print $4}' | head -1",
        )
        if code == 0 and out:
            result.checks.append(CheckResult(
                name="Public IP",
                severity="ok",
                message=f"Has globally-scoped address: {out}",
            ))
        else:
            result.checks.append(CheckResult(
                name="Public IP",
                severity="warn",
                message="No globally-scoped IPv4 address found.",
                detail="Node may be unreachable from BaseHub 1.",
            ))

    except Exception as exc:
        logger.exception(f"preflight: unexpected error during checks for {ip}")
        result.error = f"Preflight crashed: {exc}"
    finally:
        try:
            client.close()
        except Exception:
            pass

    return result
