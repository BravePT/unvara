"""Docker CLI wrapper — subprocess-based, no extra dependency."""

import json
import logging
import subprocess

logger = logging.getLogger(__name__)

_TIMEOUT = 10
_RUN_TIMEOUT = 60  # docker pull can be slow

_ROW_FMT = "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.State}}\t{{.Ports}}"

_VALID_RESTART = frozenset({"no", "always", "on-failure", "unless-stopped"})


def _run(cmd: list[str], timeout: int = _TIMEOUT) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        # rstrip('\n\r') preserves trailing tabs in --format output; .strip()
        # drops them and silently corrupts the tab-delimited parser when the
        # last row has an empty trailing field (e.g. container with no ports).
        return r.returncode, r.stdout.rstrip("\n\r"), r.stderr.strip()
    except subprocess.TimeoutExpired:
        return 1, "", "command timed out"
    except FileNotFoundError:
        return 1, "", "docker not found"
    except Exception as exc:
        return 1, "", str(exc)


def is_available() -> bool:
    rc, _, _ = _run(["docker", "info"], timeout=3)
    return rc == 0


def list_containers() -> list[dict]:
    """Return all containers (running and stopped)."""
    rc, out, _ = _run(["docker", "ps", "-a", "--format", _ROW_FMT])
    if rc != 0 or not out:
        return []
    rows = []
    for line in out.splitlines():
        parts = line.split("\t", 5)
        if len(parts) != 6:
            continue
        rows.append({
            "id":     parts[0],
            "name":   parts[1],
            "image":  parts[2],
            "status": parts[3],
            "state":  parts[4],
            "ports":  parts[5],
        })
    return rows


def count_running() -> int:
    """Fast count of running containers."""
    rc, out, _ = _run(["docker", "ps", "-q"], timeout=3)
    if rc != 0:
        return 0
    return len([l for l in out.splitlines() if l.strip()])


def deploy(
    image: str,
    name: str | None,
    ports: list[str],
    env_vars: list[str],
    volumes: list[str],
    restart_policy: str,
) -> tuple[bool, str]:
    """Pull image (if needed) and run a new container. Returns (ok, container_id_or_error)."""
    cmd = ["docker", "run", "-d"]
    if name:
        cmd += ["--name", name]
    for p in ports:
        if p := p.strip():
            cmd += ["-p", p]
    for e in env_vars:
        if e := e.strip():
            cmd += ["-e", e]
    for v in volumes:
        if v := v.strip():
            cmd += ["-v", v]
    rp = restart_policy if restart_policy in _VALID_RESTART else "no"
    if rp != "no":
        cmd += ["--restart", rp]
    cmd.append(image)
    rc, out, err = _run(cmd, timeout=_RUN_TIMEOUT)
    if rc == 0:
        return True, out[:12]
    return False, err


def start(name: str) -> tuple[bool, str]:
    rc, out, err = _run(["docker", "start", name])
    return rc == 0, out or err


def stop(name: str) -> tuple[bool, str]:
    rc, out, err = _run(["docker", "stop", name])
    return rc == 0, out or err


def restart(name: str) -> tuple[bool, str]:
    rc, out, err = _run(["docker", "restart", name])
    return rc == 0, out or err


def remove(name: str, force: bool = False) -> tuple[bool, str]:
    cmd = ["docker", "rm"]
    if force:
        cmd.append("-f")
    cmd.append(name)
    rc, out, err = _run(cmd)
    return rc == 0, out or err


def _fmt_ports(ports: dict) -> str:
    out = []
    for cport, bindings in ports.items():
        if bindings:
            for b in bindings:
                out.append(f"{b.get('HostPort', '?')}:{cport}")
        else:
            out.append(cport)
    return ", ".join(out)


def inspect(name: str) -> dict | None:
    """Return detailed container info from docker inspect."""
    rc, out, _ = _run(["docker", "inspect", name])
    if rc != 0 or not out:
        return None
    try:
        data = json.loads(out)
        if not data:
            return None
        c = data[0]
        return {
            "id":      c.get("Id", "")[:12],
            "name":    c.get("Name", "").lstrip("/"),
            "image":   c.get("Config", {}).get("Image", ""),
            "state":   c.get("State", {}).get("Status", "unknown"),
            "created": c.get("Created", ""),
            "ports":   _fmt_ports(c.get("NetworkSettings", {}).get("Ports", {})),
            "env":     c.get("Config", {}).get("Env", []),
            "restart": c.get("HostConfig", {}).get("RestartPolicy", {}).get("Name", "no"),
            "mounts":  [
                f"{m.get('Source', '')}:{m.get('Destination', '')}"
                for m in c.get("Mounts", [])
            ],
        }
    except Exception as exc:
        logger.warning(f"docker_ops.inspect: parse error for {name}: {exc}")
        return None


def stats(name: str) -> dict:
    """Return live resource usage for a running container."""
    rc, out, _ = _run(
        ["docker", "stats", "--no-stream", "--format",
         "{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}", name],
        timeout=5,
    )
    if rc != 0 or not out:
        return {}
    parts = out.split("\t")
    if len(parts) < 3:
        return {}
    return {"cpu": parts[0], "mem": parts[1], "net_io": parts[2]}


def logs(name: str, tail: int = 100) -> str:
    """Return recent container logs (stdout + stderr merged)."""
    try:
        r = subprocess.run(
            ["docker", "logs", "--tail", str(tail), "--timestamps", name],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=10,
        )
        return r.stdout.strip() or "No logs available."
    except subprocess.TimeoutExpired:
        return "Log fetch timed out."
    except FileNotFoundError:
        return "Docker not available."
    except Exception as exc:
        return f"Error fetching logs: {exc}"
