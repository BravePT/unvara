#!/usr/bin/env python3
"""Unvara smoke test — run after every deploy to catch regressions early.

Hits localhost:7700 on the node it runs on. Tests are grouped:

  Liveness          — /ping, /health, /node, /api/cluster/leader
  Protected routes  — every settings/admin page registers (302→/login is fine)
  System service    — systemctl is-active, recent journalctl ERRORs
  Authenticated     — POST /login, then re-hit protected pages with cookie
                      (only runs when UNVARA_ADMIN_USER and UNVARA_ADMIN_PASS
                      env vars are set)

Exit code is the number of failures. Skips don't count.

Usage:
    python3 scripts/test.py
    UNVARA_ADMIN_USER=rui UNVARA_ADMIN_PASS=... python3 scripts/test.py

To smoke-test the whole cluster, run on each node separately. Loopback is
trusted by HMAC, so /health and /node only work when called from the same
node — running this remotely would just fail signature checks.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

CONFIG_PATH = Path("/opt/unvara/data/config.json")
BASE_URL = "http://localhost:7700"
HTTP_TIMEOUT = 10
JOURNAL_LOOKBACK_MIN = 5

PROTECTED_PAGES = (
    "/",
    "/nodes",
    "/audit",
    "/containers",
    "/runbooks",
    "/settings/users",
    "/settings/account",
    "/settings/api-keys",
    "/settings/sessions",
    "/settings/secrets",
    "/settings/ssh-keys",
)

LIVENESS_PAGES = (
    ("/ping",  "browser liveness"),
    ("/login", "login form"),
)

PASS = 0
FAIL = 0
SKIP = 0


def _color(s: str, c: str) -> str:
    if not sys.stdout.isatty():
        return s
    codes = {"green": "32", "red": "31", "yellow": "33", "dim": "2", "bold": "1"}
    return f"\033[{codes[c]}m{s}\033[0m"


def _record(status: str, label: str, detail: str = "") -> None:
    global PASS, FAIL, SKIP
    if status == "PASS":
        PASS += 1
        tag = _color("PASS", "green")
    elif status == "FAIL":
        FAIL += 1
        tag = _color("FAIL", "red")
    else:
        SKIP += 1
        tag = _color("SKIP", "yellow")
    line = f"  [{tag}] {label}"
    if detail:
        line += _color(f"  — {detail}", "dim")
    print(line)


def _section(name: str) -> None:
    print()
    print(_color(f"== {name}", "bold"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _opener(cookies: CookieJar | None) -> urllib.request.OpenerDirector:
    handlers: list = [_NoRedirect()]
    if cookies is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookies))
    return urllib.request.build_opener(*handlers)


def _request(method: str, path: str, data: dict | None = None,
             cookies: CookieJar | None = None) -> tuple[int, str, dict]:
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    headers = {"Content-Type": "application/x-www-form-urlencoded"} if data is not None else {}
    req = urllib.request.Request(BASE_URL + path, data=body, method=method, headers=headers)
    try:
        with _opener(cookies).open(req, timeout=HTTP_TIMEOUT) as resp:
            return resp.getcode(), resp.read().decode("utf-8", "replace"), dict(resp.headers)
    except urllib.error.HTTPError as e:
        # _NoRedirect causes 3xx to surface as HTTPError too — that's intentional.
        body_text = ""
        try:
            body_text = e.read().decode("utf-8", "replace")
        except Exception:
            pass
        return e.code, body_text, dict(e.headers or {})
    except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
        return 0, str(e), {}


def _get(path: str, cookies: CookieJar | None = None) -> tuple[int, str, dict]:
    return _request("GET", path, cookies=cookies)


def _post(path: str, data: dict, cookies: CookieJar | None = None) -> tuple[int, str, dict]:
    return _request("POST", path, data=data, cookies=cookies)


def _read_config() -> dict:
    if not CONFIG_PATH.exists():
        return {}
    try:
        return json.loads(CONFIG_PATH.read_text())
    except Exception:
        return {}


def _shell(cmd: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except FileNotFoundError:
        return 127, "command not found"


def test_liveness() -> None:
    _section("Liveness")
    for path, label in LIVENESS_PAGES:
        status, _, _ = _get(path)
        if status == 200:
            _record("PASS", f"GET {path}", label)
        elif status == 0:
            _record("FAIL", f"GET {path}", "connection refused")
        else:
            _record("FAIL", f"GET {path}", f"status {status}")

    status, body, _ = _get("/health")
    if status == 200 and "ok" in body:
        _record("PASS", "GET /health", "loopback trusted")
    else:
        _record("FAIL", "GET /health", f"status {status}")

    status, body, _ = _get("/node")
    if status == 200:
        try:
            payload = json.loads(body)
            ver = payload.get("version", "")
            _record("PASS", "GET /node", f"version={ver}")
        except json.JSONDecodeError:
            _record("FAIL", "GET /node", "invalid JSON")
    else:
        _record("FAIL", "GET /node", f"status {status}")

    status, body, _ = _get("/api/cluster/leader")
    if status == 200:
        try:
            payload = json.loads(body)
            _record("PASS", "GET /api/cluster/leader", f"leader={payload.get('name', '?')}")
        except json.JSONDecodeError:
            _record("FAIL", "GET /api/cluster/leader", "invalid JSON")
    elif status == 404:
        _record("PASS", "GET /api/cluster/leader", "no leader recorded (acceptable on fresh install)")
    else:
        _record("FAIL", "GET /api/cluster/leader", f"status {status}")


def test_protected_routes() -> None:
    _section("Protected routes registered (anonymous)")
    # Standby nodes return 503 standby-login on /login — same on settings pages
    # before login. 302→/login or 200/401/403 all mean "route is alive".
    for path in PROTECTED_PAGES:
        status, _, hdrs = _get(path)
        loc = hdrs.get("Location", "") or hdrs.get("location", "")
        if status in (302, 303):
            target = "→ /login" if "login" in loc else f"→ {loc or 'redirect'}"
            _record("PASS", f"GET {path}", target)
        elif status in (200, 401, 403, 503):
            _record("PASS", f"GET {path}", f"status {status}")
        elif status == 404:
            _record("FAIL", f"GET {path}", "route not registered")
        elif status == 0:
            _record("FAIL", f"GET {path}", "connection refused")
        else:
            _record("FAIL", f"GET {path}", f"status {status}")


def test_service() -> None:
    _section("System service")
    cfg = _read_config()
    node_name = cfg.get("node_name", "")
    if not node_name:
        _record("SKIP", "systemctl unvara-<node>", "node_name missing from config.json")
        _record("SKIP", "journalctl scan", "node_name missing from config.json")
        return

    rc, out = _shell(["systemctl", "is-active", f"unvara-{node_name}"])
    if rc == 0 and out == "active":
        _record("PASS", f"systemctl is-active unvara-{node_name}", "active")
    else:
        _record("FAIL", f"systemctl is-active unvara-{node_name}", out or f"exit {rc}")

    rc, out = _shell(["systemctl", "is-active", "unvara-emergency-sshd"])
    if out == "active":
        # Active emergency sshd means leader has been down — surface but don't fail.
        _record("PASS", "unvara-emergency-sshd", "active (leader-down event in progress)")
    elif out in ("inactive", "failed"):
        _record("PASS", "unvara-emergency-sshd", f"{out} (expected)")
    else:
        _record("SKIP", "unvara-emergency-sshd", out or f"exit {rc}")

    rc, out = _shell([
        "journalctl", "-u", f"unvara-{node_name}",
        "--since", f"{JOURNAL_LOOKBACK_MIN} minutes ago",
        "--no-pager", "-q",
    ])
    if rc != 0:
        _record("SKIP", "journalctl scan", f"exit {rc}: {out[:80]}")
        return
    bad = [l for l in out.splitlines()
           if "ERROR" in l or "CRITICAL" in l or "Traceback" in l]
    if not bad:
        _record("PASS", f"journalctl last {JOURNAL_LOOKBACK_MIN}m", "no errors")
    else:
        sample = bad[0][:100]
        _record("FAIL", f"journalctl last {JOURNAL_LOOKBACK_MIN}m",
                f"{len(bad)} error line(s); first: {sample}")


def test_authenticated() -> None:
    _section("Authenticated checks")
    user = os.environ.get("UNVARA_ADMIN_USER", "")
    pwd  = os.environ.get("UNVARA_ADMIN_PASS", "")
    if not user or not pwd:
        _record("SKIP", "POST /login", "UNVARA_ADMIN_USER / UNVARA_ADMIN_PASS not set")
        return

    cfg = _read_config()
    if not cfg.get("leader", False):
        # Standbys return 503 on /login since 0.4.12. Still useful to verify
        # liveness, but the auth flow only works against the leader.
        _record("SKIP", "POST /login", "this node is not the leader (standby login is gated)")
        return

    cookies = CookieJar()
    status, _, hdrs = _post("/login", {"username": user, "password": pwd}, cookies=cookies)
    if status not in (302, 303):
        _record("FAIL", "POST /login", f"status {status} (expected 303)")
        return
    loc = hdrs.get("Location", "") or hdrs.get("location", "")
    if "login" in loc.lower():
        _record("FAIL", "POST /login", "redirected back to /login (bad credentials?)")
        return
    if not list(cookies):
        _record("FAIL", "POST /login", "no cookie set")
        return
    _record("PASS", "POST /login", "session established")

    for path in PROTECTED_PAGES:
        status, _, _ = _get(path, cookies=cookies)
        if status == 200:
            _record("PASS", f"GET {path} (auth)", "200 OK")
        elif status in (302, 303):
            _record("FAIL", f"GET {path} (auth)", "still redirecting — session not honored")
        else:
            _record("FAIL", f"GET {path} (auth)", f"status {status}")


def main() -> int:
    cfg = _read_config()
    print(_color("Unvara smoke test", "bold"))
    print(_color(
        f"  node={cfg.get('node_name', '?')} "
        f"role={cfg.get('role', '?')} "
        f"leader={cfg.get('leader', False)}",
        "dim",
    ))

    test_liveness()
    test_protected_routes()
    test_service()
    test_authenticated()

    print()
    print(
        f"  {_color(f'{PASS} pass', 'green')}  "
        f"{_color(f'{FAIL} fail', 'red' if FAIL else 'dim')}  "
        f"{_color(f'{SKIP} skip', 'yellow' if SKIP else 'dim')}"
    )
    return FAIL


if __name__ == "__main__":
    sys.exit(main())
