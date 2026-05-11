# Security Policy

## Reporting vulnerabilities

Please report security issues **privately**. Do not open public GitHub issues for security vulnerabilities.

**Preferred channel — GitHub Security Advisories:**
Go to the Security tab and click "Report a vulnerability". This creates a private advisory and is the recommended channel for most reports.

**Email fallback:**
unvaradev@gmail.com — for cases where GitHub is not suitable. PGP is available on request.

Give the project reasonable time to investigate and patch before any public disclosure.

---

## Response

Unvara is currently maintained by a single developer. Security reports are taken seriously and responded to as quickly as possible, but response times depend on availability.

- Reports will be acknowledged as quickly as possible — typically within 48 hours
- Critical issues will be prioritized; a realistic timeline will be communicated in the acknowledgement
- Disclosure timing will be coordinated where appropriate

No bug bounty is offered at this stage. Researchers who report valid issues will be publicly credited in `SECURITY-CREDITS.md` upon request.

---

## What Unvara protects against

### Network interception

Inter-node traffic runs over WireGuard. Traffic between nodes is encrypted and authenticated at the transport layer.

Under normal operation, only the leader's web UI is publicly exposed. Standby node services are restricted to the WireGuard network.

### Unauthorized inter-node requests

Signed inter-node routes use HMAC with per-node shared secrets. Missing or invalid signatures are rejected on signed routes. Mutating routes are additionally restricted to the current cluster leader.

### Unauthorized browser access

The web UI requires authentication. Passwords are hashed with bcrypt. Sessions use signed cookies with configurable expiry. Optional TOTP two-factor authentication is available per account.

### Brute-force login attempts

Login attempts are rate-limited per IP with a sliding window. Caveat: rate limiting is per-IP — an attacker distributing requests across many IPs can bypass it.

### Cross-site request forgery

CSRF tokens are required on state-changing browser requests.

### Injection attacks

- HTML output is escaped via Jinja2 autoescape and explicit `html.escape()` in dynamic response fragments
- Database queries use parameterised statements (psycopg2 placeholders)
- Subprocess calls avoid shell interpretation; arguments are passed as lists, not joined strings

### Sensitive data at rest

Workload secrets and HMAC signing keys are encrypted with AES-256-GCM. The master key (32 random bytes) is stored at `/opt/unvara/data/master.key` with mode `0600` owned by the `unvara` user. See the trust boundary limitation below for the implications of where the master key lives.

### Dangerous container volume mounts

The container deploy endpoint canonicalizes host paths and rejects those under a blocklist of sensitive directories (`/etc`, `/proc`, `/sys`, `/opt/unvara`, `/var/run/docker.sock`, `/`, and others). Caveat: this is a blocklist, not a whitelist. Directories not in the list are not blocked.

### Browser hardening

Security headers are set on all responses: `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Strict-Transport-Security` when HTTPS is enabled. HTMX is served locally — no runtime CDN dependencies.

---

## What Unvara does not protect against

### A compromised node

WireGuard and HMAC prove that a message came from a known peer. They do not guarantee that the peer has not been compromised. A root-level compromise of any node should be treated as a serious cluster security incident.

### A compromised leader node

The leader node currently holds the secrets master key. A root compromise of the leader can expose workload secrets. A dedicated `vault` role is planned to move this trust boundary to an isolated node.

### Stolen SSH private keys

SSH key management is the operator's responsibility. Unvara distributes and manages SSH public keys across the cluster but cannot protect against a private key being compromised externally.

### Provider-level or console access

Unvara does not protect against an attacker with provider console, rescue mode, or physical access to a server.

### Unsafe workloads

Unvara blocks the most common dangerous volume mount patterns, but does not sandbox containers beyond what Docker and the host operating system provide. Operators are responsible for the workloads they deploy.

### Supply chain

Unvara installs Python packages from PyPI and its install script downloads directly from GitHub. Compromise of either pipeline could affect installations. Container images are pulled from whatever registry the operator specifies — Unvara does not verify image signatures or scan for known vulnerabilities.

---

## Current security posture

| Control | Status |
|---------|--------|
| WireGuard mesh encryption | Implemented |
| HMAC inter-node signing | Implemented, enforced |
| Leader-only authorization for mutating routes | Implemented |
| bcrypt password hashing | Implemented |
| Signed session cookies | Implemented |
| CSRF protection | Implemented |
| Login rate limiting | Implemented |
| TOTP two-factor authentication | Implemented (optional per account) |
| AES-256-GCM secrets at rest | Implemented |
| Security headers + local HTMX | Implemented |
| HTTPS via nginx + certbot | Implemented, opt-in |
| External security audit | Pending |
| Automated key rotation | Not implemented |
| Dedicated Vault role | Not implemented |
