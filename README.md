# Unvara

Unvara is a self-hosted infrastructure control panel for personal clusters. It
turns raw VPS or bare-metal servers into a small WireGuard-connected fleet with
node onboarding, health visibility, SSH key management, container deployment,
runbooks, audit logs, HTTPS setup, and two-factor authentication.

**Status:** alpha, personal-use/self-hosted only. Do not treat this as a
production-ready public control plane.

## Repository Layout

```
unvara/
├── bootstrap/      # install, update, and reset scripts
├── basehub/        # FastAPI BaseHub service, routes, templates, static assets
├── ansible/        # node onboarding playbooks and role tasks
├── scripts/        # privileged helper scripts and smoke test
├── requirements.txt
└── VERSION
```

## Current Security Posture

- BaseHub is intended for trusted operators and trusted nodes.
- Keep `hmac_enforce: true`; warn-only HMAC mode is a debug footgun.
- Use HTTPS and firewall/VPN controls before exposing the UI beyond a private
  environment.
- Back up `/opt/unvara` and the database before updates.
- Start on non-critical infrastructure until the alpha hardening and test suite
  mature.

## Install

Run the bootstrap installer on a fresh leader node:

```bash
bash bootstrap/install.sh
```

Existing clusters update through:

```bash
bash bootstrap/update.sh
```

Use `bash bootstrap/update.sh --all` when a change must roll across the cluster.

## Docs

Project decisions and roadmap notes live in `context/`.
