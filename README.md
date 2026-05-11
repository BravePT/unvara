# Unvara

<!-- PLACEHOLDER: logo image -->
<!-- <img src="docs/images/logo.png" alt="Unvara" width="200"> -->

**Unvara turns raw servers into a self-hosted private cluster — onboard, manage, and run workloads from a single web interface.**

<!-- PLACEHOLDER: adjust tagline above before publishing -->

> **Alpha software.** Functional and running on a live cluster, but not production-ready. See [Current limitations](#current-limitations).

<!-- PLACEHOLDER: hero screenshot -->
<!-- <img src="docs/images/dashboard.png" alt="Unvara dashboard" width="100%"> -->

---

## What is Unvara

Unvara is a self-hosted infrastructure platform for managing a cluster of VPS or bare-metal Ubuntu servers as a private cloud. No vendor, no lock-in, no hosted control plane — every cluster is independent and fully operator-owned.

The workflow is simple: provision a server, hand it to Unvara via the web UI, and it gets absorbed into your cluster automatically. WireGuard mesh, SSH hardening, agent install — all handled in a few minutes. From there you manage nodes, deploy containers, run Ansible playbooks, and store encrypted secrets from a single interface.

Unvara is designed for operators who want real control over their own infrastructure without the complexity of a full cloud platform.

---

## What works today

- **Server onboarding** — SSH in, harden, install agent, join WireGuard mesh automatically
- **WireGuard full mesh** — all nodes connected, all inter-node traffic encrypted
- **Web dashboard** — node health, metrics, and cluster status in one place
- **Docker containers** — deploy, start, stop, restart, remove; auto-placement or pinned to a node
- **Ansible runbooks** — execute playbooks on cluster nodes with encrypted secret injection
- **Workload secrets** — AES-256-GCM encrypted, injected at job time, never stored in plaintext
- **HTTPS** — nginx reverse proxy + Let's Encrypt, one-click from the UI
- **Two-factor authentication** — TOTP per account, backup codes, QR code setup
- **SSH key management** — add, revoke, and sync keys across all nodes
- **Audit log** — all significant actions logged and replicated across the cluster
- **Multi-user** — admin and viewer roles, session management, API keys

---

## Current limitations

Only the `compute` role is fully implemented. `database`, `backup`, and `vault` are reserved for upcoming work. Automatic leader failover is not implemented — operator action required if the main node goes down.

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the full list.

---

## Quick start

**Requirements:**
- Ubuntu 22.04 or 24.04 LTS — fresh install recommended
- Root SSH access
- Public IPv4 address
- Ports open: `22/tcp`, `7700/tcp`, `51820/udp`

**Install:**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/BravePT/unvara/v0.9.0/bootstrap/install.sh)
```

<!-- PLACEHOLDER: confirm tag format (v0.9.0 vs 0.9.0) before publishing -->

Then open `http://<your-server-ip>:7700` and complete the setup wizard.

For detailed installation steps, adding more nodes, enabling HTTPS, and troubleshooting, see [docs/INSTALL.md](docs/INSTALL.md).

---

## Documentation

| Document | Contents |
|----------|----------|
| [docs/INSTALL.md](docs/INSTALL.md) | Installation, onboarding nodes, HTTPS, updates, troubleshooting |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How Unvara works — agent model, WireGuard mesh, security layers |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | What is and is not implemented in this release |
| [docs/ROADMAP.md](docs/ROADMAP.md) | What is coming next |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Operational checks and recovery steps |
| [docs/DESIGN_PRINCIPLES.md](docs/DESIGN_PRINCIPLES.md) | The decisions behind how Unvara is built |
| [SECURITY.md](SECURITY.md) | Security model, reporting vulnerabilities |

---

## Repository layout

```
unvara/
├── bootstrap/        install.sh, update.sh, reset.sh
├── basehub/          agent service — FastAPI, routes, templates
├── ansible/          node onboarding playbooks
├── scripts/          helper scripts
├── docs/             documentation
├── requirements.txt
└── VERSION
```

---

## Contributing

Unvara is in early alpha and under active development. Issues and questions are welcome.

For code contributions, please open an issue first — the architecture and scope are still being defined and large PRs without prior discussion may not be accepted.

---

## License

[AGPLv3](LICENSE)

Unvara is free software. Any fork that is offered as a hosted service must publish its source code under the same license.
