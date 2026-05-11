# Roadmap

This roadmap is intentionally high-level — priorities will shift based on alpha feedback, and no dates are committed. Items in "Shipped" exist today; items in "Next" are actively in progress or planned for the near term; items in "Later" are confirmed direction without committed timing.

---

## Shipped (0.9 alpha)

**Cluster operations:**
- Server onboarding via SSH
- WireGuard full mesh between all nodes
- Basic node roles (`compute` active; `database`, `backup`, and `vault` reserved)
- HMAC-signed inter-node communication
- SSH key distribution across the cluster

**Workloads:**
- Docker container deployment and lifecycle management
- Ansible runbook execution
- Encrypted workload secrets

**Operator interface:**
- Web dashboard with node health and metrics
- HTTPS via Let's Encrypt
- Per-user audit log
- TOTP two-factor authentication

---

## Next

- **Per-node update and rollback** — update individual nodes from the UI; roll back to the previous version if something breaks
- **Staged cluster-wide updates** — update nodes one at a time with health checks between each step
- **Failover recovery flow** — clearer operator workflow when the leader becomes unavailable
- **Role clarity** — reserved roles visibly distinct from active roles in the UI
- **Integration test coverage** — automated tests beyond the current smoke test
- **External security audit** — independent third-party review before beta

---

## Later

In no particular order:

- **Database role** — dedicated PostgreSQL primary and replica with streaming replication, separate from compute nodes; today each node has an independent local database
- **Backup role** — dedicated nodes with scheduled backups, retention policies, and restore flows
- **Vault role** — a separate trust boundary for workload secrets; moves the encryption key off the main node onto a dedicated hardened node so a compromise of the main node does not expose secrets
- **Automatic leader promotion** — when the main node fails, a standby promotes automatically with safeguards against split-brain
- **Cluster intelligence redesign** — automatic browser-side failover without requiring standbys to be publicly reachable, plus conflict detection that notifies rather than blocks
- **Automated key rotation** — WireGuard and SSH keypair rotation from the UI
- **Stable public API** — documented, versioned API for external tooling and automation
- **Update notifications** — new version banner with changelog

A stable 1.0 release follows after external audit, integration test coverage, and resolution of the items above. No commitment on timing.
