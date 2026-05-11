# Current Limitations

Every infrastructure platform has trade-offs and unfinished edges. Unvara's are listed here so you can decide whether they are acceptable for your use case.

Items fall into three categories: trust boundaries you should understand before deploying, features that are planned but not yet implemented, and scope decisions that are intentional.

---

## Maturity

Unvara has been running on a live multi-node cluster continuously during development. Core flows — onboarding, WireGuard mesh, container deployment, runbooks, secrets, HTTPS, 2FA — are functional and tested.

It has not completed an external security audit and its test coverage is smoke-level rather than comprehensive. Use it where downtime or data loss would be inconvenient, not where they would be catastrophic.

---

## Trust boundaries

### Secrets master key lives on the leader

Workload secrets are encrypted at rest using AES-256-GCM. The master key lives at `/opt/unvara/data/master.key` on the leader node.

Loss of this file means loss of all encrypted secrets. A root-level compromise of the leader is inside the current secrets trust boundary.

Back up `master.key` to a separate location at install time and treat it as you would any other root key material. A future `vault` role is planned to move secrets handling to a dedicated node with a smaller attack surface.

### No external security audit

An independent external security audit has not been completed. Internal security reviews have been done and known issues addressed, but third-party verification is pending. This is a gate for the beta release.

### Single public surface

Under normal operation, only the leader node exposes the web UI publicly. If the leader goes down, browser access to the cluster requires manual operator intervention. Standby nodes retain the last replicated state and are reachable over the WireGuard mesh, but automatic promotion does not happen.

---

## Features not yet implemented

### Database role

The `database` role is a reserved label. Assigning it to a node does not configure PostgreSQL replication or any database-specific behaviour. Each node currently runs its own local PostgreSQL instance independently.

### Backup role

The `backup` role is a reserved label. Assigning it does not run backup flows. Operators are responsible for their own backups during alpha. Cluster state, PostgreSQL data, workload secrets, and WireGuard keys are not backed up automatically.

### Vault role

The `vault` role is a reserved label. Assigning it does not create a secrets isolation boundary. See the trust boundary section above for the current state of secrets handling.

### Automatic leader promotion

If the leader becomes unreachable, standby nodes do not automatically promote. Recovery requires operator action. This is intentional for alpha — automatic promotion without a well-tested election mechanism creates more risk than it removes.

### Automated key rotation

WireGuard keypair rotation and SSH key rotation are not automated. Rotation currently requires manual operator steps per node.

### Update and rollback UI

Script-based updates are available (`bootstrap/update.sh`). The UI-driven per-node update and rollback workflow is planned for the next release cycle and is not yet implemented.

### Integration test suite

Current test coverage is smoke-level (service health, route reachability, basic auth flow). A full integration test suite covering onboarding, failover, container lifecycle, and update/rollback is a gate for the beta release.

### Stable public API

Unvara has API-key authenticated routes under `/api/v1/` but the API is not yet stable. Endpoint names, payloads, and response formats may change before a stable release.

---

## Scope decisions

These are intentional positions, not gaps.

### Ubuntu LTS only

Unvara supports Ubuntu 22.04 LTS and Ubuntu 24.04 LTS. Other distributions are not supported in v1. Predictable behaviour on a narrow platform is preferred over broad compatibility at this stage.

---

## Not on this list

Some things that might be expected here are deliberate scope decisions, not limitations:

- Distributed consensus (Raft / Paxos)
- Multi-tenant or hosted SaaS mode
- macOS or Windows server support

These were evaluated and rejected. See [DESIGN_PRINCIPLES.md](DESIGN_PRINCIPLES.md) and [ROADMAP.md](ROADMAP.md).
