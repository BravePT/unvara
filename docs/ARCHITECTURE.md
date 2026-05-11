# Architecture

## Overview

Unvara is a self-hosted infrastructure platform for managing a cluster of VPS or bare-metal servers as a private cloud. This document describes the architectural choices that shape it.

Unvara is built around a single agent that runs on every node. There is no central SaaS control plane. Each node is self-contained and communicates directly with its peers over an encrypted private network.

---

## Node model

Each node in the cluster is identified by five fields, set during onboarding and stable for the node's lifetime:

| Field | Description |
|-------|-------------|
| `node_name` | Human-readable name, set at install time |
| `node_id` | Immutable integer, assigned once |
| `node_ip` | Public IP, used for SSH onboarding |
| `wg_ip` | WireGuard private IP, derived from `node_id` |
| `wg_public_key` | WireGuard public key, registered after onboarding |

---

## Unvara agent

Every node runs the same Unvara agent regardless of its assigned role. The agent is a lightweight Python service using FastAPI and Uvicorn.

It handles:

- Local node identity and health reporting
- The web UI and API surface
- Heartbeat sending and receiving
- Cluster state replication
- Workload execution on compute nodes

The agent is installed at `/opt/unvara/` and runs as a dedicated system user.

---

## Preferred leader model

Unvara uses a **preferred leader model**, not distributed consensus.

The node designated as leader at install time remains the leader unless it is confirmed unreachable. Standby nodes receive replicated state from the leader and can serve local dashboard and recovery views, but write operations go through the leader.

This is a deliberate choice. For the cluster sizes Unvara targets, a preferred leader is easier to operate, easier to reason about, and fails in predictable ways. Distributed consensus is on the explicit "not pursuing" list — see [ROADMAP.md](ROADMAP.md).

Failover is conservative:

- A degraded or slow leader stays active
- Standbys can support recovery when the leader is unreachable
- Manual operator action is required for promotion and recovery flows

---

## WireGuard mesh

All inter-node communication happens over a WireGuard full mesh. Every node has a direct encrypted tunnel to every other node.

All nodes share a private subnet (`10.99.0.0/24` by default), with each node assigned a deterministic IP derived from its `node_id`. Node services use these WireGuard IPs for internal communication.

Under normal operation, only the leader exposes the web UI publicly. Standby nodes restrict the UI port to the WireGuard network.

---

## Inter-node authentication

WireGuard secures the transport layer. It proves that traffic came from a known peer, but it does not prove that the peer is allowed to perform a specific action.

Unvara adds application-level authentication on top. Each node has its own HMAC secret. The leader distributes peer secrets during onboarding so every node can verify requests from every other node. Inter-node HTTP requests are signed with HMAC, and the receiving node verifies the signature before processing the request.

Mutating routes — state sync, container lifecycle actions, WireGuard peer changes, SSH key sync — are additionally restricted to requests from the current leader only.

---

## State replication

The leader continuously replicates cluster state to all standby nodes:

- Node registry
- Node roles
- WireGuard identity data
- User accounts
- SSH public keys
- Audit log entries

Standbys store this state locally in PostgreSQL. If the leader goes down, standbys have enough information to display the last known cluster state and support recovery flows.

State replication is leader-to-follower push — not a consensus protocol, not multi-master.

The leader writes; standbys receive.

---

## Node roles

Roles are operational assignments layered on top of the base agent. The agent itself is identical on every node.

| Role | Status |
|------|--------|
| `compute` | Active — runs Docker containers and Ansible runbooks |
| `database` | Planned — dedicated PostgreSQL primary/replica |
| `backup` | Planned — dedicated backup storage |
| `vault` | Planned — isolated secrets trust boundary |

Roles are assignable and reassignable from the UI without reinstalling a node.

---

## Security layers

Unvara separates browser access from inter-node access.

### Browser access

- HTTPS when enabled (nginx + Let's Encrypt)
- bcrypt password hashing
- Signed session cookies
- CSRF protection
- Login rate limiting
- Optional TOTP two-factor authentication

### Inter-node access

- WireGuard full mesh for encrypted transport
- HMAC-signed HTTP requests
- Leader-only authorization for mutating internal routes

### Secrets

Workload secrets are encrypted at rest using AES-256-GCM. In the current alpha, the master key lives on the leader node. A future `vault` role is planned to move this trust boundary to an isolated node.

---

## Known limitations

- The secrets master key currently lives on the leader node. A root compromise on the leader exposes workload secrets.
- Automatic leader promotion is not implemented. Failover currently requires operator action.
- Database and backup roles are not yet functional — they are reserved assignments.
- The `vault` role is planned but not implemented.
- External security audit is pending.

See [LIMITATIONS.md](LIMITATIONS.md) for the full list.
