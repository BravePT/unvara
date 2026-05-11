# Design Principles

The decisions behind how Unvara is built and why.

---

## The operator owns the infrastructure

Unvara exists to give operators full control over their own hardware. There is no vendor lock-in, no call-home, no hosted dependency. Every cluster is independent.

If the Unvara project stopped tomorrow, your cluster should keep running.

---

## The operator is in command

Every consequential action in Unvara — failover, role assignment, conflict resolution, software updates — is initiated by a human, not by the system. Unvara provides information; the operator makes the call.

This is intentional. Self-hosted infrastructure exists to give operators authority over their own systems. Software that takes consequential actions autonomously undermines that authority, even when it gets the action right.

---

## No hosted control plane

A hosted control plane is a single point of failure and a single point of trust. Unvara has neither. Each node runs the full agent and stores cluster state locally. The leader coordinates writes, but every standby has the information needed to keep running if the leader goes down.

---

## Simple over clever

The agent running on each node must be simple enough to reason about top to bottom: clear boundaries between components, predictable behaviour under failure. If a change adds a new abstraction or a new coupling, it needs strong justification. Size is allowed to grow with features. Complexity is not.

---

## Conservative over automatic

Unvara does not automatically take an action it cannot safely explain or recover from. Failover is a deliberate operator action, not an automatic one. Conflict resolution requires an operator decision. Destructive operations require explicit intent.

A system that does the wrong thing automatically is harder to recover from than a system that waits for a human.

---

## Boring stack

The tech stack was chosen for longevity and predictability, not novelty:

- Python and FastAPI for the agent
- PostgreSQL for persistence
- WireGuard for networking
- HTMX and Jinja2 for the UI — no build step, no JavaScript framework
- Bash and Ansible for bootstrapping

Each choice was made because it solves the problem well and is easy to operate. The UI is HTML rendered server-side because a single-page framework would add a build pipeline, a JavaScript runtime, and a class of bugs that simply do not exist in `<form action="/login" method="post">`. Novel technology is a maintenance cost.

---

## One distribution, done well

Broad multi-distribution support trades predictability for flexibility. Unvara targets Ubuntu LTS and does it well. Other distributions may come later — but only if they can be supported to the same standard, not at the cost of correctness on the one that already works.

---

## Layered security

WireGuard encrypts and authenticates at the network layer. HMAC authenticates each request at the application layer. Authorization is separate from authentication: mutating routes additionally require that the verified sender be the current leader.

Network-level trust alone is not enough — a compromised peer inside the WireGuard mesh should not be trusted unconditionally. And even a verified peer should not be able to issue commands reserved for the leader. Each layer protects against a different failure mode.

---

## Honest about limitations

Alpha software has limitations. Pretending otherwise erodes trust faster than the limitations themselves. Unvara documents what it does not do, clearly and in plain language.

See [LIMITATIONS.md](LIMITATIONS.md).
