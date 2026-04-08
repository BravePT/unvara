# HighCloud

Self-hosted infrastructure platform. Turns raw servers into a manageable cloud.

**Status: Phase 1 — Bootstrap & BaseHub**

## Structure

```
highcloud/
├── bootstrap/      # First install script — run on a fresh VPS
├── basehub/        # BaseHub agent + TUI
│   ├── core/       # Heartbeat, mesh, state replication
│   ├── roles/      # Role handlers (compute, db, backup)
│   └── tui/        # Textual terminal UI
├── ansible/        # Node onboarding playbooks
├── docs/           # Architecture and session notes
└── scripts/        # Utility scripts
```

## Docs

See `docs/` for architecture notes and session decisions.
