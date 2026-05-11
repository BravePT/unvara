# Installation

A typical install takes about 5 minutes for the main node, plus 2–3 minutes per additional node onboarded.

## Quick start

On a fresh Ubuntu 22.04 or 24.04 server with a public IP, as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/BravePT/unvara/main/bootstrap/install.sh)
```

> This command always installs the latest version from the `main` branch.

Then open `http://<your-server-ip>:7700`.

For requirements, HTTPS, additional nodes, and troubleshooting, read on.

---

## Requirements

- Ubuntu 22.04 or 24.04 LTS — a fresh install is strongly recommended
- Root SSH access during installation
- A public IPv4 address on the first node (IPv6 is not currently supported as the primary address)
- Installation takes less than 10 minutes on a typical VPS

> **Alpha software.** Do not install Unvara on servers running other critical services or workloads.

**Ports — main node (public):**

| Port | Protocol | Purpose |
|------|----------|---------|
| `22` | TCP | SSH — initial setup and ongoing admin access |
| `7700` | TCP | Unvara web UI |
| `51820` | UDP | WireGuard — inter-node communication |

**Ports — additional nodes (public):**

| Port | Protocol | Purpose |
|------|----------|---------|
| `22` | TCP | SSH — required during onboarding only |
| `51820` | UDP | WireGuard — inter-node communication |

Additional nodes automatically restrict port `7700` to the WireGuard subnet after onboarding. You do not need to configure this manually.

---

## Install the main node

> The install script runs as root and makes system-level changes (firewall rules, sudoers, systemd services, SSH configuration). Run it only on a fresh server. You can inspect it first by visiting the URL in a browser before running.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/BravePT/unvara/main/bootstrap/install.sh)
```

The script will:

1. Create the `unvara` system user
2. Install Python dependencies into an isolated virtual environment
3. Set up the local PostgreSQL database
4. Generate WireGuard keys
5. Configure UFW firewall rules
6. Register and start the Unvara service

When it finishes, open `http://<your-server-ip>:7700` in a browser.

> First login happens over HTTP. If you are on an untrusted network, use an SSH tunnel instead:
> ```bash
> ssh -L 7700:localhost:7700 root@<your-server-ip>
> ```
> Then open `http://localhost:7700`. Enable HTTPS as soon as setup is complete.

---

## First login

On first visit, Unvara will ask you to:

1. Add your SSH public key — Unvara uses this key when onboarding additional nodes
2. Create the first admin user

After setup, the dashboard is available at the same address.

---

## Where things are

After installation:

| Path | Contents |
|------|----------|
| `/root/unvara/` | Repository — bootstrap scripts, templates, Ansible playbooks |
| `/opt/unvara/` | Service files, virtual environment |
| `/opt/unvara/config.json` | Node configuration |
| `/opt/unvara/data/` | Runtime data — keys, secrets, known hosts |
| `journalctl -u unvara-<nodename>` | Service logs |

---

## Add more nodes

From the Unvara dashboard:

1. Go to **Nodes → Add Server**
2. Provide the server's public IP and temporary root password
3. Unvara SSHes in, hardens the server, installs the agent, and connects it to the WireGuard mesh

After onboarding:

- SSH password login is disabled on the new node; key-based SSH remains available
- The node appears in the dashboard within a few seconds
- All inter-node communication happens over WireGuard

---

## Enable HTTPS

HTTPS is optional but recommended for the main node.

From the dashboard:

1. Go to **Settings → HTTPS**
2. Enter your domain and email address
3. Click **Enable**

> Your domain's A record must point to your main node's public IP and must have propagated before enabling HTTPS. Let's Encrypt validates ownership via HTTP and will fail if DNS is not set up correctly. Test with `dig +short <yourdomain>` from another machine.

Unvara will request a certificate from Let's Encrypt and configure nginx automatically.

---

## Updates

To update a single node, run from the repo directory on that node:

```bash
bash /root/unvara/bootstrap/update.sh
```

To update all nodes at once (advanced — treat with care during alpha):

```bash
bash /root/unvara/bootstrap/update.sh --all
```

The script self-locates, so you can also run it as `bash bootstrap/update.sh` from inside the repo directory.

---

## Reset a node

> **Destructive action. Do not run this on a node you still need.**

```bash
bash /root/unvara/bootstrap/reset.sh
```

This removes all Unvara files, the `unvara` system user, the database, the systemd service, and the firewall rules added during install. System packages installed by install.sh (Python, PostgreSQL, WireGuard, nginx) are left in place in case other services on the machine depend on them.

---

## Troubleshooting

**Find the Unvara service name:**
```bash
systemctl list-units 'unvara-*'
```

**Check service status:**
```bash
systemctl status unvara-<nodename>
```

**View recent logs:**
```bash
journalctl -u unvara-<nodename> -n 50 --no-pager
```

**Check the health endpoint:**
```bash
curl -sf http://localhost:7700/health
```

**Check WireGuard:**
```bash
wg show
systemctl status wg-quick@wg0
```

**Install failed midway:**
```bash
# Inspect the install log
cat /var/log/unvara-install.log

# Reset and retry on a fresh server
bash /root/unvara/bootstrap/reset.sh
bash /root/unvara/bootstrap/install.sh
```

**A node won't onboard:**
- Verify SSH access from the main node to the new node's public IP using the password provided
- Check that UDP port `51820` is open between the two nodes
- Check `/var/log/unvara-install.log` on the new node after onboarding attempts

**A node is unreachable over WireGuard after onboarding:**
- Run `wg show` on both nodes — look for missing or stale peer entries
- Restart the Unvara service on the unreachable node; startup reconciliation will re-add missing peers
- Check that UDP `51820` is not blocked between the nodes at the firewall or provider level
