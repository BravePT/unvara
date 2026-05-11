# Troubleshooting

Operational checks and recovery steps for common Unvara issues.

---

## Check version

```bash
cat /opt/unvara/VERSION
```

Or check the dashboard footer after login.

---

## Find the service name

```bash
systemctl list-units 'unvara-*'
```

The service is named `unvara-<nodename>` where `<nodename>` is the name you gave the node at install time.

---

## Service won't start

Check the logs immediately after the failed start:

```bash
journalctl -u unvara-<nodename> -n 50 --no-pager
```

Also check the install log if this is a fresh install or just-updated node:

```bash
cat /var/log/unvara-install.log
```

Common causes:

- PostgreSQL not running — `systemctl status postgresql`
- Port `7700` already in use — `ss -tlnp | grep 7700`
- Missing or corrupted config — `cat /opt/unvara/config.json`
- Python virtual environment broken — check for import errors in the logs

To restart after fixing:

```bash
systemctl restart unvara-<nodename>
```

---

## Health check

```bash
curl -sf http://localhost:7700/health
```

Returns `200 OK` if the service is running correctly. If this fails while the service is active, the problem is at the application level — check logs.

---

## Node is unreachable over WireGuard

Check WireGuard status on the unreachable node:

```bash
wg show
systemctl status wg-quick@wg0
```

Look for the expected peer entries. A peer with no recent handshake (more than a few minutes) indicates a connectivity issue on that side.

Restart the Unvara service — startup reconciliation will re-add any missing peer entries:

```bash
systemctl restart unvara-<nodename>
```

Check that UDP port `51820` is not blocked between the two nodes at the firewall or provider level.

> Do not manually edit `/etc/wireguard/wg0.conf` unless you are in a rescue scenario. Manual edits are overwritten on service restart and can remove entries the node needs to reconnect.

---

## Node is islanded and restart does not fix it

If a standby cannot reach the main node and a service restart does not restore the connection, the node may have lost its peer entry for the leader in the local WireGuard config.

Verify on the standby — check whether the leader's peer block is present:

```bash
wg show wg0
```

If the leader's peer is missing, you need to restore it via your provider's console or rescue mode:

1. Access the node via rescue mode or provider console
2. Add the leader's `[Peer]` block back to `/etc/wireguard/wg0.conf` manually
3. Disable autostart before rebooting: `systemctl disable unvara-<nodename>`
4. Reboot the node
5. Once WireGuard is up, run `update.sh` to sync state from the leader
6. Re-enable the service: `systemctl enable --now unvara-<nodename>`

This scenario should be rare — the reconciler has multiple safeguards against removing the leader peer — but the manual recovery path is available if needed.

---

## Main node is down

Standby nodes will display an amber banner. They retain the last replicated cluster state and remain reachable over WireGuard.

**If the server is still reachable:**

```bash
systemctl restart unvara-<nodename>
journalctl -u unvara-<nodename> -n 50 --no-pager
```

**If the server is unrecoverable:**

Automatic promotion of a standby to leader is not implemented. Manual operator intervention is required. The steps depend on your setup — at minimum you will need to update the `leader` field in the config on the node you want to promote and restart it.

See [LIMITATIONS.md](LIMITATIONS.md) for the current state of failover.

---

## Emergency SSH access

If the Unvara service is not responding, the server is still accessible via standard SSH using the key you provided during setup:

```bash
ssh root@<node-public-ip>
```

If standard SSH is unavailable, use your hosting provider's console or rescue mode.

---

## Master key lost

The master key at `/opt/unvara/data/master.key` is the root of trust for all encrypted secrets. If this file is lost or corrupted, all workload secrets become permanently unrecoverable. There is no recovery procedure from this state.

**Prevention:** back up `/opt/unvara/data/master.key` to a separate location immediately after install. Treat it as you would any other root key material.

**If you have a backup:**

```bash
# Restore to the same path
cp master.key.backup /opt/unvara/data/master.key
chmod 600 /opt/unvara/data/master.key
chown unvara:unvara /opt/unvara/data/master.key
systemctl restart unvara-<nodename>
```

Secrets will decrypt normally after the service restarts.

---

## Full reset

> **Destructive. Do not run this on a node you still need.**

```bash
bash /root/unvara/bootstrap/reset.sh
```

This removes all Unvara files, the `unvara` system user, the database, the systemd service, and the firewall rules added during install. System packages (Python, PostgreSQL, WireGuard, nginx) are left in place.

After reset, you can reinstall with:

```bash
bash /root/unvara/bootstrap/install.sh
```
