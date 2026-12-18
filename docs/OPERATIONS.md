<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Evelin operations guide

How to run Evelin in production. Audience: a sysadmin who has
never touched the codebase but knows OpenSSH well.

## 1. Pick a deployment shape

Evelin is a single static binary per role. Common shapes:

- **One server per host.** `evelin-server` listens on a TCP
  port, authenticates clients against
  `/etc/evelin/authorized_keys`, gives each client a
  filesystem sandbox (Landlock), an `[exec]` allow-list, and
  optional `[shell]`.
- **Bastion + targets via ProxyJump.** A single internet-facing
  `evelin-server` on the bastion, plus internal-only servers
  on each target. Clients use `evelin-client -J bastion …`
  to nest a second handshake to the target.
- **Managed agent.** A long-running `evelin-agent` daemon on
  each user's workstation holds unwrapped identity keys; the
  client uses `--forward-agent` to expose the agent inside
  the remote session.

Pick whichever shape matches your existing OpenSSH topology —
Evelin is designed as a drop-in replacement at the operational
level, not a forced re-architecture.

## 2. Install

### From source

```bash
git clone https://github.com/cristiancmoises/evelin
cd evelin
cargo build --release --workspace --features evelin-server/pty-shell,evelin-session/pty-shell
sudo cp target/release/evelin-{server,client,keygen,keyscan,agent} /usr/local/bin/
```

### From a release tarball

```bash
curl -fsSLO https://releases.securityops.co/evelin/v0.2.0/evelin-v0.2.0-source.tar.gz
echo 'f8c11a6750a30219c8c4c6407714b96c7cd12ffba056bbed5cb594799f3c2b08  evelin-v0.2.0-source.tar.gz' | sha256sum -c
tar xzf evelin-v0.2.0-source.tar.gz
cd evelin
cargo build --release --workspace --features evelin-server/pty-shell,evelin-session/pty-shell
```

### Binary packages

deb / rpm / FreeBSD pkg / Homebrew formula land in v0.2.1. For
v0.2.0 the source-build path is the only supported one. Static
binary cross-compiles via Forgejo CI exist for: linux-amd64
(musl + glibc), linux-arm64 (musl + glibc), linux-armv7,
darwin-amd64, darwin-arm64, windows-amd64.

## 3. Generate identities

```bash
# Server identity (idempotent — refuses to overwrite).
sudo mkdir -p /etc/evelin
sudo evelin-keygen --out /etc/evelin/identity.key
sudo chmod 600 /etc/evelin/identity.key
sudo chown root:root /etc/evelin/identity.key

# Print the server's fingerprint. Save this somewhere your
# clients can verify out of band — a wiki, a signed email,
# the cloud provider's serial console.
sudo evelin-keygen --fingerprint /etc/evelin/identity.key
```

For passphrase-wrapped keys (recommended for laptops):

```bash
EVELIN_PASS='supplied-via-systemd-credentials' \
  evelin-keygen --out ~/.config/evelin/id \
                --passphrase-from-env EVELIN_PASS
```

## 4. Configure the server

Create `/etc/evelin/server.toml`:

```toml
bind = "0.0.0.0:2200"
identity_key = "/etc/evelin/identity.key"
authorized_keys = "/etc/evelin/authorized_keys"

[limits]
max_connections = 100

[exec]
# Empty → all exec is denied. Add exact-match entries.
allow = []

[forward]
allow = []
wildcards = false

[reverse_forward]
allow = []

[filecopy]
roots = ["/srv/uploads"]
allow_upload = true
allow_download = false

[agent_forward]
enable = false                   # opt-in per server

[shell]
enable = false                   # requires the pty-shell feature
command = "/bin/sh"
args = []

[logging]
format = "json"
level = "info"
```

Restrictive defaults. The empty config refuses everything.
Add capabilities one at a time as needed.

## 5. Authorize clients

`/etc/evelin/authorized_keys` is a plain-text file, one entry
per line:

```text
# fingerprint                                                       optional comment
abcdef01...   ana@laptop
123456ab...   ci-runner-prod-01
```

Each fingerprint is the SHA-256 of the client's ML-DSA-87
public-key encoding. Get it from the client side via:

```bash
evelin-client --config ~/.config/evelin/client.toml print-auth-line
```

Paste the output line into the server's `authorized_keys`.

## 6. Run as a systemd service

`/etc/systemd/system/evelin-server.service`:

```ini
[Unit]
Description=Evelin post-quantum tunnel server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=evelin
Group=evelin
ExecStart=/usr/local/bin/evelin-server --config /etc/evelin/server.toml
Restart=always
RestartSec=5

# Hardening (in addition to Landlock, which the binary installs itself):
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true                 # filecopy roots are explicit; /tmp is sandboxed inside
PrivateDevices=false            # we need /dev/urandom
ReadWritePaths=/srv/uploads     # match [filecopy] roots
ReadOnlyPaths=/etc/evelin
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```

Create the system user and enable:

```bash
sudo useradd -r -s /usr/sbin/nologin evelin
sudo chown -R root:evelin /etc/evelin
sudo chmod 750 /etc/evelin
sudo chmod 640 /etc/evelin/authorized_keys
sudo chmod 640 /etc/evelin/identity.key  # if not 600
sudo chown evelin:evelin /srv/uploads
sudo systemctl enable --now evelin-server
sudo systemctl status evelin-server
```

For `bind = "0.0.0.0:22"` (the OpenSSH port), keep
`CAP_NET_BIND_SERVICE`. For high ports (≥1024), drop those
capability lines entirely.

### Long-running work and server restarts

One `evelin-server` process carries every connection and holds
each session's PTY. When it exits or restarts, every open shell
ends. Processes started from a session also run inside
`evelin-server.service`, so with the default
`KillMode=control-group` systemd stops them too, including
`nohup`, `setsid` and terminal-multiplexer servers. They also count
toward the unit's memory accounting.

To keep work running across a server restart, start it in its own
systemd unit from the session:

```bash
# A transient service; inspect it with: systemctl status backup-job
sudo systemd-run --unit=backup-job --collect /usr/local/bin/backup.sh

# A detached process in its own scope, e.g. a tmux server
sudo systemd-run --scope --unit=work-tmux tmux new -d -s work
```

Reconnect after the restart and reattach (`tmux attach -t work`).
Evelin's own session cleanup and resource limits do not apply to
work started this way.

## 7. Run the agent

`~/.config/systemd/user/evelin-agent.service` (per-user
systemd units):

```ini
[Unit]
Description=Evelin local agent
After=default.target

[Service]
Type=simple
ExecStart=/usr/local/bin/evelin-agent \
    --identity %h/.config/evelin/id \
    --socket %t/evelin-agent.sock
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemctl --user enable --now evelin-agent
echo "export EVELIN_AUTH_SOCK=$XDG_RUNTIME_DIR/evelin-agent.sock" >> ~/.profile
```

For passphrase-wrapped keys, hook into `systemd-creds`:

```ini
ExecStart=/usr/local/bin/evelin-agent \
    --identity %h/.config/evelin/id \
    --passphrase-from-env EVELIN_PASS
LoadCredential=passphrase:/run/credentials/evelin/passphrase
Environment="EVELIN_PASS=%C/passphrase"
```

## 8. Day-2 operations

### Rotate the server identity

1. Generate a new key on a separate path.
2. Add its fingerprint to client-side trust:
   ```bash
   evelin-client trust --addr vps.example.com:2200 --fingerprint <new-hex>
   ```
3. Replace the server's identity_key path and restart.
4. The old fingerprint can be removed from clients' trust
   stores after a grace period.

### Rotate a client identity

1. Generate the new client key.
2. `evelin-client print-auth-line` and paste into the server's
   `authorized_keys`.
3. Reload (no signal needed; `authorized_keys` is read on each
   handshake).
4. Remove the old fingerprint from `authorized_keys`.

### Backup identity keys

The identity key is the *only* thing that, if lost, requires
manual re-trust at every peer. Back it up offline:

```bash
sudo gpg --symmetric --cipher-algo AES256 < /etc/evelin/identity.key > /mnt/backup/identity.key.gpg
```

For maximum durability, use the multi-jurisdiction ceremony
described in `verification/CEREMONY.md`.

### Increase log verbosity

```bash
sudo systemctl edit evelin-server
# add:
# [Service]
# Environment=EVELIN_LOG=debug
```

Logs go to stderr in either `text` or `json` format (set in
`[logging]`). For json:

```bash
sudo journalctl -u evelin-server -f -o cat | jq .
```

### Connection limits and resource caps

`[limits] max_connections = N` sets the per-process semaphore.
Pair with systemd's `LimitNOFILE`, `MemoryHigh`, `TasksMax`
for system-level caps.

For a high-traffic deployment:

```ini
[Service]
LimitNOFILE=65536
MemoryHigh=2G
MemoryMax=4G
TasksMax=8192
```

### Performance tuning

Single-process Evelin saturates one CPU core at roughly
~1.5 GB/s of plaintext throughput (single channel; ChaCha20
is the bottleneck). For higher throughput:

- Run multiple `evelin-server` processes on adjacent ports
  with a TCP load balancer in front (HAProxy, nginx stream).
- Use `taskset` to pin processes to specific cores.
- The mux fairness is per-connection; multiple channels on
  one connection share a single record-layer.

## 9. Monitoring

Evelin emits `tracing` events that can be scraped from
journald. Useful filters:

```bash
# Failed handshakes
journalctl -u evelin-server -p warning -g "handshake"

# Filecopy activity
journalctl -u evelin-server -g "filecopy"

# Sandbox status (look for this on every restart)
journalctl -u evelin-server -g "Landlock"
```

For Prometheus, run a sidecar that parses the JSON logs and
exports counters; we don't ship a built-in `/metrics`
endpoint to keep the binary minimal.

## 10. Disaster recovery

If your server's identity key is lost or compromised:

1. **Stop accepting connections** until trust is re-established.
2. Generate a new identity (`evelin-keygen --out ...`).
3. Distribute the new fingerprint via your trusted out-of-band
   channel (signed email, signal group, your PKI).
4. Each client runs `evelin-client trust --addr ... --fingerprint <new>`.
5. Resume service.

If `authorized_keys` is lost, regenerate it from each user's
`evelin-client print-auth-line` output. There is no central
trust authority — each entry is added by paste-and-verify.

If a client's identity is lost, that client's user can:

1. Generate a new identity locally.
2. Send the new fingerprint to the operator.
3. Operator removes the old fingerprint from
   `authorized_keys` and adds the new one.

## 11. Upgrading

Evelin uses semver-major-bump for any wire-protocol-incompatible
change. Within a major version, server and client of any minor
version interoperate. To upgrade:

1. Read the CHANGELOG for the new version.
2. Upgrade the server binary first (servers are
   forward-compatible with older clients).
3. Upgrade clients at your own pace.
4. Re-validate with the canonical smoke test:
   ```bash
   evelin-client --config ~/.config/evelin/client.toml exec uname -a
   ```

## 12. Common errors

| Error | Cause | Fix |
|---|---|---|
| `unauthorized` from the server | Client fingerprint not in `authorized_keys` | Add via `print-auth-line` |
| `client.toml: server_fingerprint mismatch` | Server identity rotated; trust is stale | Verify out of band; `evelin-client trust ...` |
| `Landlock sandbox: NOT enforced` | Kernel < 5.13 or LSM disabled | Update kernel; or accept reduced isolation |
| `openat2(BENEATH) probe failed: ELOOP` | Symlink in path | Investigate — may be an attack or a misconfiguration |
| `30s idle on filecopy upload` | Network drop mid-upload | Resume with `cp --resume --resume-from-bytes <N>` |
| `forward-agent denied by policy` | Server's `[agent_forward] enable = false` | Operator opts in via config |

## 13. Hardening checklist (production)

- [ ] Server identity key wrapped or HSM-backed.
- [ ] `authorized_keys` mode 0640, owner root:evelin.
- [ ] `[exec]` allow-list is exact and minimal.
- [ ] `[filecopy] roots` on a quota-ed filesystem.
- [ ] systemd unit uses `NoNewPrivileges`,
      `ProtectSystem=strict`, `ProtectHome=true`.
- [ ] Landlock confirmed enforced at startup (check log).
- [ ] Fail2ban or equivalent for brute-force throttling
      (Evelin does not implement rate limiting).
- [ ] Backups of identity key tested.
- [ ] Monitoring alerts on `handshake` warnings spiking.
- [ ] Disaster-recovery runbook tested in a staging env.
