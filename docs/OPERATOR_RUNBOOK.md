# Evelin Operator Runbook

> Single-source-of-truth for production deployment of Evelin v1.8.
> Walks through first-time deployment in 15 minutes, then covers
> operational scenarios you'll hit later: key rotation, audit-log
> analysis, incident response, performance tuning, and the
> v1.7 → v1.8 upgrade procedure.
>
> Written for an operator who has never deployed Evelin before but
> is comfortable with `systemd`, `journalctl`, and a Linux command
> line.

## 1. First-time deployment (15 minutes)

### 1.1 Install the binary

Download the v1.8.0 binary tarball, verify, and unpack:

```bash
# Replace the SHA with the one from the published SHA256SUMS-v1.8.0.
SHA=<sha-from-release>
# Public mirror (read-only); the primary Forgejo instance at
# git.securityops.co is private to the maintainer.
URL=https://github.com/cristiancmoises/evelin/releases/download/v1.8.0/evelin-v1.8.0-linux-x86_64-glibc.tar.gz
curl -fsSL "$URL" -o /tmp/evelin.tar.gz
echo "$SHA  /tmp/evelin.tar.gz" | sha256sum -c -
sudo tar -xzf /tmp/evelin.tar.gz -C /opt/
sudo ln -sf /opt/evelin-v1.8.0-linux-x86_64-glibc /opt/evelin
```

Verify the binaries report 1.8.0:

```bash
/opt/evelin/bin/evelin-server --version    # → evelin-server 1.8.0
/opt/evelin/bin/evelin-keygen --version    # → evelin-keygen 1.8.0
```

### 1.2 Generate the server identity

```bash
sudo mkdir -p /etc/evelin
sudo /opt/evelin/bin/evelin-keygen \
    --type ml-dsa-87 \
    --output /etc/evelin/server-identity.evln \
    --comment "$(hostname) $(date +%Y-%m-%d)"
sudo chmod 0400 /etc/evelin/server-identity.evln
```

The output is a binary key blob. The fingerprint is logged. Store
it in your inventory; clients will pin against this fingerprint.

### 1.3 Author `authorized_keys`

```bash
sudo install -m 0600 /opt/evelin/share/doc/evelin/examples/authorized_keys \
    /etc/evelin/authorized_keys
```

Edit `/etc/evelin/authorized_keys`. Each line is one identity:

```
identity-name SHA-256:<64-hex-fingerprint> options
```

Get a client's fingerprint with:

```bash
/opt/evelin/bin/evelin-keygen --print-fingerprint /path/to/client-identity.evln
```

### 1.4 Author `evelin.conf`

```bash
sudo install -m 0644 /opt/evelin/share/doc/evelin/examples/server.toml \
    /etc/evelin/evelin.conf
```

Minimum required edits:

```toml
bind = "0.0.0.0:22000"
identity_file = "/etc/evelin/server-identity.evln"
authorized_keys = "/etc/evelin/authorized_keys"

[limits]
max_connections = 1024
```

### 1.5 systemd unit

```ini
# /etc/systemd/system/evelin.service
[Unit]
Description=Evelin post-quantum secure transport server
After=network.target

[Service]
Type=simple
User=evelin
Group=evelin
ExecStart=/opt/evelin/bin/evelin-server --config /etc/evelin/evelin.conf
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=/var/lib/evelin /var/log/evelin

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin evelin
sudo mkdir -p /var/lib/evelin /var/log/evelin
sudo chown evelin:evelin /var/lib/evelin /var/log/evelin
sudo systemctl daemon-reload
sudo systemctl enable --now evelin
sudo journalctl -u evelin -f    # watch first-startup logs
```

Expected first-line in journal:

```
INFO evelin server listening bind=0.0.0.0:22000 server_fingerprint=<hex> max_connections=1024
```

### 1.6 First connection

From a client machine:

```bash
evelin-client \
    --identity ~/.evelin/identity.evln \
    --known-hosts ~/.evelin/known_hosts \
    user@server.example.com:22000 \
    -- echo hello world
```

If `known_hosts` doesn't have the server, the client offers to TOFU
the fingerprint. Verify the fingerprint matches what your server
logged in §1.2 before accepting.

### 1.7 Pre-flight check

The server can validate config without binding:

```bash
sudo -u evelin /opt/evelin/bin/evelin-server \
    --check --config /etc/evelin/evelin.conf
```

Use this in CI / config-management tooling before reloading.

## 2. Key rotation procedures

### 2.1 Server identity rotation (rare; once a year)

The server identity is the long-term ML-DSA-87 keypair. Rotation
breaks every client's `known_hosts` entry — coordinate with
operators of clients first.

```bash
# 1. Generate new identity.
sudo /opt/evelin/bin/evelin-keygen \
    --type ml-dsa-87 \
    --output /etc/evelin/server-identity.evln.new \
    --comment "$(hostname) rotation $(date +%Y-%m-%d)"

# 2. Stage rollout: announce new fingerprint to client operators.
#    (1-week notice is reasonable.)

# 3. Replace, restart.
sudo mv /etc/evelin/server-identity.evln{.new,.old}
sudo mv /etc/evelin/server-identity.evln{.old,}
sudo systemctl restart evelin

# 4. Clients TOFU the new fingerprint or update known_hosts.
```

### 2.2 Resumption ticket-key rotation (automatic, daily)

The server's ticket-keyring rotates every 24 hours by default. No
operator action required. The `previous` key is retained for
`max_age_secs` (v1.8 default: 48 hours) so already-issued tickets
stay valid through one rotation.

To force an immediate rotation (e.g. on suspected compromise):

```bash
sudo systemctl restart evelin
```

A restart wipes the in-memory keyring and starts fresh. Existing
sessions stay alive (TCP connections aren't dropped by the restart-
in-place pattern); new sessions get fresh tickets.

### 2.3 Authorized-keys rotation (per-client)

```bash
# Add a new identity:
sudo $EDITOR /etc/evelin/authorized_keys

# No restart needed — the file is reread on every accept.
```

To revoke an identity, remove its line. New connections from the
revoked identity will fail at the authorization step. Existing
sessions stay alive until they close — to kill them, restart the
server.

## 3. Audit-log analysis

The server writes structured audit events to the path configured in
`[audit] log_path` (default `/var/log/evelin/audit.log`).

### 3.1 Format

Each line is a single timestamped event:

```
2026-05-09T12:34:56Z [INFO] event=accepted peer=10.0.1.42:54321
2026-05-09T12:34:56Z [INFO] event=handshake_ok peer=10.0.1.42:54321 client_fp=abc123... duration_ms=85
2026-05-09T12:35:01Z [WARN] event=rejected peer=10.0.1.99:33445 reason=banned
```

### 3.2 Common queries

```bash
# How many handshake successes today?
grep handshake_ok /var/log/evelin/audit.log | grep "$(date -u +%Y-%m-%d)" | wc -l

# Who connected at peak?
grep handshake_ok /var/log/evelin/audit.log \
  | awk '{print substr($1,12,2), $5}' \
  | sort | uniq -c | sort -nr | head -20

# Which IPs have been banned?
grep 'reason=banned' /var/log/evelin/audit.log \
  | grep -oE 'peer=[0-9.]+' | sort -u

# Failed handshakes from a specific identity?
grep 'event=handshake_fail' /var/log/evelin/audit.log \
  | grep "client_fp=$FP_PREFIX"
```

### 3.3 Prometheus metrics

If `[metrics] enabled = true`, scrape `/metrics`:

```bash
curl -s http://127.0.0.1:22001/metrics | grep evelin_
```

Useful queries:
- Handshake success rate: `rate(evelin_connections_accepted_total[5m]) / (rate(evelin_connections_accepted_total[5m]) + rate(evelin_handshake_failures_total[5m]))`
- Active sessions trend: `evelin_active_sessions`
- Resumption hit rate: `rate(evelin_resume_tickets_redeemed_total{result="ok"}[5m])`

## 4. Incident response

### 4.1 Compromised client identity

1. Remove the identity's line from `/etc/evelin/authorized_keys`.
2. Restart the server (kills any active session for that identity):
   `sudo systemctl restart evelin`.
3. Invalidate any outstanding resumption ticket the compromised
   identity holds: this happens automatically because the ticket
   replay-guard rejects re-presentations after the identity is
   removed.
4. Post-mortem: search audit log for past activity:
   `grep "client_fp=$FP" /var/log/evelin/audit.log`.

### 4.2 Compromised server identity

Worst case. Steps:

1. Stop the server immediately: `sudo systemctl stop evelin`.
2. Generate a new identity (§2.1).
3. Notify all client operators OUT OF BAND. The compromised
   identity's fingerprint must NOT be reused.
4. Update DNS / load-balancer config to direct clients to a
   replacement server with the new identity.
5. Audit: review logs for the period the compromise might have
   been active. Any handshake_ok event during that window is
   suspect.

### 4.3 Compromised ticket-key

If you suspect the in-memory ticket key has been exfiltrated
(memory dump, kernel crashdump leak), restart the server. This
generates a fresh keyring; all outstanding tickets become
undecryptable, forcing every client back to a cold handshake. The
operational impact is ~250ms additional latency on the first
reconnect of each affected client — usually invisible.

### 4.4 Surge of failed handshakes

```bash
# Check rate-limiter is doing its job:
curl -s http://127.0.0.1:22001/metrics | grep -E 'rejected.*rate|rejected.*banned'

# If you see attack-shape traffic (e.g. one IP at 1000 attempts/sec):
sudo systemctl restart evelin   # clears banned-IP table; usually attacker has moved on
```

For sustained attacks, integrate with `fail2ban` against the audit log.

## 5. Performance tuning

### 5.1 Worker threads

```toml
[runtime]
worker_threads = 0          # 0 = auto-detect (CPU count)
max_blocking_threads = 512  # default
```

Operators with > 16 cores should set `worker_threads` explicitly to
the physical core count, not hyperthreads.

### 5.2 SO_REUSEPORT (Linux only)

```toml
[reuseport]
enabled = true
```

Spawns N independent acceptor tasks (one per worker). Beneficial
at > 5k accepts/sec; below that, the single-acceptor path is
fine.

### 5.3 BIG_FRAME

```toml
[runtime]
allow_big_frame = true   # offers EVLN-EXT-1.5::BIG_FRAME
```

Both peers must offer for it to engage. Improves throughput on
large-file transfers; no benefit for shell or short messages.

### 5.4 PIPELINE depth

```toml
[runtime]
pipeline_depth = 4   # 1 = v1.5 behaviour, 64 = max
```

Larger depths let the sender stream more frames in flight without
per-frame ack. Useful for filecopy on high-latency networks. Has
no security implications past depth 64 (clamped).

### 5.5 Frame size budget

`max_frame_len` defaults to 16 KiB (256 KiB with BIG_FRAME). This
is per-record; each in-flight record allocates this much. Memory
budget = `max_connections × max_frame_len × pipeline_depth`.

For a 10k-connection deployment with BIG_FRAME and depth=4:
`10000 × 256 KiB × 4 ≈ 10 GiB` upper bound. Tune downward if RAM-
constrained.

## 6. The `/metrics` endpoint

Default off. To enable:

```toml
[metrics]
enabled = true
bind = "127.0.0.1:22001"   # default loopback-only
```

**Do not bind `/metrics` on a public interface.** The endpoint is
unauthenticated by design (Prometheus scrape conventions). If you
need remote scraping, use a reverse proxy with auth (nginx with
basic auth, or service-mesh sidecars).

The format follows the Prometheus text exposition format with
fixed-enum labels (no user-controlled values — see the v1.6 audit
report §6 for details on why we don't escape labels: we don't have
to because we don't accept dynamic values).

## 7. v1.7 → v1.8 upgrade procedure

Wire-compat is preserved across v1.x: a v1.8 server speaks to v1.7
and earlier clients without any operator action.

The one default-config change in v1.8: `max_age_secs` lowered from
7 days to 48 hours. If your deployment relies on clients
reconnecting after multiple days using a cached ticket, restore
the v1.7 behaviour:

```toml
[resume]
max_age_secs = 604800   # 7 days, the v1.7 default
```

Otherwise, the upgrade is:

```bash
sudo systemctl stop evelin
sudo tar -xzf /tmp/evelin-v1.8.0-linux-x86_64-glibc.tar.gz -C /opt/
sudo ln -sfn /opt/evelin-v1.8.0-linux-x86_64-glibc /opt/evelin
sudo systemctl start evelin
sudo journalctl -u evelin -f --since "1 minute ago"
```

Zero-downtime upgrade (recommended for production):

1. Stand up a v1.8 server on a different port.
2. Update DNS / LB to point new connections to v1.8.
3. Drain the v1.7 server (wait for active sessions to end).
4. Decommission v1.7.

## 8. Version-knob reference (v1.8)

| Section.key | Default | Notes |
|---|---|---|
| `bind` | `0.0.0.0:22000` | TCP |
| `[limits].max_connections` | 1024 | hard cap |
| `[runtime].worker_threads` | 0 (auto) | tokio multi-thread |
| `[runtime].pipeline_depth` | 1 | v1.6+: PIPELINE |
| `[runtime].allow_big_frame` | false | v1.6+: BIG_FRAME |
| `[runtime].io_uring_profile` | "off" | **v1.8 reserved**; non-"off" is a startup error (see `docs/EVAL_IO_URING.md`) |
| `[reuseport].enabled` | false | Linux only |
| `[resume].enabled` | false | v1.6+: ticket resumption |
| `[resume].max_age_secs` | **172800 (48h)** | **v1.8 changed from v1.7's 604800** |
| `[resume].key_rotation_secs` | 86400 (24h) | |
| `[resume].replay_window_secs` | 3600 | replay-guard window |
| `[metrics].enabled` | false | v1.6+: Prometheus exporter |
| `[metrics].bind` | `127.0.0.1:22001` | loopback-only by default |
| `[audit].log_path` | `/var/log/evelin/audit.log` | |

## 9. Where to go next

- `man 8 evelin-server` — the full operator man page
- `man 5 evelin.conf` — every config key documented
- `docs/V1_8_AUDIT_REPORT.md` — what changed in v1.8 and why
- `docs/THREAT_MODEL_0RTT.md` — why 0-RTT is not in v1.8
- `docs/EVAL_IO_URING.md` — why io_uring is reserved but not
  implemented
- `SECURITY.md` — vulnerability reporting and disclosure policy

## 10. Getting help

- Email reports: `sac@securityops.co` (general issues, bug
  reports, deployment questions)
- Source mirror (read-only): https://github.com/cristiancmoises
- Security-sensitive: `security@securityops.co` (PGP at the URL
  in `SECURITY.md`)
- Commercial license / support: `sac@securityops.co`

The primary Forgejo instance at `git.securityops.co` is access-
restricted to the maintainer; public read-only mirroring on
GitHub keeps source available without exposing the Forgejo
issue tracker. Send issue reports by email instead.
