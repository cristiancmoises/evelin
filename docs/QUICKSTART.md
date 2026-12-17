<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Quickstart: connect two computers using Evelin

This guide walks a brand-new user from "I just downloaded Evelin"
to "I have a working post-quantum encrypted tunnel between two
machines." No Forgejo, no Docker, no CI — just two computers, two
binaries, and a five-minute setup.

By the end of this guide:

- The **server** machine will be listening for Evelin connections.
- The **client** machine will connect to it through a tunnel that
  uses ML-KEM-1024 for key exchange and ML-DSA-87 for mutual
  authentication (NIST level 5 post-quantum primitives).
- Each side will have verified the other's identity with a
  SHA-256 fingerprint, the same way SSH host keys work.

> If you already have Forgejo + Docker and want a production
> deployment, read [`INSTALL.md`](../INSTALL.md) instead. This
> guide is for getting started without that infrastructure.

## Vocabulary

A handful of terms that show up below:

- **Identity key.** A long-lived ML-DSA-87 keypair for either
  the server or a client. Generated once, kept private, used to
  prove who you are during every handshake. Stored in a small
  binary file (`server.key`, `id.evelin`).
- **Fingerprint.** A 64-character hex string — the SHA-256 of an
  identity key's public half. Short enough to read aloud, paste
  into a chat, or print on a sticker. The thing each side checks
  to be sure it's talking to who it expects.
- **Authorized-keys file.** The server's list of fingerprints it
  will accept. Like `~/.ssh/authorized_keys`, but with Evelin
  fingerprints instead of OpenSSH public keys.
- **Server fingerprint pin.** The client's recorded fingerprint
  for the server. Like SSH's `~/.ssh/known_hosts`, but explicit:
  the client refuses to connect if the server presents anything
  else.

## What you need

| | |
|--|--|
| Two computers | call them `server` and `client` — can be Linux, macOS, or Windows |
| Network connectivity | `client` must be able to reach `server` on a TCP port (default 2200) |
| Rust toolchain | only on whichever machine builds — install from <https://rustup.rs> |
| About 5 minutes | most of which is waiting for `cargo build` |

You do **not** need: root, Docker, a domain name, a TLS cert, or
any pre-shared secret. The fingerprint exchange (Step 4) is the
only out-of-band step, and it's a 64-character hex string.

## Step 1 — Build the binaries

On either machine (or build once and copy the binaries):

```bash
git clone <evelin source url> evelin
cd evelin
cargo build --release \
    --bin evelin-server \
    --bin evelin-client \
    --bin evelin-keygen
```

This produces three binaries under `target/release/`:

- `evelin-server` — the listener
- `evelin-client` — the connector
- `evelin-keygen` — generates identity keys (run once per
  machine)

If you only have the source on one machine and want to run the
binaries on another, copy them over with `scp`/`rsync`/USB
drive — they're statically self-contained on Linux/musl, mostly
self-contained on glibc. Build with `--target
x86_64-unknown-linux-musl` if you need a fully static Linux
binary.

## Step 2 — Generate the server's identity (on the server)

Pick a directory the server process can read but the rest of the
machine can't. `~/.config/evelin/` is fine for a personal setup;
`/etc/evelin/` (root-owned, mode 0700) is fine for a system
service.

```bash
mkdir -p ~/.config/evelin
chmod 700 ~/.config/evelin

evelin-keygen --out ~/.config/evelin/server.key
# → wrote identity to /home/you/.config/evelin/server.key
# → fingerprint: 7f494dead0d59a99c2f8b1e74c2a3c4f1e2d3a4b5c6d7e8f9012345678901234
```

**Write down or copy the fingerprint** that the command prints.
This is the value the client will pin in Step 4. The fingerprint
on disk is also recoverable later with:

```bash
evelin-keygen --print-fingerprint ~/.config/evelin/server.key
```

The `server.key` file is **mode 0600 by default and the loader
refuses to read anything broader.** If you ever see a "permissions
too open" error, run `chmod 600 server.key` and retry.

> **Want passphrase protection?** Add `--passphrase-from-env
> EVELIN_PASS` and set `EVELIN_PASS=...` in the environment. The
> file will then be wrapped with Argon2id (m=64MiB, t=3, p=1) +
> ChaCha20-Poly1305. The server process must have the same env
> var set when it starts.

## Step 3 — Generate the client's identity (on the client)

```bash
mkdir -p ~/.config/evelin
chmod 700 ~/.config/evelin

evelin-keygen --out ~/.config/evelin/id.evelin
# → wrote identity to /home/alice/.config/evelin/id.evelin
# → fingerprint: 57a616ad35e8779f7a5d7fc374858131d812f3387b3cf48c8182d156fb6ced62
```

Write down the client fingerprint too. The server will need it in
Step 4.

> Both keys above are 4-kilobyte ML-DSA-87 secret keys. Treat them
> like SSH private keys: back them up, never commit them, never
> mail them.

## Step 4 — Exchange fingerprints out of band

This is the only step where Evelin's security depends on something
*outside* Evelin. You have two fingerprints to exchange — server →
client and client → server — and you need to be sure neither one
gets swapped by an attacker in transit.

The simplest approach: read them aloud over the phone, or paste
them into an end-to-end-encrypted chat (Signal, iMessage,
Threema). Both halves are 64-character hex strings. They're short
enough to verify visually.

Whatever channel you use, **both fingerprints must arrive
unmodified.** A compromised channel during this step compromises
the whole tunnel.

## Step 5 — Configure the server

Create `~/.config/evelin/authorized_keys` with the **client's**
fingerprint from Step 3:

```bash
cat > ~/.config/evelin/authorized_keys <<'EOF'
# evelin-authorized-keys v1
57a616ad35e8779f7a5d7fc374858131d812f3387b3cf48c8182d156fb6ced62 alice@laptop
EOF
chmod 600 ~/.config/evelin/authorized_keys
```

Each line is `<fingerprint> <comment>`. Comments are advisory —
they make the file easier for humans to audit, they don't affect
authentication.

Now create `~/.config/evelin/server.toml`:

```toml
# What address+port to listen on. 0.0.0.0 = all interfaces.
# For a private setup, prefer 127.0.0.1 or a Tailscale/WireGuard IP.
bind            = "0.0.0.0:2200"

# Where the server's long-lived identity lives.
identity_key    = "/home/you/.config/evelin/server.key"

# The list of clients allowed to connect.
authorized_keys = "/home/you/.config/evelin/authorized_keys"

# Logging.
log_format      = "text"   # use "json" for production / log aggregators
log_level       = "info"
```

Replace the `/home/you/...` paths with the real ones (`echo ~`
will tell you).

## Step 6 — Start the server

```bash
evelin-server --config ~/.config/evelin/server.toml
```

You should see something like:

```
INFO evelin server listening bind=0.0.0.0:2200 server_fingerprint=7f494dead0d59a99...
```

Leave this running. To stop it, Ctrl-C. To run it as a long-lived
service, drop the systemd unit shown later in this document into
place.

If you see `authorized-keys file is empty or missing — no clients
will be accepted`, you skipped Step 5. If you see `permissions too
open on identity key`, run `chmod 600` on the server.key.

## Step 7 — Configure the client

On the client machine, create `~/.config/evelin/client.toml`:

```toml
# Where to connect. Use the server's actual hostname or IP.
server_addr        = "server.example.com:2200"

# This client's identity.
identity_key       = "/home/alice/.config/evelin/id.evelin"

# The server's fingerprint from Step 2 — pinned here. The client
# refuses the connection if the server presents anything else.
server_fingerprint = "7f494dead0d59a99c2f8b1e74c2a3c4f1e2d3a4b5c6d7e8f9012345678901234"

# Logging.
log_format         = "text"
log_level          = "info"
```

> **Important:** the `server_fingerprint` is what protects you
> from a man-in-the-middle. If you skip pinning it, the client
> will refuse to start. There is no "trust on first use" mode in
> v0.1 — you pin it before the first connection, by reading it
> from the server in Step 2 over a channel you trust.

## Step 8 — Connect

```bash
echo "hello server" | evelin-client --config ~/.config/evelin/client.toml
```

The v0.1 server is a simple echo loop, so:

```
hello server
```

If you see that, **you have a working post-quantum encrypted
tunnel.** The bytes traveled through:

1. ML-KEM-1024 key encapsulation to derive a fresh shared secret,
2. ML-DSA-87 mutual authentication (each side proved it controls
   the secret half of its identity key by signing the handshake
   transcript),
3. HKDF-SHA-512 key derivation to two directional AEAD keys,
4. ChaCha20-Poly1305 encryption with sequence-counter nonces.

## What if it doesn't connect?

Most failures fall into a small number of buckets. Read the
client's error message and find it below.

| Client says | Likely cause | Fix |
|---|---|---|
| `connection refused` | Server isn't running, or firewall is in the way | Confirm `evelin-server` is up (Step 6); check `nc -z server.example.com 2200`; check the server's host firewall (`ufw`, `nftables`, or cloud security group) |
| `cryptographic verification failed` | The `server_fingerprint` in your client config doesn't match what the server actually presented | Re-read the fingerprint from the server (Step 2) and update `client.toml`. If the fingerprints really should match but don't, you may have an attacker — investigate before retrying |
| `authorization denied` | Server's `authorized_keys` doesn't include this client's fingerprint | Re-read your client's fingerprint with `evelin-keygen --print-fingerprint ~/.config/evelin/id.evelin` and add it to the server's `authorized_keys` (Step 5) |
| `permissions too open on identity key` | The key file is mode 0644 or similar | `chmod 600 ~/.config/evelin/id.evelin` |
| `failed to read identity key` | Wrong path in the config, or the file is encrypted but no passphrase was provided | Double-check `identity_key = "..."`. If you generated with `--passphrase-from-env`, make sure the same env var is set when running `evelin-client` |
| `connection reset` mid-stream | Server crashed or was restarted | Check the server log; v0.1 doesn't gracefully reload, restart drops in-flight connections |

If the client appears to hang forever, run with `log_level =
"debug"` in `client.toml` — it will narrate the handshake
state-by-state and you can see which message round-trip is
stalling.

## What you can do once it's connected

The `evelin-client` binary supports SSH-style subcommands. All of
them ride the same handshake-multiplexed connection, so the
post-quantum cryptography is the same in every mode.

### Run a one-off command (`exec`)

```bash
evelin-client --config ~/.config/evelin/client.toml exec uptime
```

The server runs `uptime`, streams its stdout back, and the client
exits with the remote process's exit code. The command must be on
the server's `[exec]` allow-list — see "Server policy" below.

### Open an interactive shell (`shell`)

```bash
evelin-client --config ~/.config/evelin/client.toml shell
```

Spawns a real `/bin/sh` (or whatever `[shell] command =` is set
to) inside a PTY and bridges your terminal to it. The server
must be built with `--features pty-shell` and have `[shell]
enable = true`.

The local terminal is put into **raw mode** for the duration of
the session (since v0.2), so `Ctrl-C`, line editing, and other
control keys go to the *remote* PTY rather than being interpreted
locally. Resizing your terminal sends a `window-change` request
to the server so the remote application sees the new dimensions
immediately. Cooked mode is restored on exit, including on
panic — your terminal will not be left in a stuck state if the
client crashes.

Use `exit` or `Ctrl-D` to close the session normally.

### Copy files (`cp`)

```bash
# Upload local → server. The remote path must be under one of
# the [filecopy] roots configured on the server.
evelin-client --config ~/.config/evelin/client.toml \
    cp ./local-file.txt remote:/srv/uploads/local-file.txt

# Download server → local.
evelin-client --config ~/.config/evelin/client.toml \
    cp remote:/srv/data/report.pdf ./report.pdf
```

Both directions check a SHA-256 of the bytes on each side and
refuse to commit the transfer if they disagree. Server-to-server
copies are not supported.

#### Resume an interrupted upload

If an upload fails partway through (network drop, client kill,
power loss), the server keeps a deterministic
`.evelin.partial` file in the destination directory. A fresh
client invocation with `--resume --resume-from-bytes <N>`
picks up where the previous run left off:

```bash
# After a failed upload, query the size of the partial file
# (operator side) — that's your resume offset.
ssh server stat -c %s /srv/uploads/.relatorio.pdf.evelin.partial
# 67108864

# Resume from that offset.
evelin-client --config ~/.config/evelin/client.toml \
    cp ./relatorio.pdf remote:/srv/uploads/relatorio.pdf \
    --resume --resume-from-bytes 67108864
```

The client hashes the local file's first `--resume-from-bytes`
bytes via SHA-256 and the server compares constant-time against
its `.partial` prefix. If they don't match (corrupted partial,
wrong source file), the resume is refused with
`ChecksumMismatch` and no bytes flow.

### Agent forwarding (`-A`)

Forwards your local `evelin-agent` socket to the remote session,
so commands run on the server can sign things with your local
identity key without copying it:

```bash
# Start the agent and load your identity (once per login).
evelin-agent --identity ~/.config/evelin/id &
export EVELIN_AUTH_SOCK=/run/user/$(id -u)/evelin-agent.sock

# Now run a remote command with -A — anything that connects to
# $EVELIN_AUTH_SOCK on the server side reaches your local agent.
evelin-client --config ~/.config/evelin/client.toml \
    --forward-agent exec evelin-client cp ./report.pdf remote:/srv/uploads/
```

The server must opt in via `[agent_forward] enable = true` in
its `server.toml` — disabled by default for the same reason
OpenSSH's `AllowAgentForwarding` defaults to no. The forwarded
socket lives at `/tmp/evelin-agent-fwd-<pid>-<chan>.sock`,
mode 0600.

### Local TCP port forward (`forward`)

```bash
# Bind 127.0.0.1:8080 locally; every accept opens a direct-tcpip
# channel that the server connects through to internal:80.
evelin-client --config ~/.config/evelin/client.toml \
    forward -L 8080:internal-service:80
```

The server applies its `[forward]` policy to each open. Unlike
SSH's `-L`, the local listener is always `127.0.0.1` for safety.

## Server policy

The server's `server.toml` accepts these optional sections. Exec, forwarding,
file copy and shell remain disabled without an explicit policy; connection
and channel limits apply even when their section is omitted.

```toml
# 4.5.0 development limits; both must be nonzero and within the semaphore range.
[limits]
max_connections         = 64    # includes handshakes
max_concurrent_channels = 64    # pending, established and orderly-draining

# Handshake-failure bans use this section. The legacy [limits] fields
# max_handshake_failures_per_min (1000) and channel_window_bytes (16 MiB)
# still parse but are unused; they do not tune bans, queues or flow control.
[ratelimit]
per_ip_handshake_failures_per_min = 100

# Allow-listed exec commands. Empty means exec is denied.
[exec]
allow = ["uptime", "df", "/usr/local/bin/my-tool"]

# Port-forward target allow-list.
[forward]
allow = ["internal-service:80", "db.private:5432"]
wildcards = false   # set true to enable "*" host wildcard

# File-copy policy.
[filecopy]
roots          = ["/srv/uploads", "/srv/data"]
allow_download = true
allow_upload   = true

# Shell (PTY) — requires building with --features pty-shell.
[shell]
enable  = true
command = "/bin/sh"
args    = []
```

The channel quota combines both directions. Its configured value also sets a
separate per-connection budget shared by inbound handlers and accepted reverse
jobs. These bounds do not promise total process memory or throughput. Limits
are local, not negotiated: raising the server quota does not raise the default
client's 64-channel quota. An older server rejects `max_concurrent_channels`;
restore its saved configuration with the old binary when rolling back. See
[configuration examples](en/examples.md#limits-450-development).

The defaults are deliberately restrictive: an Evelin server with
no policies configured behaves like the v0.1 echo-loop in spirit
— it refuses every channel except `session` for exec (which then
itself refuses everything because the allow list is empty). You
have to explicitly opt every feature in.

## What's next

Once the basic tunnel works, you can layer richer features on top
of it. Each is documented elsewhere; this list is just an index.

- **Stream command output.** Use `evelin-client exec` with a command permitted
  by the server's exec policy. The client writes the output to stdout and
  returns the remote exit status.
  [Command and configuration examples](en/examples.md).
- **TCP port forwarding.** Like `ssh -L`. You'd run a forward
  policy on the server side and a `direct-tcpip` channel from the
  client. The session crate at `crates/evelin-session/` exposes
  the helpers; the integration test
  `crates/evelin-session/tests/session_e2e.rs` shows the full
  wiring.
- **Run a command on the server.** Like `ssh user@host
  command`. The exec handler with allow-list is in
  `crates/evelin-session/src/exec.rs`.
- **Get a real shell.** Build with `--features
  evelin-session/pty-shell` and the `ShellPtyBackend` will spawn
  `/bin/sh` (or any executable you configure) inside a real PTY.
- **Forward an agent.** Like `ssh -A`. Unix-socket round-trip
  through the channel layer; see
  `crates/evelin-session/src/agent.rs`.
- **Passphrase-protect your identity keys.** `evelin-keygen
  --passphrase-from-env VAR` uses Argon2id (m=64MiB, t=3, p=1) +
  ChaCha20-Poly1305 to wrap the key file. The format is documented
  in `crates/evelin-keys/src/wrap.rs`.
- **Multi-signer release verification.** If you're going to
  distribute Evelin builds yourself, the `evelin-multisig-verify`
  binary + `scripts/multisig-verify.sh` enforce m-of-n release
  signing. See [`verification/VERIFICATION_STATUS.md`](../verification/VERIFICATION_STATUS.md)
  for the validated 10-scenario ceremony flow.

## Running the server as a long-lived service

For a quick personal setup the foreground process from Step 6 is
fine. For something you want to survive reboots, here's a minimal
systemd user unit. Save as `~/.config/systemd/user/evelin.service`:

```ini
[Unit]
Description=Evelin post-quantum tunnel server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/evelin-server --config %h/.config/evelin/server.toml
Restart=on-failure
RestartSec=5

# Hardening — none of these are strictly required, but they're
# cheap and reduce blast radius.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%h/.config/evelin
PrivateTmp=yes
PrivateDevices=yes

[Install]
WantedBy=default.target
```

Copy the binary into `~/.local/bin/` (or adjust `ExecStart`),
then:

```bash
systemctl --user daemon-reload
systemctl --user enable --now evelin
systemctl --user status evelin
journalctl --user -u evelin -f
```

For a system-wide service (running as root or a dedicated user),
move the unit to `/etc/systemd/system/` and adjust the paths.

## A minimal mental model

It helps to know what each piece of the setup is *for*:

- `server.key` proves to clients "you're connecting to the same
  machine you set up." Without it, an attacker who steals your
  server hostname could impersonate it.
- `id.evelin` (per client) proves to the server "this is the
  person you authorized." Without it, anyone who could reach your
  server's port could try to authenticate.
- `authorized_keys` decides which client identities the server
  accepts.
- `server_fingerprint` decides which server identity the client
  trusts.
- The handshake, every connection, runs ML-KEM-1024 to agree on
  fresh keys and ML-DSA-87 to bind those keys to the two
  identities. None of the per-connection state survives the
  connection — that's what gives Evelin perfect forward secrecy.

If anything feels surprising, it usually maps onto an SSH concept
one-to-one — `id.evelin` is `~/.ssh/id_ed25519`, `authorized_keys`
is `~/.ssh/authorized_keys`, `server_fingerprint` is the entry in
`~/.ssh/known_hosts`. The big difference is that all the
underlying cryptography is post-quantum, and there is no "trust on
first use" — fingerprints are pinned explicitly, on purpose.


## Common pitfalls

Real issues that hit the first end-to-end deployer of v1.1.0. Read these before debugging your own setup; the answer to your problem is likely here.

### "GLIBC_2.39 not found" on `evelin-server` startup

You're running the glibc binary on a host with older glibc (Debian 12 has 2.36, Ubuntu 22.04 has 2.35). Switch to the musl static binary from `evelin-v1.1.0-x86_64-unknown-linux-musl.tar.gz`. It has zero glibc dependency.

### `evelin-client` exits with `Error: Io(Os { code: 2, kind: NotFound, ... })` and no path

Set `identity_key` in `client.toml` to the absolute path of your existing identity file. If you keep it in `~/.evelin/identity.key`, run `printf '%s\n' "$HOME/.evelin/identity.key"` and copy the result into the quoted TOML value. The config parser treats `$HOME` and `~` literally.

### Client gets `early eof` mid-handshake

Three causes, in order of frequency: server isn't running on that port, server rejected your client fingerprint (check `authorized_keys` on the server), or server's `server_fingerprint` doesn't match your `client.toml`. Check the server log (`journalctl -u evelin-server -f`) while attempting the connection — it'll name the rejection reason.

### `WARN evelin_client: server refused pty-req (server not built or configured for shell)`

Two possible causes:

1. The server's `server.toml` doesn't have `[shell] enable = true`. Add it and restart the server.
2. The server binary was built without the `pty-shell` Cargo feature. Current server builds enable it by default; `--no-default-features` can omit it unless it is explicitly re-enabled. Rebuild with `cargo build --locked --release -p evelin-server --features pty-shell` if needed. The config field `[shell] enable = true` is accepted by the parser regardless, but the runtime rejects `pty-req` if the feature isn't compiled in. Verify an authenticated PTY session with the exact installed binary.

### `error: unexpected argument '--log-level' found` on the client

The client has no `--log-level` CLI flag. Verbosity is controlled by `log_level` in `client.toml`, or by setting `RUST_LOG=debug` in the environment.

### `filecopy denied: path policy rejected: upload disabled`

The server's `[filecopy]` policy denies uploads. Edit `server.toml`:

```toml
[filecopy]
allow_upload   = true
allow_download = true
roots = ["/tmp/", "/var/log/"]
```

Note the field names: `roots` (a single shared list, not separate up/down lists), `allow_upload`, `allow_download`. Anything else gets rejected at parse time.

### systemd unit fails with `203/EXEC` "Failed to locate executable /usr/sbin/evelin-server"

The default unit file references `/usr/sbin/evelin-server`, but the musl tarball install puts the binary at `/usr/local/bin/`. Edit the unit:

```sh
sudo sed -i 's|/usr/sbin/evelin-server|/usr/local/bin/evelin-server|' \
    /lib/systemd/system/evelin-server.service
sudo systemctl daemon-reload
sudo systemctl restart evelin-server
```

### systemd unit fails with `Permission denied` after the path is fixed

The unit runs as user `evelin` but the key files are owned by root. Fix:

```sh
sudo chown -R evelin:evelin /etc/evelin
sudo chmod 755 /etc/evelin
sudo chmod 600 /etc/evelin/identity.key
sudo chmod 644 /etc/evelin/authorized_keys /etc/evelin/server.toml
```

### systemd unit fails with `Permission denied` even after fixing file ownership

The systemd unit's `ReadWritePaths` doesn't include a path declared in `[filecopy] roots`. If your `roots = ["/srv/uploads/"]`, the unit needs `ReadWritePaths=/srv/uploads`. Otherwise `ProtectSystem=strict` blocks the write attempt regardless of file mode.

### `systemctl status evelin-server` shows "active (running)" but clients can't connect

Confusing case. The unit is in a restart loop and `status` is showing a snapshot taken between crashes. Check `journalctl -u evelin-server -n 50 --no-pager` — if you see "Scheduled restart job, restart counter is at N" with N rising, the service is crash-looping. The actual error appears one or two lines above each restart.

### `which evelin-server` returns an old version

You may have stale binaries from earlier installs in `~/.local/bin/`, `/opt/`, or similar paths that precede `/usr/local/bin/` in `$PATH`. Find them all and remove the unwanted ones:

```sh
sudo find / -name "evelin-server" -type f 2>/dev/null
```
