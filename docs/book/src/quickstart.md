# Quick start

This page assumes you have built evelin from source or installed
the binary release tarball. See [Install](./install.md) for that.

## 1. Generate identities

```bash
evelin-keygen --out /etc/evelin/server.key   # server identity
evelin-keygen --out ~/.evelin/id             # client identity
```

Both commands print the 32-byte fingerprint. Save them — they're
the addresses of your two endpoints.

## 2. Authorize the client

On the server box, create `/etc/evelin/authorized_keys`:

```
# evelin-authorized-keys v1
4bd0065a863efbe65143778d25acaad9e39e85eb6293c8a18237e70508c0e599  alice@workstation
```

The first line must be the literal `# evelin-authorized-keys v1`
header. Subsequent lines are one peer per line, in the format
`<64-hex fingerprint>  <comment>`. Mode must be `0600`.

## 3. Server config

Minimal `/etc/evelin/server.toml`:

```toml
bind            = "0.0.0.0:22000"
identity_key    = "/etc/evelin/server.key"
authorized_keys = "/etc/evelin/authorized_keys"
log_format      = "json"
log_level       = "info"

[exec]
allow = ["/usr/bin/uptime"]
```

See [`evelin.conf` reference](./config.md) for every directive.

## 4. Run

```bash
evelin-server -c /etc/evelin/server.toml &
```

## 5. Connect

```bash
evelin-client \
  --addr server.example.com:22000 \
  --identity ~/.evelin/id \
  --pin <server-fingerprint-hex> \
  exec /usr/bin/uptime
```

You'll see the server's uptime, signed end-to-end with ML-DSA-87
over a session keyed by ML-KEM-1024. **Quantum-secured!**

## 6. Filecopy (with progress)

```bash
evelin-client --addr server:22000 --identity ~/.evelin/id \
  --pin <fp> cp ./local.bin server:/srv/dist/local.bin
```

You'll see:

```text
./local.bin → server:/srv/dist/local.bin
  [████████████████████░░░░░░░░░░] 4.83 GiB/12.0 GiB · 118.6 MiB/s · ETA 1m 02s
```

When it finishes:

```text
✓ ./local.bin → server:/srv/dist/local.bin
  4.83 GiB transferred in 41.7s · avg 118.6 MiB/s · BLAKE3 verified · Quantum-secured!
```
