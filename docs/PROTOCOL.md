<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Evelin protocol specification

This document specifies the on-wire protocol of Evelin
sufficiently for an independent implementation to interoperate.
It covers framing, the handshake, the record layer, the
channel mux, every channel type, and the rekey state machine.

All multi-byte integers are **big-endian** unless noted.

## 1. Versioning and identifiers

- Wire-protocol version: `0x01` (carried in `HelloClient`).
- Implementation identifier: `evelin-<semver>` ASCII string,
  carried in the handshake transcript but not in the wire
  framing itself.
- This document corresponds to wire-protocol version `0x01`
  as shipped in evelin-v0.2.0.

## 2. Transport framing

Evelin runs over an ordered, reliable byte stream — typically
TCP, but anything implementing `AsyncRead + AsyncWrite` works
(see `evelin_channel::ChannelStream` for nesting Evelin inside
a single channel of an existing Evelin tunnel — used by
ProxyJump).

After the handshake completes, every record on the wire has
the layout:

```text
  u32  ciphertext_len   (BE; max 16384)
  u8[] ciphertext       (= AEAD-sealed plaintext + 16-byte tag)
```

The receiver MUST refuse `ciphertext_len == 0` and
`ciphertext_len > MAX_FRAME_LEN = 16384` without invoking the
AEAD. The receiver MUST refuse `ciphertext_len < 16` (no room
for the AEAD tag).

## 3. Handshake (3 messages, fixed sizes)

### 3.1 Wire layout

```text
  HelloClient    (client → server, fixed bytes)
  HelloServer    (server → client, fixed bytes)
  Finish         (client → server, fixed bytes)
```

The exact byte sizes are exported as
`HELLO_CLIENT_LEN`, `HELLO_SERVER_LEN`, `FINISH_LEN` from
`evelin_handshake`. They are derived from ML-KEM-1024 and
ML-DSA-87 fixed sizes.

### 3.2 HelloClient

```text
  u8         wire_version          (must be 0x01)
  u8[3]      reserved              (zeros; receiver MUST refuse non-zero)
  [u8; 32]   client_random
  [u8; ML_KEM_1024_PK_LEN]   client_kem_pk
  [u8; ML_DSA_87_PK_LEN]     client_sig_pk
```

The client generates an ephemeral ML-KEM-1024 keypair for this
connection. `client_sig_pk` is the client's long-term identity
public key.

### 3.3 HelloServer

The server, on receiving HelloClient, looks up
`client_sig_pk`'s SHA-256 fingerprint in `authorized_keys`.
If absent, the server SHOULD complete the handshake to a
correctly-formatted state machine (avoiding side-channel hints
about which step failed) and then close the connection
without spawning any session.

```text
  u8         wire_version          (echoed)
  u8[3]      reserved              (zeros)
  [u8; 32]   server_random
  [u8; ML_KEM_1024_CT_LEN]   server_kem_ct      (encaps to client_kem_pk)
  [u8; ML_DSA_87_PK_LEN]     server_sig_pk      (server's identity)
  [u8; ML_DSA_87_SIG_LEN]    server_sig         (signs transcript so far)
```

Where `transcript so far` is, in this exact order:

```text
  HelloClient.bytes   ||
  wire_version        ||
  reserved[3]         ||
  server_random       ||
  server_kem_ct       ||
  server_sig_pk
```

i.e. everything the server has put on the wire and is *about*
to put on the wire, except the signature itself. The hash
function for transcript binding is implicit in ML-DSA-87
(`sign(message=...)`).

### 3.4 Finish

```text
  [u8; ML_DSA_87_SIG_LEN]    client_sig         (signs full transcript)
```

`full transcript` = `HelloClient.bytes || HelloServer.bytes`
including `server_sig`.

### 3.5 Key derivation

After both sides have:

```text
  shared_secret    = ML_KEM_1024.decap(client_kem_sk, server_kem_ct)
  transcript_hash  = SHA-512(HelloClient.bytes || HelloServer.bytes || Finish.bytes)
```

each derives the AEAD keys via:

```text
  PRK = HKDF-Extract(salt = transcript_hash, ikm = shared_secret)
  client_to_server_key = HKDF-Expand(PRK, info = b"evelin v1 c2s key", L = 32)
  server_to_client_key = HKDF-Expand(PRK, info = b"evelin v1 s2c key", L = 32)
```

The shared secret and the client KEM secret are zeroized
immediately after derivation (`Drop` impls).

## 4. Record layer (post-handshake)

### 4.1 AEAD nonce construction

Each direction has a 64-bit sequence counter, starting at 0
and incremented after each successful `seal`/`open`. The
12-byte ChaCha20-Poly1305 nonce is:

```text
  byte 0:    direction_tag    (0x01 = c2s, 0x02 = s2c)
  bytes 1-3: 0x00 reserved
  bytes 4-11: counter         (BE u64)
```

The direction tag is part of the nonce, not the AAD —
together with the per-direction key it provides cross-direction
binding. AAD is empty.

### 4.2 Per-record framing

```text
  u32  ciphertext_len   (BE; ≤ 16384)
  u8[] ciphertext       (AEAD ciphertext including 16-byte tag)
```

`MAX_FRAME_LEN = 16384` — at this size a single record carries
up to ~16,368 bytes of plaintext.

### 4.3 Failure handling

Any AEAD verify failure MUST cause the receiver to drop the
entire connection. There is no error recovery; the protocol
contract is "loud failure beats silent desync."

### 4.4 Sequence exhaustion

If the counter would overflow `u64::MAX`, the connection MUST
be closed cleanly *before* the wraparound. At 1 record/μs
this is ~580,000 years.

### 4.5 Forward-secret ratcheting

Both sides count plaintext bytes received/sent in their
direction. When `bytes_since_ratchet >= ratchet_threshold`
(default `1 << 30` = 1 GiB), both sides ratchet:

```text
  new_key = HKDF-SHA256(
    salt = b"evelin-ratchet-v1",
    ikm  = current_key,
    info = direction_tag || counter (BE u64)
  )
```

The cipher is reinstantiated with `new_key`, the old key bytes
are zeroized, and the counter is reset to 0.

Both sides ratchet at the *same* logical record boundary
(they each count bytes the same way). Threshold mismatch
between client and server causes the next decrypt to fail with
`CryptoVerify` — silent desync is impossible.

A full ML-KEM rekey (PFS-on-rekey rather than just
PFS-forward-from-each-ratchet) is **not yet specified** for
wire-protocol v0.1. It will be added in a future version with
a new `rekey-init` global request.

## 5. Channel mux (post-handshake)

### 5.1 Message types

All channel messages are carried as the *plaintext* inside one
record. The first byte identifies the message type.

| Type | Byte | Direction | Description |
|---|---|---|---|
| `OPEN`     | 0x01 | both | open a channel of a given type |
| `OPEN_OK`  | 0x02 | both | accept an OPEN |
| `OPEN_FAIL`| 0x03 | both | reject an OPEN with reason |
| `DATA`     | 0x04 | both | data on a channel |
| `EOF`      | 0x05 | both | sender will send no more DATA |
| `CLOSE`    | 0x06 | both | tear down channel; both sides ack |
| `REQUEST`  | 0x07 | both | named request on a channel |
| `REPLY_OK` | 0x08 | both | reply Success to a `want_reply` REQUEST |
| `REPLY_FAIL`| 0x09 | both | reply Failure to a `want_reply` REQUEST |

### 5.2 Per-message wire layout

For every message, after the initial type byte:

#### `OPEN` (0x01)

```text
  u8   type = 0x01
  u32  sender_id              (this side's local channel id)
  u32  channel_type_len
  u8[] channel_type           (UTF-8; e.g. "session", "direct-tcpip")
  u32  params_len
  u8[] params                 (per-channel-type opaque)
```

#### `OPEN_OK` (0x02)

```text
  u8   type = 0x02
  u32  recipient_id           (echoes the OPEN's sender_id)
  u32  sender_id              (this side's local channel id for the channel)
  u32  reply_params_len
  u8[] reply_params           (per-channel-type)
```

#### `OPEN_FAIL` (0x03)

```text
  u8   type = 0x03
  u32  recipient_id           (echoes OPEN's sender_id)
  u8   reason_code
  u32  reason_msg_len
  u8[] reason_msg             (UTF-8)
```

Reason codes (advisory; receivers MUST NOT trust them for
control flow):

| Code | Meaning |
|---|---|
| 1 | administratively prohibited |
| 2 | resumable failure (used by filecopy resume in v0.3+) |
| 3 | unknown channel type |
| 7 | malformed params |

#### `DATA` (0x04)

```text
  u8   type = 0x04
  u32  recipient_id
  u32  data_len               (≤ 14 KiB to leave room for headers)
  u8[] data
```

#### `EOF` (0x05) / `CLOSE` (0x06)

```text
  u8   type = (0x05 | 0x06)
  u32  recipient_id
```

#### `REQUEST` (0x07)

```text
  u8   type = 0x07
  u32  recipient_id
  u8   want_reply             (0 or 1)
  u32  request_type_len
  u8[] request_type           (UTF-8; e.g. "exec", "pty-req")
  u32  params_len
  u8[] params                 (per-request-type)
```

#### `REPLY_OK` (0x08) / `REPLY_FAIL` (0x09)

```text
  u8   type = (0x08 | 0x09)
  u32  recipient_id           (channel id; replies are FIFO-paired
                               with want_reply REQUEST messages on
                               the same channel)
```

### 5.3 Channel id allocation

Each side allocates ids from its own monotonic 32-bit space.
Ids are not globally unique — `(sender_id, recipient_id)` is
the channel pair. Ids are released after `CLOSE` is acked by
both sides.

### 5.4 Flow control

The mux DOES NOT implement explicit window-update messages in
v0.1. Backpressure is provided implicitly by Tokio's mpsc
channel between the demux and the per-channel data receivers
(default capacity 32 chunks per channel). A peer that floods
DATA on a channel with a slow consumer is back-pressured at
the TCP layer once the per-channel mpsc fills up.

This is a deliberate v0.1 simplification. A v0.3+ wire bump
will likely add explicit windows for fairness across channels.

## 6. Channel types

### 6.1 `session`

Used for `exec`, `shell`, and agent-forwarding requests.

- OPEN params: empty.
- Inbound REQUEST types:
  - `exec` — params = `ExecRequest` (see §6.1.1).
  - `pty-req` — params = `PtyRequest` (see §6.1.2).
  - `shell` — params empty.
  - `window-change` — params = `WindowChange` (see §6.1.3).
  - `forward-agent@evelin.securityops.co` — params empty.
- Outbound REQUEST types (server → client):
  - `exit-status` — params = `ExitStatus` (see §6.1.4).

#### 6.1.1 `ExecRequest` params

```text
  u32  command_len
  u8[] command                (UTF-8 shell command)
```

#### 6.1.2 `PtyRequest` params

```text
  u32  term_len
  u8[] term                   (e.g. "xterm-256color")
  u16  cols
  u16  rows
  u16  pixel_w
  u16  pixel_h
```

#### 6.1.3 `WindowChange` params

```text
  u16  cols
  u16  rows
  u16  pixel_w
  u16  pixel_h
```

#### 6.1.4 `ExitStatus` params

```text
  i32  exit_code
```

### 6.2 `direct-tcpip`

Used for `-L` (local forward) and as the carrier of the inner
hop in `-J` (ProxyJump).

OPEN params:

```text
  u32  dst_host_len
  u8[] dst_host
  u16  dst_port
  u32  orig_host_len
  u8[] orig_host
  u16  orig_port
```

Server connects to `dst_host:dst_port` and bridges bytes
both ways. `orig_*` is the client-side origin information
(advisory).

### 6.3 `forwarded-tcpip`

Server-initiated channel for `-R` (reverse forward). When the
server's bound listener accepts a connection, it opens this
channel back to the client.

Same params as `direct-tcpip`.

### 6.4 `reverse-forward@evelin.securityops.co`

Control channel: client opens to ask the server to bind a
remote port.

OPEN params:

```text
  u32  bind_host_len
  u8[] bind_host
  u16  bind_port
```

The server applies its `[reverse_forward] allow` policy. On
accept, the channel stays open as the "lifetime token" — when
the client closes it, the server unbinds the port.

### 6.5 `auth-agent@evelin.securityops.co`

Server-initiated channel for agent forwarding. Each open
represents one new connection a server-side process made to
the per-session `EVELIN_AUTH_SOCK` Unix socket. The client
routes each to its local agent via
`handle_inbound_agent_channel_client`.

OPEN params: empty.

### 6.6 `filecopy@evelin.securityops.co`

OPEN params (versioned; current wire-protocol v0.1):

```text
  u8   op                     (0x00 = Upload, 0x01 = Download, 0x02 = UploadResume)
  u32  path_len
  u8[] path                   (UTF-8 absolute path)
  u64  size                   (announced total file size for upload, 0 for download)
  u32  mode                   (POSIX file mode; ANDed with 0o777 by server)
  ── following bytes only when op == 0x02 (UploadResume) ──
  u64  resume_offset
  [u8; 32]  resume_prefix_sha (SHA-256 of source file's first resume_offset bytes)
```

Channel-Request types on filecopy:

- `sha256` — params = `[u8; 32]` digest of full file. Sent by
  client after streaming all bytes; server compares to its
  computed digest constant-time, replies `REPLY_OK` (commits
  via `rename(2)`) or `REPLY_FAIL` (deletes `.partial`).

### 6.7 `socks5-direct@evelin.securityops.co`

In v0.2 the SOCKS5 listener runs entirely client-side; each
SOCKS CONNECT becomes a `direct-tcpip` channel open. There
is no separate channel type. This section is reserved for a
future single-channel SOCKS5 carrier.

## 7. Configuration grammar (server side)

`server.toml` accepts these top-level sections. Unknown keys
are rejected (`#[serde(deny_unknown_fields)]`):

```toml
bind = "0.0.0.0:2200"           # required
identity_key = "/etc/evelin/identity.key"
authorized_keys = "/etc/evelin/authorized_keys"

[limits]
max_connections = 100

[exec]
allow = ["uname -a", "uptime"]  # exact-match command allow-list

[forward]
allow = ["internal-db:5432"]    # host:port allow-list for -L
wildcards = false

[reverse_forward]
allow = ["127.0.0.1:8080"]     # host:port allow-list for -R

[filecopy]
roots = ["/srv/uploads"]
allow_upload = true
allow_download = true

[agent_forward]
enable = false

[shell]
enable = false                  # requires --features pty-shell
command = "/bin/sh"
args = []

[logging]
format = "json"                 # or "text"
level = "info"
```

`client.toml`:

```toml
server_addr = "vps.example.com:2200"
identity_key = "~/.config/evelin/id"
server_fingerprint = ""         # 64-hex; if empty, falls back to known_hosts
known_hosts = "~/.config/evelin/known_hosts"  # optional override
log_format = "json"
log_level = "info"
```

## 8. `known_hosts` file format

Each non-comment line:

```text
<host:port>  evelin-pk  <64-hex-fingerprint>  [optional comment]
```

Lines starting with `#` are comments. The header MUST be
exactly:

```text
# evelin-known-hosts v1
```

A file without this header is treated as malformed — refuse
to load. Absence of the file is OK (treated as empty).

## 9. `authorized_keys` file format

Each non-comment line:

```text
<64-hex-fingerprint>  [optional comment]
```

The fingerprint is the SHA-256 of the canonical 32-byte ML-DSA
public-key encoding (which matches `SigPublicKey::fingerprint()`
in the API).

## 10. Wire-protocol invariants for an interoperable implementation

- All multi-byte ints are big-endian.
- Strings are UTF-8 unless noted.
- After the handshake, **every** byte on the wire is a record;
  there are no out-of-band messages.
- `MAX_FRAME_LEN = 16384` is hard-coded.
- The AEAD nonce direction byte distinguishes c2s (0x01) from
  s2c (0x02); a sender MUST use only its outbound direction.
- The HKDF info strings `"evelin v1 c2s key"`, `"evelin v1 s2c key"`,
  and the ratchet salt `b"evelin-ratchet-v1"` are part of the
  wire protocol — changing them is a breaking change.
- The implementation identifier in handshake transcripts is
  informational; receivers MUST NOT branch on it.

## 11. Out-of-scope from this document

- TLS-style 0-RTT replay protection (Evelin does not have 0-RTT).
- HTTP/2-style stream priorities (mux has no priority).
- Channel multiplexing fairness (see §5.4).
- Side-channel resistance of the cryptographic libraries.
- Implementations on platforms without 64-bit atomics
  (Evelin requires them for the sequence counter).
