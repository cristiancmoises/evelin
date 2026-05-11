# Installing Evelin client on Termux (Android)

## Important caveats

This package ships **client tooling only** (`ev`, `evelin-client`,
`evelin-keygen`, `evelin-keyscan`, `evelin-multisig-verify`). The
server makes no sense on a phone and isn't included. Run a server
on a Linux VPS or workstation; use Termux to connect to it.

The binaries are built for **aarch64 Android (statically linked
with musl)**. They should work on any modern (Android 7+) ARM64
phone or tablet via Termux. They will NOT work on:
- 32-bit Android (use `evelin-v2.5.0-source.tar.gz` and build from
  source with `--target armv7-linux-androideabi`)
- iOS (different kernel)
- Linux x86_64 (use the regular `.deb` or `.rpm` packages)

The musl-static binaries bypass Android's bionic libc entirely.
Most syscalls work; some advanced ones (Landlock, seccomp-bpf)
won't because Android's kernel may not expose them. The client
doesn't use Landlock or seccomp anyway, so this is fine.

## Install via .deb

```bash
# 1. Get the .deb onto your phone (any method works):
#    - Download via the browser
#    - Termux:Storage:Mount → use Files app
#    - termux-fs:// or rclone if you're set up
#    - Or curl/wget directly:
curl -L -o evelin-client.deb https://git.securityops.co/cristiancmoises/evelin/releases/download/v2.5/evelin-client_2.5.0-1_aarch64.deb

# 2. Install
dpkg -i evelin-client.deb

# 3. Verify
ev --version    # → evelin-client 2.5.0
evelin-client --version
```

## Install via tarball (no dpkg)

If `dpkg -i` errors out for any reason (architecture mismatch,
permissions), you can extract the standalone tarball:

```bash
# 1. Get the tarball
curl -L -o evelin.tgz https://git.securityops.co/cristiancmoises/evelin/releases/download/v2.5/evelin-v2.5.0-android-aarch64.tar.gz

# 2. Extract
mkdir -p ~/evelin
tar -xzf evelin.tgz -C ~/evelin --strip-components=1

# 3. Add to PATH
echo 'export PATH=$HOME/evelin/bin:$PATH' >> ~/.bashrc
source ~/.bashrc

# 4. Verify
ev --version
```

## First-time setup

```bash
# 1. Generate your client identity key
mkdir -p ~/.evelin
evelin-keygen --out ~/.evelin/identity.key
chmod 600 ~/.evelin/identity.key

# 2. Get your fingerprint to add to the server's authorized_keys
evelin-keygen --print-fingerprint --in ~/.evelin/identity.key
# Copy the printed 64-hex-char fingerprint and add it to
# /etc/evelin/authorized_keys on your server.

# 3. Create client config
cat > ~/.evelin/client.toml <<'EOF'
identity_key = "/data/data/com.termux/files/home/.evelin/identity.key"
known_hosts  = "/data/data/com.termux/files/home/.evelin/known_hosts"
server_addr  = "your-server.example.com:2200"
EOF

# 4. Add the server's fingerprint to known_hosts
evelin-keyscan your-server.example.com:2200 >> ~/.evelin/known_hosts
# Verify the fingerprint matches what your server admin gave you.
```

## Use it

```bash
# Open an interactive shell on the server
ev shell

# Copy a file from your phone to the server
ev cp ~/storage/downloads/photo.jpg remote:/srv/uploads/photo.jpg

# Download from the server
ev cp remote:/tmp/log.txt ~/log.txt
```

## Known limitations on Termux

- **No Landlock**: client doesn't use it; server is on Linux anyway.
- **No tty resize support across Android Display rotations**: the
  PTY size detection works at session start but doesn't auto-update
  if you rotate the device mid-session. Run `stty rows X cols Y`
  manually after rotation if you need a precise size.
- **Battery saver may kill long-running `ev shell` sessions**:
  Android's aggressive task-killing on some OEMs (Xiaomi, Huawei,
  OnePlus) terminates Termux when the screen is off. Disable
  battery optimization for Termux in Android settings.
- **File transfer paths**: when copying TO the phone, target
  `/data/data/com.termux/files/home/...` for paths the user can
  access. The default Termux home is the Android private data dir;
  external storage requires `termux-setup-storage` first.

## Troubleshooting

**"cannot execute binary file: Exec format error"** on `ev --version`:
- Your device is not aarch64. Check with `uname -m` (should print
  `aarch64`). 32-bit ARM (`armv7l`) needs a different build.

**"connection refused" to your server**:
- Server's bind address may be `127.0.0.1:2200` instead of
  `0.0.0.0:2200`. Edit `/etc/evelin/server.toml` on the server.

**"unauthorized key" handshake error**:
- Your client fingerprint isn't in the server's
  `/etc/evelin/authorized_keys`. Re-add it and `systemctl restart
  evelin-server`.
