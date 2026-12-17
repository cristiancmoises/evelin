# Quick start

[Português brasileiro](pt-br/quickstart.md)

This example uses a loopback server and an existing client installation. Keep
existing identities and pins during upgrades. For a new installation, generate a
separate identity on each endpoint with `evelin-keygen`. Keep each private key
with its owner and verify the public fingerprints through a trusted channel.
The [installation guides](./intro.md#published-documentation) cover key generation,
passphrase protection, file ownership and service startup in both languages.

## Authorize the operation

Configure the server to listen on `127.0.0.1:2200` for this example. Its
`authorized_keys` file starts with `# evelin-authorized-keys v1` and contains
the verified client fingerprint on a separate line. Protect the file with mode
`0600`. The example command also needs an entry in the server configuration:

```toml
[exec]
allow = ["uptime"]
```

Configure the client in `~/.config/evelin/client.toml`. Replace the example
identity path and the placeholder with the absolute path to your own identity
and the verified 64-character hexadecimal server fingerprint.

```toml
server_addr = "127.0.0.1:2200"
identity_key = "/home/alice/.config/evelin/id.evelin"
server_fingerprint = "<verified server fingerprint>"
```

## Run a command

With the configured server running, check the command output and exit status:

```sh
evelin-client --config ~/.config/evelin/client.toml exec uptime
```

Normal output belongs to the remote command. Use `-v` for connection diagnostics
on stderr. In the 4.5.0 development client, sending `Finish` and receiving the
first authenticated server record are reported separately.

## Copy a file

If the server permits downloads from the chosen file-copy root, specify an
absolute remote path and a local destination:

```sh
evelin-client --config ~/.config/evelin/client.toml cp remote:/srv/data/report.pdf ./report.pdf
```
