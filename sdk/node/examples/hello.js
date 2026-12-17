#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// hello.js — Node SDK hello-evelin example.

const evelin = require('../index.js');

// Pins must be verified independently; use the SDK fingerprint-list format.
if (process.argv.length < 4) {
  process.stderr.write('usage: hello.js <identity_path> <pin_list_path> [host] [port]\n');
  process.exit(2);
}
const [identity, knownHosts, host = '127.0.0.1', port = '22000'] = process.argv.slice(2);

console.log(`hello-evelin (Node SDK), libevelin ${evelin.libevelinVersion()} ABI v${evelin.ABI_VERSION.major}.${evelin.ABI_VERSION.minor}`);

const client = new evelin.Client(identity, { knownHosts });
try {
  const session = client.connect(host, parseInt(port, 10));
  try {
    process.stderr.write(`peer fingerprint: ${session.peerFingerprint().toString('hex')}\n`);
    const { stdout, exitCode } = session.run('echo Quantum-secured!');
    process.stdout.write(stdout);
    console.log(`[exit=${exitCode}, ${stdout.length} bytes]`);
    process.exit(exitCode === 0 ? 0 : exitCode);
  } finally {
    session.close();
  }
} catch (e) {
  if (e instanceof evelin.EvelinError) {
    process.stderr.write(`hello-evelin: ${e.message}\n`);
    process.exit(1);
  }
  throw e;
} finally {
  client.close();
}
