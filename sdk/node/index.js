// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// @evelin/sdk — Node.js binding to libevelin via koffi.
//
// Usage:
//   const evelin = require('@evelin/sdk');
//   const client = new evelin.Client('/home/me/.evelin/id', {
//     knownHosts: '/home/me/.evelin/server-pins'
//   });
//   const session = client.connect('localhost', 22000);
//   const { stdout, exitCode } = session.run('echo Quantum-secured!');
//   process.stdout.write(stdout);
//   session.close();
//   client.close();
//
// The SDK is synchronous on top of libevelin's blocking C API. knownHosts
// is required for a successful connection: one independently verified
// 64-hex server fingerprint per non-comment UTF-8 line, not CLI entries.
// Blank lines and # comments are allowed; malformed/empty lists fail closed.
// connect's timeoutMs covers DNS, dialing and the entire handshake; 0 disables
// it. run drains output but discards bytes beyond its capture capacity without
// a truncation indicator. The connection deadline does not time out commands.

'use strict';
const koffi = require('koffi');
const path = require('path');

// --------------------------------------------------------------------
// Library loading
// --------------------------------------------------------------------

function findLib() {
  if (process.env.EVELIN_LIB) return process.env.EVELIN_LIB;
  const platform = process.platform;
  const names = platform === 'darwin'
    ? ['libevelin.dylib', 'libevelin.1.dylib']
    : platform === 'win32'
    ? ['evelin.dll']
    : ['libevelin.so', 'libevelin.so.1'];
  for (const n of names) {
    try { koffi.load(n); return n; } catch (e) {}
  }
  for (const prefix of ['/usr/local/lib', '/usr/lib', '/opt/evelin/lib']) {
    for (const n of names) {
      const full = path.join(prefix, n);
      try { koffi.load(full); return full; } catch (e) {}
    }
  }
  throw new Error(
    'libevelin not found. Set EVELIN_LIB to libevelin.so/.dylib/.dll, ' +
    'or install libevelin to a standard prefix.'
  );
}

const lib = koffi.load(findLib());

// --------------------------------------------------------------------
// FFI declarations — must mirror include/evelin.h v1.0
// --------------------------------------------------------------------

const evln_abi_version    = lib.func('uint32 evln_abi_version()');
const evln_version_string = lib.func('const char* evln_version_string()');
const evln_strerror       = lib.func('const char* evln_strerror(int32)');
const evln_init           = lib.func('int32 evln_init()');
const evln_shutdown       = lib.func('void evln_shutdown()');

const evln_client_new          = lib.func('int32 evln_client_new(_Out_ void** out)');
const evln_client_free         = lib.func('void evln_client_free(void* c)');
const evln_client_load_identity= lib.func('int32 evln_client_load_identity(void* c, const char* path)');
const evln_client_known_hosts  = lib.func('int32 evln_client_known_hosts(void* c, const char* path)');

const evln_connect = lib.func(
  'int32 evln_connect(void* c, const char* host, uint16 port, uint32 timeout_ms, _Out_ void** out)'
);
const evln_session_free = lib.func('void evln_session_free(void* s)');
const evln_cancel       = lib.func('void evln_cancel(void* s)');
const evln_session_peer_fingerprint = lib.func(
  'int32 evln_session_peer_fingerprint(void* s, _Out_ uint8* buf, size_t cap, _Out_ size_t* written)'
);
const evln_session_run = lib.func(
  'int32 evln_session_run(void* s, const char* cmd, ' +
  '_Out_ uint8* stdout_buf, size_t cap, _Out_ size_t* written, _Out_ int32* exit_code)'
);

// --------------------------------------------------------------------
// ABI guard
// --------------------------------------------------------------------

const ABI = evln_abi_version();
const ABI_MAJOR = (ABI >>> 16) & 0xFFFF;
const ABI_MINOR = ABI & 0xFFFF;
if (ABI_MAJOR !== 1) {
  throw new Error(`libevelin ABI mismatch: SDK built for v1.x, library reports v${ABI_MAJOR}.${ABI_MINOR}`);
}

let _initDone = false;
function ensureInit() {
  if (_initDone) return;
  const rc = evln_init();
  if (rc !== 0) throw new EvelinError(rc, 'evln_init');
  _initDone = true;
}

// --------------------------------------------------------------------
// Public API
// --------------------------------------------------------------------

class EvelinError extends Error {
  constructor(code, ctx) {
    const errstr = evln_strerror(code);
    super(`${ctx ? ctx + ': ' : ''}${errstr} (evln_status=${code})`);
    this.code = code;
    this.errstr = errstr;
    this.name = 'EvelinError';
  }
}

function check(rc, ctx) {
  if (rc !== 0) throw new EvelinError(rc, ctx);
}

function libevelinVersion() {
  return evln_version_string();
}

class Client {
  constructor(identityPath, opts = {}) {
    ensureInit();
    const out = [null];
    check(evln_client_new(out), 'client_new');
    this._handle = out[0];
    try {
      check(evln_client_load_identity(this._handle, identityPath), `load_identity(${identityPath})`);
      if (opts.knownHosts) {
        check(evln_client_known_hosts(this._handle, opts.knownHosts), `known_hosts(${opts.knownHosts})`);
      }
    } catch (e) {
      evln_client_free(this._handle);
      this._handle = null;
      throw e;
    }
  }

  connect(host, port, timeoutMs = 10000) {
    if (!this._handle) throw new Error('client closed');
    const out = [null];
    check(evln_connect(this._handle, host, port, timeoutMs, out), `connect(${host}:${port})`);
    return new Session(out[0]);
  }

  close() {
    if (this._handle) {
      evln_client_free(this._handle);
      this._handle = null;
    }
  }
}

class Session {
  constructor(handle) {
    this._handle = handle;
  }

  peerFingerprint() {
    const buf = new Uint8Array(32);
    const written = [0];
    check(evln_session_peer_fingerprint(this._handle, buf, 32, written), 'peer_fingerprint');
    return Buffer.from(buf.slice(0, written[0]));
  }

  run(cmd, opts = {}) {
    const cap = opts.capacity || (1 << 20);
    const buf = new Uint8Array(cap);
    const written = [0];
    const exitCode = [0];
    check(evln_session_run(this._handle, cmd, buf, cap, written, exitCode), `run(${cmd})`);
    const stdout = Buffer.from(buf.slice(0, written[0]));
    return { stdout, exitCode: exitCode[0] };
  }

  cancel() { if (this._handle) evln_cancel(this._handle); }

  close() {
    if (this._handle) {
      evln_session_free(this._handle);
      this._handle = null;
    }
  }
}

module.exports = {
  Client, Session, EvelinError,
  libevelinVersion,
  ABI_VERSION: { major: ABI_MAJOR, minor: ABI_MINOR },
  VERSION: '1.4.0',
};
