.. SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

Wire compatibility
==================

The Python wrapper delegates connection establishment to ``libevelin``.
``evelin.__abi_version__`` describes the C ABI expected by the wrapper;
``evelin.libevelin_version()`` reports the loaded native library. Neither the
Python package version nor a successful ABI-major check proves compatibility
with a particular server version.

The wrapper exposes ``Client.connect(host, port, timeout_ms=10000)``. It does
not expose extension flags, protocol-version selection, session resumption
tickets or a separate authenticate call. Consult the native library's release
notes and the release's actual compatibility evidence for tested server
versions. Untested pairs remain unverified.

Trust configuration
-------------------

Configure ``Client(identity=..., known_hosts=...)`` with a verified server
fingerprint list before connecting. This C ABI format contains one 64-hex
fingerprint per non-comment line, not CLI address/fingerprint pairs. Empty or
malformed lists are rejected. Missing pins fail before dialing, and a peer
outside the allowed set fails authentication. There is no automatic first-use
trust or plaintext fallback.

The native Rust SDK has its own builder and parser; its behavior is documented
separately in ``sdk/rust/README.md`` and ``sdk/rust/README.pt-BR.md``.
