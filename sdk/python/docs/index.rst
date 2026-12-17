.. SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

evelin Python SDK
=================

Welcome to the evelin Python SDK reference. This documents the
public Python API for the post-quantum secure-transport protocol
implemented in Rust under the same project.

This SDK is a synchronous ``ctypes`` wrapper around the ``libevelin`` C ABI.
It loads the native library separately; it does not re-implement the
cryptographic core in Python. The native Rust SDK is a separate implementation.

.. toctree::
   :maxdepth: 2
   :caption: Contents

   api
   examples
   wire-compat


Installation
------------

.. code-block:: shell

   export EVELIN_LIB=/absolute/path/libevelin.so
   export PYTHONPATH=/absolute/path/evelin/sdk/python

Build or install ``libevelin`` for the host platform before using the
wrapper; use ``.dylib`` or ``.dll`` where appropriate. The source package does
not bundle the native library. Importing ``evelin`` does not load native code.
The first native SDK call loads the library, checks its C ABI major version and
binds its functions before making the handle available to other callers. You
can set ``EVELIN_LIB`` after import and before that first call. An unsuccessful
load can be retried after correcting the path. Once loaded successfully, the
process keeps the same library; restart it when changing native versions.

Quick start
-----------

.. code-block:: python

   import evelin

   with evelin.Client(
       identity="/absolute/path/client.key",
       known_hosts="/absolute/path/server-pins",
   ) as client:
       with client.connect("server.example", 22000, timeout_ms=10000) as session:
           stdout, exit_code = session.run("uname -a", capacity=1048576)
           print(stdout.decode(), end="")
           print("exit:", exit_code)

Before running this example, authorize the client's identity on the server and
verify the server fingerprint through an independent trusted channel. The
``known_hosts`` argument is required for a successful connection. Its UTF-8
file contains one 64-hex fingerprint per non-comment line, with optional ``#``
comments and blank lines. It is not the CLI's address-to-fingerprint file.
Empty or malformed pin lists are rejected; missing pins fail before dialing.
There is no automatic first-use trust. Paths passed to the wrapper are literal:
expand ``~`` yourself, for example with ``Path(...).expanduser()``.

Versioning
----------

Package metadata, the wrapper's version constant, the C ABI version and
``libevelin_version()`` are distinct identifiers. Protocol compatibility comes
from the loaded native library and requires testing the actual client/server
versions. The Python wrapper does not expose protocol negotiation controls,
resumption tickets, file copy or forwarding APIs.

Indices
-------

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
