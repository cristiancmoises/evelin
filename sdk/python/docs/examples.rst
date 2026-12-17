.. SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

Examples
========

The ``sdk/python/examples/`` directory of the source tree has
runnable scripts demonstrating common patterns.

Connecting and running a command
--------------------------------

.. code-block:: python

   import evelin

   with evelin.Client(
       identity="/absolute/path/client.key",
       known_hosts="/absolute/path/server-pins",
   ) as client:
       with client.connect("server.example", 22000, timeout_ms=10000) as session:
           stdout, exit_code = session.run("ls -la /tmp", capacity=1048576)
           print(stdout.decode(), end="")
           print("exit:", exit_code)

Trust and deadlines
-------------------

The pin-list file must contain at least one independently verified server
fingerprint. Each non-comment line is exactly 64 hexadecimal digits; blank
lines and ``#`` comments, including inline comments, are allowed. A malformed
line invalidates the entire file, even if other lines are valid. File-loading
failures raise ``EvelinError``. A peer outside the configured list fails
authentication. Do not copy the CLI's address-to-fingerprint ``known_hosts``
file into this argument or learn pins from the connection being verified.

``timeout_ms`` bounds name resolution, dialing and the entire handshake.
Its default is 10000; zero disables that deadline. It does not limit remote
command execution. Calls are synchronous and block the calling thread.

Bounded output
--------------

``session.run(cmd, capacity=1048576)`` returns ``(stdout_bytes, exit_code)``.
It retains at most ``capacity`` bytes, discards excess output and continues
draining the channel until the exit status is collected. The ABI does not
return a truncation flag. An output length equal to the capacity can mean
either an exact fit or truncation; choose a suitable limit when complete
output is required. The Python wrapper does not expose the C channel-read API.

Runnable script
---------------

.. code-block:: shell

   python3 sdk/python/examples/hello.py /absolute/path/client.key \
     /absolute/path/server-pins 127.0.0.1 22000

The arguments are identity path, pin-list path, optional host and optional port.
The server must authorize the identity and permit the example command.

This wrapper has no async connection, file-copy, forwarding or resumption API.
Use the documented CLI when those implemented CLI operations are needed.
