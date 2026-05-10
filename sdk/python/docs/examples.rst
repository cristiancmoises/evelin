.. SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

Examples
========

The ``sdk/python/examples/`` directory of the source tree has
runnable scripts demonstrating common patterns.

Connecting and running a command
--------------------------------

.. code-block:: python

   import asyncio
   import evelin

   async def main():
       async with evelin.connect(
           "tcp://server.example:4022",
           known_hosts="~/.evelin/known_hosts",
       ) as conn:
           await conn.authenticate(identity="~/.evelin/id_mldsa")
           async with conn.open_session() as s:
               result = await s.exec("ls -la /tmp")
               print(result.stdout.decode())
               print("exit:", result.exit_code)

   asyncio.run(main())

Copying a file
--------------

.. code-block:: python

   import asyncio
   from pathlib import Path
   import evelin

   async def main():
       async with evelin.connect("tcp://server.example:4022") as conn:
           await conn.authenticate(identity="~/.evelin/id_mldsa")
           await conn.copy_file(
               source=Path("./local-data.tar"),
               dest="/var/staging/local-data.tar",
               progress=lambda done, total: print(f"{done}/{total}"),
           )

   asyncio.run(main())

Forwarding a port
-----------------

.. code-block:: python

   import asyncio
   import evelin

   async def main():
       async with evelin.connect("tcp://server.example:4022") as conn:
           await conn.authenticate(identity="~/.evelin/id_mldsa")
           # Forward localhost:18080 to remote 127.0.0.1:8080
           async with conn.local_forward("127.0.0.1:18080", "127.0.0.1:8080"):
               # Forwarder runs until the context exits.
               await asyncio.sleep(60)

   asyncio.run(main())

Using session resumption
------------------------

Resumption is automatic in v1.6 when both peers support it. The
first connection performs a full handshake; the SDK persists a
ticket under ``~/.evelin/tickets/<server-fp>.bin``. Subsequent
connections present the ticket and skip ML-KEM if the server
accepts it.

.. code-block:: python

   import asyncio
   import evelin

   async def main():
       # First connect: cold handshake, ticket issued.
       async with evelin.connect("tcp://server.example:4022") as conn:
           await conn.authenticate(identity="~/.evelin/id_mldsa")
           # Ticket sealed and stored automatically.

       # Subsequent connects use the ticket transparently.
       async with evelin.connect("tcp://server.example:4022") as conn:
           await conn.authenticate(identity="~/.evelin/id_mldsa")
           assert conn.resumed, "expected to resume from ticket"

   asyncio.run(main())
