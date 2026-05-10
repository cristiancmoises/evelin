.. SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

evelin Python SDK
=================

Welcome to the evelin Python SDK reference. This documents the
public Python API for the post-quantum secure-transport protocol
implemented in Rust under the same project.

This SDK is a thin async wrapper around ``libevelin`` (the C ABI
shipped with the v1.4+ binary release). It does not re-implement
the cryptographic core in Python; it embeds a ctypes binding to
the audited Rust library and exposes a Pythonic interface.

.. toctree::
   :maxdepth: 2
   :caption: Contents

   api
   examples
   wire-compat


Installation
------------

.. code-block:: shell

   pip install evelin

The wheel embeds a copy of ``libevelin.so`` (or ``.dylib`` /
``.dll``) for the host platform, so no separate native install is
required.

Quick start
-----------

.. code-block:: python

   import asyncio
   import evelin

   async def main():
       async with evelin.connect("tcp://server.example:4022") as conn:
           await conn.authenticate(identity="~/.evelin/id_mldsa")
           async with conn.open_session() as session:
               result = await session.exec("uname -a")
               print(result.stdout.decode())

   asyncio.run(main())

Versioning
----------

The Python SDK version tracks the protocol version. SDK ``1.6.x``
speaks v1.6 wire by default, with v1.5 / v1.4 fallbacks; talking
to a v1.4 server is fully transparent.

Indices
-------

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
