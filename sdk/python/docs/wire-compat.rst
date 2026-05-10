.. SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

Wire compatibility
==================

The Python SDK's protocol-version policy mirrors the Rust core:

================  ===========  =====================================
SDK version       Wire default Notes
================  ===========  =====================================
``1.6.x``         v1.6         BIG_FRAME, PIPELINE, resumption auto
``1.5.x``         v1.5         Resumption available, BIG_FRAME inert
``1.4.x``         v1.4         Cold handshakes only
================  ===========  =====================================

A v1.6 SDK speaks v1.4 server out of the box: the extension byte
is simply absent on the v1.4 wire and both sides take the cold
path. No configuration needed.

The v1.6 SDK additionally exposes flags to disable specific
extensions for testing:

.. code-block:: python

   conn = await evelin.connect(
       "tcp://server:4022",
       extensions=evelin.Extensions(resume=False, big_frame=True, pipeline=False),
   )

The default is ``Extensions(resume=True, big_frame=True, pipeline=True)``
when the server supports them; an unsupported extension is silently
skipped.

Forward compatibility
---------------------

The SDK gracefully handles v1.7+ extension bits it doesn't know:
they're masked to zero during agreement, so a v1.7 server still
gives the v1.6 SDK a complete v1.6-feature handshake.
