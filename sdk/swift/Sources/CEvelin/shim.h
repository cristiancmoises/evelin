/* SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial */
#ifndef EVELIN_SHIM_H
#define EVELIN_SHIM_H 1
/* CEvelin exposes the C API directly. Load independently verified server pins
 * with evln_client_known_hosts before evln_connect; see evelin.h for the strict
 * fingerprint-list format, deadline scope and bounded-output semantics. */
#include <evelin.h>
#endif
