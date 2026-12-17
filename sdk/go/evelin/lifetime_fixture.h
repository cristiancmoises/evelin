/* SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial */
/* Test-only C ABI lifetime observer. No sockets, identities, or protocol I/O. */
#ifndef EVELIN_LIFETIME_FIXTURE_H
#define EVELIN_LIFETIME_FIXTURE_H
#include <evelin.h>

typedef struct {
    int run_calls;
    int active_runs;
    int cancel_calls;
    int active_cancels;
    int free_calls;
    int overlapping_frees;
    int invalid_calls;
} lifetime_snapshot;

evln_session_t *lifetime_new_session(void);
int lifetime_wait_entered(int cancellation, int timeout_ms);
lifetime_snapshot lifetime_observe(void);
void lifetime_release_cancel(void);
void lifetime_unblock_all(void);
int lifetime_dispose(void);
#endif
