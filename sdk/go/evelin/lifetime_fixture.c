//go:build evelin_lifetime_test

/* SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial */
/*
 * TEST ONLY: executable-local replacements for exactly three C ABI functions.
 * The real header supplies signatures, and the real Guix library supplies other
 * symbols. This fixture does not model authentication or the Rust task runtime.
 * It models the documented caller lifetime contract and the observed ordering:
 * Cancel makes Run return, then still has native work before Cancel returns.
 *
 * evln_session_free records a destruction request; physical free is delayed
 * until test teardown. This detects ownership violations without triggering UB.
 */
#include "lifetime_fixture.h"
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

struct evln_session { unsigned marker; };
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static evln_session_t *session;
static lifetime_snapshot observed;
static int cancelled;
static int release_cancel;
static int release_run;
static int destruction_requested;

evln_session_t *lifetime_new_session(void) {
    pthread_mutex_lock(&gate);
    if (session != NULL) {
        pthread_mutex_unlock(&gate);
        return NULL;
    }
    session = calloc(1, sizeof(*session));
    observed = (lifetime_snapshot){0};
    cancelled = release_cancel = release_run = destruction_requested = 0;
    evln_session_t *result = session;
    pthread_mutex_unlock(&gate);
    return result;
}

int lifetime_wait_entered(int cancellation, int timeout_ms) {
    struct timespec deadline;
    if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) return errno;
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&gate);
    int status = 0;
    while ((cancellation ? observed.cancel_calls : observed.run_calls) == 0) {
        status = pthread_cond_timedwait(&changed, &gate, &deadline);
        if (status != 0) break;
    }
    pthread_mutex_unlock(&gate);
    return status;
}

lifetime_snapshot lifetime_observe(void) {
    pthread_mutex_lock(&gate);
    lifetime_snapshot result = observed;
    pthread_mutex_unlock(&gate);
    return result;
}

void lifetime_release_cancel(void) {
    pthread_mutex_lock(&gate);
    release_cancel = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&gate);
}

void lifetime_unblock_all(void) {
    pthread_mutex_lock(&gate);
    release_cancel = release_run = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&gate);
}

int lifetime_dispose(void) {
    pthread_mutex_lock(&gate);
    int busy = observed.active_runs || observed.active_cancels;
    if (!busy) {
        free(session);
        session = NULL;
    }
    pthread_mutex_unlock(&gate);
    return busy;
}

evln_status_t evln_session_run(evln_session_t *s, const char *cmd,
                             uint8_t *buf, size_t cap, size_t *written,
                             int32_t *exit_code) {
    if (!cmd || !buf || cap == 0 || !written || !exit_code) return EVLN_E_INVAL;
    pthread_mutex_lock(&gate);
    if (!s || s != session || destruction_requested) {
        observed.invalid_calls++;
        pthread_mutex_unlock(&gate);
        return EVLN_E_INVAL;
    }
    observed.run_calls++;
    observed.active_runs++;
    pthread_cond_broadcast(&changed);
    while (!cancelled && !release_run) pthread_cond_wait(&changed, &gate);
    int was_cancelled = cancelled;
    observed.active_runs--;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&gate);
    return was_cancelled ? EVLN_E_CANCELLED : EVLN_E_IO;
}

void evln_cancel(evln_session_t *s) {
    pthread_mutex_lock(&gate);
    if (!s || s != session || destruction_requested) {
        observed.invalid_calls++;
        pthread_mutex_unlock(&gate);
        return;
    }
    observed.cancel_calls++;
    observed.active_cancels++;
    cancelled = 1;
    pthread_cond_broadcast(&changed);
    while (!release_cancel) pthread_cond_wait(&changed, &gate);
    observed.active_cancels--;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&gate);
}

void evln_session_free(evln_session_t *s) {
    pthread_mutex_lock(&gate);
    if (!s || s != session || destruction_requested) {
        observed.invalid_calls++;
        pthread_mutex_unlock(&gate);
        return;
    }
    observed.free_calls++;
    if (observed.active_runs || observed.active_cancels) observed.overlapping_frees++;
    destruction_requested = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&gate);
}
