// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#define _POSIX_C_SOURCE 200809L

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

static int client_handle;
static int session_handle;
static atomic_int run_entered;
static atomic_int session_freed;
static atomic_int free_overlapped_run;

uint32_t evln_abi_version(void) { return UINT32_C(0x00010000); }
const char *evln_version_string(void) {
    if (atomic_load_explicit(&free_overlapped_run, memory_order_acquire) != 0)
        return "free-overlap";
    if (atomic_load_explicit(&session_freed, memory_order_acquire) != 0)
        return "session-freed";
    if (atomic_load_explicit(&run_entered, memory_order_acquire) != 0)
        return "run-entered";
    return "fixture-ready";
}
int evln_init(void) { return 0; }

int evln_client_new(void **out_handle) {
    *out_handle = &client_handle;
    return 0;
}
void evln_client_free(void *client) { (void)client; }
int evln_client_load_identity(void *client, const char *path) {
    (void)client;
    (void)path;
    return 0;
}
int evln_client_known_hosts(void *client, const char *path) {
    (void)client;
    (void)path;
    return 0;
}
int evln_connect(void *client, const char *host, uint16_t port,
                 uint32_t timeout_ms, void **out_session) {
    (void)client;
    (void)host;
    (void)port;
    (void)timeout_ms;
    *out_session = &session_handle;
    return 0;
}

void evln_cancel(void *session) { (void)session; }
void evln_session_free(void *session) {
    (void)session;
    if (atomic_load_explicit(&run_entered, memory_order_acquire) != 0)
        atomic_store_explicit(&free_overlapped_run, 1, memory_order_release);
    atomic_store_explicit(&session_freed, 1, memory_order_release);
}
int evln_session_peer_fingerprint(void *session, uint8_t *buf, size_t cap,
                                  size_t *written) {
    (void)session;
    if (cap < 32)
        return 13;
    for (size_t i = 0; i < 32; ++i)
        buf[i] = (uint8_t)i;
    *written = 32;
    return 0;
}
int evln_session_run(void *session, const char *command, uint8_t *stdout_buf,
                     size_t cap, size_t *written, int *exit_code) {
    (void)session;
    (void)stdout_buf;
    (void)cap;
    atomic_store_explicit(&run_entered, 1, memory_order_release);
    FILE *state = fopen(command, "wb");
    if (state == NULL) {
        atomic_store_explicit(&run_entered, 0, memory_order_release);
        return 3;
    }
    int write_failed = fputs("entered\n", state) == EOF;
    int close_failed = fclose(state) != 0;
    if (write_failed || close_failed) {
        atomic_store_explicit(&run_entered, 0, memory_order_release);
        return 3;
    }
    struct timespec remaining = {.tv_sec = 0, .tv_nsec = 750000000};
    while (nanosleep(&remaining, &remaining) == -1) {}
    atomic_store_explicit(&run_entered, 0, memory_order_release);
    *written = 0;
    *exit_code = 0;
    return 0;
}
