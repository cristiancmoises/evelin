// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

#define _POSIX_C_SOURCE 200809L

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

static atomic_int run_entered;
static atomic_int release_run;
static atomic_int free_overlapped_run;
static atomic_int cancel_called;

uint32_t evln_abi_version(void) { return UINT32_C(0x00010000); }
const char *evln_version_string(void) { return "4.5.0-test"; }
const char *evln_strerror(int status) {
    (void)status;
    return "fixture error";
}
int evln_init(void) { return 0; }
void evln_shutdown(void) {}

int evln_client_new(void **out_handle) {
    *out_handle = (void *)(uintptr_t)1;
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
    *out_session = (void *)(uintptr_t)2;
    return 0;
}

void evln_session_free(void *session) {
    (void)session;
    if (atomic_load_explicit(&run_entered, memory_order_acquire) != 0)
        atomic_store_explicit(&free_overlapped_run, 1, memory_order_release);
}
void evln_cancel(void *session) {
    (void)session;
    atomic_store_explicit(&cancel_called, 1, memory_order_release);
}
int evln_session_peer_fingerprint(void *session, uint8_t *buf, size_t cap,
                                  size_t *written) {
    (void)session;
    (void)buf;
    (void)cap;
    *written = 0;
    return 0;
}
int evln_session_run(void *session, const char *command, uint8_t *stdout_buf,
                     size_t cap, size_t *written, int *exit_code) {
    (void)session;
    (void)command;
    (void)stdout_buf;
    (void)cap;
    atomic_store_explicit(&run_entered, 1, memory_order_release);
    while (atomic_load_explicit(&release_run, memory_order_acquire) == 0) {
        const struct timespec delay = {.tv_sec = 0, .tv_nsec = 1000000};
        nanosleep(&delay, NULL);
    }
    atomic_store_explicit(&run_entered, 0, memory_order_release);
    *written = 0;
    *exit_code = 0;
    return 0;
}

int evln_test_run_entered(void) {
    return atomic_load_explicit(&run_entered, memory_order_acquire);
}
void evln_test_release_run(void) {
    atomic_store_explicit(&release_run, 1, memory_order_release);
}
int evln_test_free_overlapped_run(void) {
    return atomic_load_explicit(&free_overlapped_run, memory_order_acquire);
}
int evln_test_cancel_called(void) {
    return atomic_load_explicit(&cancel_called, memory_order_acquire);
}
