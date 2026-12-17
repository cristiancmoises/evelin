/*
 * hello.c — C SDK hello-evelin example for libevelin v1.
 *
 * Demonstrates the canonical SDK contract:
 *   1. evln_init()
 *   2. evln_client_new() + load identity + load verified server pins
 *   3. evln_connect() → session
 *   4. evln_session_run("echo Quantum-secured!") → stdout + exit
 *   5. evln_session_free() / evln_client_free() / evln_shutdown()
 *
 * Build:
 *     cc -I../include -L../../../target/release \
 *        -Wl,-rpath,../../../target/release \
 *        hello.c -levelin -o hello-evelin
 *
 * Run:
 *     ./hello-evelin /absolute/path/client.key /absolute/path/server-pins \
 *        localhost 22000
 */

#include <evelin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DIE(msg, code) do { \
    fprintf(stderr, "hello-evelin: %s: %s\n", msg, evln_strerror(code)); \
    return 1; \
} while (0)

int main(int argc, char** argv) {
    /* CLI: hello-evelin <identity_path> <pin_list_path> [host] [port] */
    const char* identity_path = (argc >= 2) ? argv[1] : "/tmp/evelin/id";
    const char* pin_list_path = (argc >= 3) ? argv[2] : NULL;
    const char* host = (argc >= 4) ? argv[3] : getenv("EVELIN_HOST");
    if (!host) host = "localhost";
    const char* port_s = (argc >= 5) ? argv[4] : getenv("EVELIN_PORT");
    uint16_t port = port_s ? (uint16_t)atoi(port_s) : 22000;

    printf("hello-evelin: libevelin %s (ABI v%u.%u)\n",
           evln_version_string(),
           evln_abi_version() >> 16,
           evln_abi_version() & 0xFFFF);

    if (!pin_list_path) {
        fprintf(stderr, "usage: %s <identity_path> <pin_list_path> [host] [port]\n",
                argv[0]);
        return 2;
    }

    /* 1. init */
    evln_status_t r = evln_init();
    if (r != EVLN_OK) DIE("evln_init", r);

    /* 2. client */
    evln_client_t* client = NULL;
    r = evln_client_new(&client);
    if (r != EVLN_OK) DIE("client_new", r);

    r = evln_client_load_identity(client, identity_path);
    if (r != EVLN_OK) {
        fprintf(stderr, "hello-evelin: failed to load identity from %s: %s\n",
                identity_path, evln_strerror(r));
        evln_client_free(client);
        evln_shutdown();
        return 1;
    }

    r = evln_client_known_hosts(client, pin_list_path);
    if (r != EVLN_OK) {
        fprintf(stderr, "hello-evelin: required server pins failed: %s\n",
                evln_strerror(r));
        evln_client_free(client);
        evln_shutdown();
        return 1;
    }

    /* 3. connect only after independently verified pins were loaded. */
    fprintf(stderr, "hello-evelin: connecting to %s:%u ...\n", host, port);
    evln_session_t* session = NULL;
    r = evln_connect(client, host, port, /*timeout_ms=*/10000, &session);
    if (r != EVLN_OK) {
        fprintf(stderr, "hello-evelin: connect failed: %s\n", evln_strerror(r));
        evln_client_free(client);
        evln_shutdown();
        return 1;
    }

    /* Diagnostic only: peer pins were verified before this connection. */
    uint8_t fp[32];
    size_t fp_written = 0;
    if (evln_session_peer_fingerprint(session, fp, sizeof fp, &fp_written) == EVLN_OK
        && fp_written == 32) {
        fprintf(stderr, "hello-evelin: peer fingerprint: ");
        for (size_t i = 0; i < 32; i++) fprintf(stderr, "%02x", fp[i]);
        fputc('\n', stderr);
    }

    /* 4. exec + collect */
    uint8_t out[4096];
    size_t out_written = 0;
    int32_t exit_code = -1;
    r = evln_session_run(session, "echo Quantum-secured!",
                         out, sizeof out, &out_written, &exit_code);
    if (r != EVLN_OK) {
        fprintf(stderr, "hello-evelin: run failed: %s\n", evln_strerror(r));
        evln_session_free(session);
        evln_client_free(client);
        evln_shutdown();
        return 1;
    }

    fwrite(out, 1, out_written, stdout);
    printf("[exit=%d, %zu bytes captured]\n", exit_code, out_written);

    /* 5. teardown */
    evln_session_free(session);
    evln_client_free(client);
    evln_shutdown();
    return (exit_code == 0) ? 0 : 1;
}
