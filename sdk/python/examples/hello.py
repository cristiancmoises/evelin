#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""hello-evelin — Python SDK example.

Usage: python3 hello.py <identity_path> [host] [port]
"""
import sys
import evelin

def main():
    identity = sys.argv[1] if len(sys.argv) > 1 else "/tmp/evelin/id"
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 22000

    print(f"hello-evelin (Python SDK), libevelin {evelin.libevelin_version()} "
          f"ABI v{evelin.__abi_version__[0]}.{evelin.__abi_version__[1]}")

    with evelin.Client(identity=identity) as client:
        with client.connect(host, port) as session:
            print(f"peer fingerprint: {session.peer_fingerprint().hex()}",
                  file=sys.stderr)
            stdout, exit_code = session.run("echo Quantum-secured!")
            sys.stdout.buffer.write(stdout)
            sys.stdout.buffer.flush()
            print(f"[exit={exit_code}, {len(stdout)} bytes]")
            sys.exit(0 if exit_code == 0 else exit_code)

if __name__ == "__main__":
    try:
        main()
    except evelin.EvelinError as e:
        print(f"hello-evelin: {e}", file=sys.stderr)
        sys.exit(1)
