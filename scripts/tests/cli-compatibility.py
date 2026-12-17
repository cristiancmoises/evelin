#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Bounded real-binary old/new CLI checks; ephemeral identities, loopback only."""
import argparse
import concurrent.futures
import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import resource
import select
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import traceback


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)


def wait_port(number, child=None):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if child and child.poll() is not None:
            raise RuntimeError(f'listener exited with {child.returncode}')
        try:
            return socket.create_connection(('127.0.0.1', number), timeout=.3)
        except OSError:
            time.sleep(.05)
    raise TimeoutError('loopback listener deadline exceeded')


def invoke(argv, env, data=None, timeout=20):
    return subprocess.run(list(map(str, argv)), input=data, capture_output=True,
                          env=env, timeout=timeout, check=False)


def checked(argv, env, data=None):
    result = invoke(argv, env, data)
    if result.returncode:
        raise AssertionError(f'{Path(argv[0]).name} exit {result.returncode}: {result.stderr[-2000:]!r}; stdout={result.stdout[-2000:]!r}')
    return result


def keygen(binary, path, env):
    checked([binary, '--out', path], env)
    path.chmod(0o600)


def write_config(path, values):
    path.write_text(''.join(f'{key} = {json.dumps(value)}\n' for key, value in values.items()))
    path.chmod(0o600)


class RemoteEndedClientStdinHung(TimeoutError):
    """The remote PTY ended, but the standalone client did not terminate."""


def shell_pty(command, env):
    pid, master = pty.fork()
    if pid == 0:
        os.execve(str(command[0]), list(map(str, command)), env)
    output = bytearray()
    reaped = False
    try:
        os.write(master, b"test -t 0 && test -t 1 && printf '\\nEVELIN_PTY_OK\\n'; exit\n")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], .1)
            if ready:
                try:
                    data = os.read(master, 8192)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    data = b''
                output.extend(data)
                if len(output) > 131072:
                    raise AssertionError('PTY output exceeded fixture bound')
            ended, status = os.waitpid(pid, os.WNOHANG)
            if ended:
                reaped = True
                if os.waitstatus_to_exitcode(status) != 0:
                    raise AssertionError(f'PTY client failed: {bytes(output[-2000:])!r}')
                break
        else:
            if b'\nEVELIN_PTY_OK\r\n' in bytes(output):
                raise RemoteEndedClientStdinHung('Remote PTY confirmed, remote exit sent; CLI still alive after20s with local TTY input open')
            raise TimeoutError(f'PTY exit deadline: {bytes(output[-2000:])!r}')
        if b'\nEVELIN_PTY_OK\r\n' not in bytes(output):
            raise AssertionError(f'remote PTY sentinel absent: {bytes(output[-2000:])!r}')
    finally:
        os.close(master)
        if not reaped:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


class Echo:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.sock.settimeout(.2)
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.done.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with client:
                client.settimeout(1)
                try:
                    while not self.done.is_set():
                        data = client.recv(65536)
                        if not data:
                            break
                        client.sendall(data)
                except (OSError, socket.timeout):
                    pass

    def close(self):
        self.done.set()
        self.sock.close()
        self.thread.join(timeout=2)


def run_case(client_dir, server_dir, protocol, output, record_old_stdin_hang=False):
    started = time.monotonic()
    gates = []
    with tempfile.TemporaryDirectory(prefix='evelin-cli-compat-') as temp:
        root = Path(temp)
        env = {'PATH': os.environ['PATH'], 'HOME': temp, 'LC_ALL': 'C', 'TERM': 'xterm',
               'RUST_MIN_STACK': '16777216'}
        client = client_dir / 'evelin-client'
        server = server_dir / 'evelin-server'
        key_tool = server_dir / 'evelin-keygen'
        for name in ('server', 'client', 'unauthorized'):
            keygen(key_tool, root / f'{name}.key', env)
        identity_hashes = {name: sha(root / f'{name}.key') for name in ('server', 'client', 'unauthorized')}
        number = port()
        cfg = root / 'client.toml'
        values = {'server_addr': f'127.0.0.1:{number}', 'identity_key': str(root / 'client.key'),
                  'known_hosts': str(root / 'known_hosts'), 'max_protocol_version': protocol,
                  'max_frame_kib': 64 if protocol == 2 else 1024}
        write_config(cfg, values)
        client_auth = checked([client, '--config', cfg, 'print-auth-line'], env).stdout.strip()
        write_config(root / 'server-public.toml', {**values, 'identity_key': str(root / 'server.key')})
        server_auth = checked([client, '--config', root / 'server-public.toml', 'print-auth-line'], env).stdout
        match = re.search(rb'\b[0-9a-f]{64}\b', server_auth)
        if not match:
            raise AssertionError('key fingerprint format changed')
        fingerprint = match.group().decode()
        checked([client, '--config', cfg, 'trust', '--addr', values['server_addr'], '--fingerprint', fingerprint], env)
        trust_hash = sha(root / 'known_hosts')
        auth = root / 'authorized_keys'
        auth.write_bytes(b'# evelin-authorized-keys v1\n' + client_auth + b'\n')
        auth.chmod(0o600)
        files = root / 'files'
        files.mkdir(mode=0o700)
        printf = shutil.which('printf')
        if not printf:
            raise RuntimeError('external printf is a fixture prerequisite')
        exit_tool = root / 'exit23'
        exit_tool.write_text('#!/bin/sh\nexit 23\n')
        exit_tool.chmod(0o700)
        echo = Echo()
        server_cfg = root / 'server.toml'
        server_cfg.write_text(f'''bind = "127.0.0.1:{number}"
identity_key = {json.dumps(str(root / 'server.key'))}
authorized_keys = {json.dumps(str(auth))}
log_format = "text"
log_level = "warn"
max_protocol_version = {protocol}
max_frame_kib = {64 if protocol == 2 else 1024}
[exec]
allow = [{json.dumps(printf)}, {json.dumps(str(exit_tool))}]
[shell]
enable = true
command = "/bin/sh"
[filecopy]
roots = [{json.dumps(str(files))}]
allow_upload = true
allow_download = true
max_file_size = 8388608
[forward]
allow = ["127.0.0.1:{echo.port}"]
[ratelimit]
handshake_timeout_seconds = 3
[runtime]
worker_threads = 2
''')
        server_cfg.chmod(0o600)
        checked([server, '--config', server_cfg, '--check'], env)
        with (root / 'server.log').open('wb') as log:
            child = subprocess.Popen([str(server), '--config', str(server_cfg)], stdout=log, stderr=log, env=env)
            try:
                wait_port(number, child).close()
                base = [client, '--config', cfg]
                result = checked(base + ['exec', printf, 'EVELIN_STDOUT_OK'], env)
                assert result.stdout == b'EVELIN_STDOUT_OK', result.stdout
                assert result.stderr == b'', result.stderr
                gates.append('authenticated_exec_clean_stdout_stderr')
                result = invoke(base + ['exec', exit_tool], env)
                assert result.returncode == 23, result.returncode
                gates.append('remote_exit_status')
                try:
                    shell_pty(base + ['shell'], env)
                    gates.append('interactive_local_and_remote_pty_and_cli_exit')
                except RemoteEndedClientStdinHung as exc:
                    if not record_old_stdin_hang:
                        raise
                    output.setdefault('known_baseline_failures', []).append(str(exc))
                    gates.append('remote_pty_confirmed_client_exit_FAILED')
                data = bytes(range(256)) * 16384
                source = root / 'source.bin'
                source.write_bytes(data)
                remote = files / 'roundtrip.bin'
                result = checked(base + ['-q', 'cp', source, f'remote:{remote}'], env)
                assert result.stdout == b'' and result.stderr == b'', (result.stdout, result.stderr)
                received = root / 'received.bin'
                checked(base + ['-q', 'cp', f'remote:{remote}', received], env)
                assert sha(source) == sha(remote) == sha(received)
                gates.append('4MiB_quiet_filecopy_roundtrip_sha256')
                denied = invoke(base + ['-q', 'cp', f'remote:{root}/server.key', root / 'denied'], env)
                assert denied.returncode != 0 and not (root / 'denied').exists()
                gates.append('filecopy_root_escape_denied')
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    futures = [pool.submit(checked, base + ['exec', printf, f'CONCURRENT_{i}'], env) for i in range(4)]
                    for i, future in enumerate(futures):
                        assert future.result().stdout == f'CONCURRENT_{i}'.encode()
                gates.append('four_authenticated_concurrent_commands')
                forward_port = port()
                forward = subprocess.Popen(list(map(str, base + ['forward', '--local', f'{forward_port}:127.0.0.1:{echo.port}'])),
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
                try:
                    with wait_port(forward_port, forward) as stream:
                        payload = b'authenticated-forward-' * 200
                        stream.sendall(payload)
                        stream.settimeout(5)
                        reply = bytearray()
                        while len(reply) < len(payload):
                            chunk = stream.recv(len(payload) - len(reply))
                            if not chunk:
                                raise AssertionError('forward truncated')
                            reply.extend(chunk)
                        assert bytes(reply) == payload
                    gates.append('authenticated_tcp_forward_integrity')
                finally:
                    stop(forward)
                for label, overrides in [('wrong_pin', {'server_fingerprint': '0' * 64}),
                                         ('unauthorized_identity', {'identity_key': str(root / 'unauthorized.key')})]:
                    denied_cfg = root / f'{label}.toml'
                    write_config(denied_cfg, {**values, **overrides})
                    result = invoke([client, '--config', denied_cfg, 'exec', printf, 'SHOULD_NOT_RUN'], env)
                    assert result.returncode != 0 and b'SHOULD_NOT_RUN' not in result.stdout
                    gates.append(label + '_rejected')
                for hostile in (b'\xff\xff\xff\xff', b'\x00', b'\x00\x00\x00\x20bad-handshake'):
                    with socket.create_connection(('127.0.0.1', number), timeout=3) as sock:
                        sock.sendall(hostile)
                with socket.create_connection(('127.0.0.1', number), timeout=3) as sock:
                    sock.settimeout(6)
                    assert sock.recv(1024) == b'', 'silent handshake was not closed'
                checked(base + ['exec', printf, 'STILL_ACCEPTING'], env)
                gates.append('malformed_disconnect_and_silent_handshake_timeout_recovery')
                assert sha(root / 'known_hosts') == trust_hash
                assert {name: sha(root / f'{name}.key') for name in identity_hashes} == identity_hashes
                gates.append('identity_and_trust_files_unchanged')
            except Exception:
                output['server_diagnostic_tail'] = (root / 'server.log').read_text(errors='replace')[-3000:]
                raise
            finally:
                stop(child)
                echo.close()
        output.update(gates=gates, elapsed_seconds=time.monotonic() - started, result='KNOWN_BASELINE_LIMITATION' if output.get('known_baseline_failures') else 'PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--old-bin-dir', type=Path, help='Omit for candidate-only CI checks')
    parser.add_argument('--new-bin-dir', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    new = args.new_bin_dir.resolve()
    old = args.old_bin_dir.resolve() if args.old_bin_dir else new
    selections = [('old', old), ('new', new)] if args.old_bin_dir else [('new', new)]
    report = {'scope': 'Ephemeral loopback real-binary integration; not production or non-Linux validation',
              'versions': {}, 'binaries': {}, 'cases': []}
    for label, directory in selections:
        for binary in ('evelin-client', 'evelin-server', 'evelin-keygen'):
            path = directory / binary
            report['binaries'][label + '/' + binary] = sha(path)
            report['versions'][label + '/' + binary] = subprocess.check_output([path, '--version'], text=True).strip()
    failed = False
    for protocol in (1, 2):
        for client_label, server_label in ([('old', 'old'), ('old', 'new'), ('new', 'old'), ('new', 'new')] if args.old_bin_dir else [('new', 'new')]):
            case = {'client': client_label, 'server': server_label, 'max_protocol_version': protocol}
            report['cases'].append(case)
            try:
                run_case({'old': old, 'new': new}[client_label], {'old': old, 'new': new}[server_label], protocol, case, record_old_stdin_hang=client_label == 'old')
            except Exception as exc:
                case.update(result='FAIL', error=str(exc), traceback=traceback.format_exc())
                failed = True
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2) + '\n')
            print(client_label, server_label, protocol, case['result'], flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == '__main__':
    main()
