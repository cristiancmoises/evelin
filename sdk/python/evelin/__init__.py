# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""
evelin — Python SDK for the evelin post-quantum secure communication protocol.

The Python SDK binds synchronously to a separately installed libevelin
via ctypes. Configure independently verified server fingerprints before
connecting. It does not provide an async API, file copy or forwarding.

## Quick start

    import evelin

    with evelin.Client(identity="/home/me/.evelin/id",
                       known_hosts="/home/me/.evelin/server-pins") as c:
        with c.connect("localhost", 22000) as s:
            stdout, exit_code = s.run("echo Quantum-secured!")
            print(stdout.decode(), end="")
            assert exit_code == 0
"""
from __future__ import annotations

import ctypes
import os
import sys
import threading
from ctypes import (
    CDLL, POINTER, byref, c_char_p, c_int32, c_size_t, c_uint8, c_uint16,
    c_uint32, c_void_p,
)
from pathlib import Path
from typing import Optional, Tuple, Union

__version__ = "1.6.0"
__abi_version__ = (1, 0)

# --------------------------------------------------------------------
# Library loading
# --------------------------------------------------------------------

def _find_libevelin() -> CDLL:
    """Find and dlopen libevelin.

    Search order:
      1. EVELIN_LIB env var (full path).
      2. LD_LIBRARY_PATH dirs (Linux/BSD), DYLD_LIBRARY_PATH (macOS).
      3. System defaults via ctypes.util.find_library().
      4. Common install prefixes.
    """
    name_hint = os.environ.get("EVELIN_LIB")
    if name_hint:
        return CDLL(name_hint)

    candidates = []
    if sys.platform == "darwin":
        candidates += ["libevelin.dylib", "libevelin.1.dylib"]
    elif sys.platform == "win32":
        candidates += ["evelin.dll", "evelin-1.dll"]
    else:
        candidates += ["libevelin.so", "libevelin.so.1"]

    # ctypes.util.find_library does the right thing on each platform.
    import ctypes.util
    for cand in candidates:
        try:
            return CDLL(cand)
        except OSError:
            pass
        found = ctypes.util.find_library(cand.removeprefix("lib").rsplit(".", 1)[0])
        if found:
            try:
                return CDLL(found)
            except OSError:
                pass

    # Last resort: well-known prefixes.
    for p in ["/usr/local/lib", "/usr/lib", "/opt/evelin/lib"]:
        for cand in candidates:
            full = os.path.join(p, cand)
            if os.path.exists(full):
                return CDLL(full)
    raise OSError(
        "libevelin not found. Set EVELIN_LIB to the path of "
        "libevelin.so/.dylib/.dll, or install libevelin to a "
        "standard system prefix."
    )


_lib: CDLL | None = None
_lib_lock = threading.Lock()


def _bind_signatures(lib: CDLL):
    """Validate the C ABI before binding any functions that use its layout."""
    lib.evln_abi_version.restype = c_uint32
    lib.evln_abi_version.argtypes = []
    abi = lib.evln_abi_version()
    major = (abi >> 16) & 0xFFFF
    if major != __abi_version__[0]:
        raise RuntimeError(
            f"libevelin ABI mismatch: this SDK was built for v{__abi_version__[0]}, "
            f"loaded library reports v{major}"
        )

    lib.evln_version_string.restype = c_char_p
    lib.evln_version_string.argtypes = []
    lib.evln_strerror.restype = c_char_p
    lib.evln_strerror.argtypes = [c_int32]

    lib.evln_init.restype = c_int32
    lib.evln_init.argtypes = []
    lib.evln_shutdown.restype = None
    lib.evln_shutdown.argtypes = []

    lib.evln_client_new.restype = c_int32
    lib.evln_client_new.argtypes = [POINTER(c_void_p)]
    lib.evln_client_free.restype = None
    lib.evln_client_free.argtypes = [c_void_p]
    lib.evln_client_load_identity.restype = c_int32
    lib.evln_client_load_identity.argtypes = [c_void_p, c_char_p]
    lib.evln_client_known_hosts.restype = c_int32
    lib.evln_client_known_hosts.argtypes = [c_void_p, c_char_p]

    lib.evln_connect.restype = c_int32
    lib.evln_connect.argtypes = [c_void_p, c_char_p, c_uint16, c_uint32, POINTER(c_void_p)]
    lib.evln_session_free.restype = None
    lib.evln_session_free.argtypes = [c_void_p]
    lib.evln_cancel.restype = None
    lib.evln_cancel.argtypes = [c_void_p]

    lib.evln_session_peer_fingerprint.restype = c_int32
    lib.evln_session_peer_fingerprint.argtypes = [c_void_p, POINTER(c_uint8), c_size_t, POINTER(c_size_t)]

    lib.evln_session_run.restype = c_int32
    lib.evln_session_run.argtypes = [
        c_void_p, c_char_p, POINTER(c_uint8), c_size_t,
        POINTER(c_size_t), POINTER(c_int32),
    ]


def _get_lib() -> CDLL:
    """Return the single fully bound native library, loading it on first use.

    Imports need no native library. A failed discovery, ABI check or binding
    leaves the cache unset so a later call can retry after correcting the path.
    """
    global _lib
    with _lib_lock:
        if _lib is None:
            lib = _find_libevelin()
            _bind_signatures(lib)
            _lib = lib
        return _lib

_init_lock = threading.Lock()
_init_done = False
def _ensure_init() -> CDLL:
    global _init_done
    lib = _get_lib()
    with _init_lock:
        if not _init_done:
            rc = lib.evln_init()
            if rc != 0:
                raise EvelinError(rc, "evln_init failed")
            _init_done = True
    return lib

# --------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------

class EvelinError(Exception):
    """Raised when a libevelin call fails."""
    def __init__(self, code: int, msg: Optional[str] = None):
        self.code = code
        try:
            lib = _get_lib()
        except OSError:
            self.errstr = f"<libevelin not loaded; code {code}>"
        else:
            self.errstr = lib.evln_strerror(code).decode("utf-8", "replace")
        super().__init__(f"{msg + ': ' if msg else ''}{self.errstr} (evln_status={code})")


def _check(rc: int, ctx: str = ""):
    if rc != 0:
        raise EvelinError(rc, ctx)


def libevelin_version() -> str:
    """The loaded native library's version, independent of the SDK version."""
    return _get_lib().evln_version_string().decode("utf-8")


class Client:
    """A synchronous evelin client. Use as a context manager.

    A successful connection requires known_hosts: a UTF-8 list containing one
    independently verified 64-hex server fingerprint per non-comment line.
    Blank lines and # comments are allowed. This is not the CLI address/pin
    file. Empty or malformed lists raise EvelinError; omitted pins fail before
    dialing. Paths are literal and are not expanded by the wrapper.
    """

    def __init__(
        self,
        identity: Union[str, Path],
        known_hosts: Optional[Union[str, Path]] = None,
    ):
        lib = _ensure_init()
        self._handle = c_void_p()
        _check(lib.evln_client_new(byref(self._handle)), "client_new")
        try:
            _check(
                lib.evln_client_load_identity(self._handle, str(identity).encode("utf-8")),
                f"load_identity({identity})",
            )
            if known_hosts is not None:
                _check(
                    lib.evln_client_known_hosts(self._handle, str(known_hosts).encode("utf-8")),
                    f"known_hosts({known_hosts})",
                )
        except BaseException:
            lib.evln_client_free(self._handle)
            self._handle = None
            raise

    def connect(self, host: str, port: int, timeout_ms: int = 10000) -> "Session":
        """Connect with configured pins; bound DNS, dialing and the handshake.

        timeout_ms == 0 disables this deadline. It does not limit commands.
        """
        sess = c_void_p()
        _check(
            _get_lib().evln_connect(self._handle, host.encode("utf-8"), port, timeout_ms, byref(sess)),
            f"connect({host}:{port})",
        )
        return Session(sess)

    def close(self):
        if self._handle:
            _get_lib().evln_client_free(self._handle)
            self._handle = None

    def __enter__(self): return self
    def __exit__(self, *_): self.close()
    def __del__(self):
        try: self.close()
        except Exception: pass


class Session:
    """A live, authenticated session. Use as a context manager."""

    def __init__(self, handle: c_void_p):
        self._handle = handle

    def peer_fingerprint(self) -> bytes:
        buf = (c_uint8 * 32)()
        written = c_size_t()
        _check(_get_lib().evln_session_peer_fingerprint(self._handle, buf, 32, byref(written)),
               "peer_fingerprint")
        return bytes(buf)

    def run(self, cmd: str, capacity: int = 1 << 20) -> Tuple[bytes, int]:
        """Run cmd remotely; return (stdout_bytes, exit_code).

        capacity caps retained output (default 1 MiB). Excess output is
        discarded while the channel is drained and its exit status collected.
        The ABI does not indicate whether truncation occurred.
        """
        buf = (c_uint8 * capacity)()
        written = c_size_t()
        exit_code = c_int32()
        _check(_get_lib().evln_session_run(
            self._handle, cmd.encode("utf-8"),
            buf, capacity, byref(written), byref(exit_code),
        ), f"run({cmd!r})")
        return bytes(buf[:written.value]), int(exit_code.value)

    def cancel(self):
        if self._handle:
            _get_lib().evln_cancel(self._handle)

    def close(self):
        if self._handle:
            _get_lib().evln_session_free(self._handle)
            self._handle = None

    def __enter__(self): return self
    def __exit__(self, *_): self.close()
    def __del__(self):
        try: self.close()
        except Exception: pass


__all__ = [
    "Client", "Session", "EvelinError",
    "libevelin_version", "__version__", "__abi_version__",
]
