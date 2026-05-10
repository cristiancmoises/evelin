# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""
evelin — Python SDK for the evelin post-quantum secure communication protocol.

The Python SDK binds to libevelin.so via ctypes. We intentionally
chose ctypes over PyO3/CFFI for v1.4: ctypes is in the stdlib (no
build step, no toolchain), and the libevelin C ABI is small enough
that the ergonomic gap is small. PyO3 will likely arrive in v1.5
to add an async API on top of the same wire.

## Quick start

    import evelin

    with evelin.Client(identity="/home/me/.evelin/id") as c:
        with c.connect("localhost", 22000) as s:
            stdout, exit_code = s.run("echo Quantum-secured!")
            print(stdout, end="")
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

__version__ = "1.4.0"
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


def _get_lib() -> CDLL:
    """Lazy accessor for libevelin. Loads on first use.

    Made lazy in v1.6 so static analysis tools and Sphinx autodoc
    can import the module without failing when libevelin is absent
    from the build environment. Runtime users still get an
    immediate, clear error on first SDK call.
    """
    global _lib
    if _lib is None:
        _lib = _find_libevelin()
    return _lib


# Try to bind ABI signatures eagerly when the library is present.
# When it isn't (e.g. during Sphinx autodoc on a doc-build host),
# skip silently — the lazy _get_lib() call from public functions
# will surface the "libevelin not found" error at SDK use time.
try:
    _lib = _find_libevelin()
except OSError:
    _lib = None

# --------------------------------------------------------------------
# Function signatures (must match include/evelin.h v1.0 ABI)
# --------------------------------------------------------------------

if _lib is not None:
    _lib.evln_abi_version.restype = c_uint32
    _lib.evln_abi_version.argtypes = []
    _lib.evln_version_string.restype = c_char_p
    _lib.evln_version_string.argtypes = []
    _lib.evln_strerror.restype = c_char_p
    _lib.evln_strerror.argtypes = [c_int32]

    _lib.evln_init.restype = c_int32
    _lib.evln_init.argtypes = []
    _lib.evln_shutdown.restype = None
    _lib.evln_shutdown.argtypes = []

    _lib.evln_client_new.restype = c_int32
    _lib.evln_client_new.argtypes = [POINTER(c_void_p)]
    _lib.evln_client_free.restype = None
    _lib.evln_client_free.argtypes = [c_void_p]
    _lib.evln_client_load_identity.restype = c_int32
    _lib.evln_client_load_identity.argtypes = [c_void_p, c_char_p]
    _lib.evln_client_known_hosts.restype = c_int32
    _lib.evln_client_known_hosts.argtypes = [c_void_p, c_char_p]

    _lib.evln_connect.restype = c_int32
    _lib.evln_connect.argtypes = [c_void_p, c_char_p, c_uint16, c_uint32, POINTER(c_void_p)]
    _lib.evln_session_free.restype = None
    _lib.evln_session_free.argtypes = [c_void_p]
    _lib.evln_cancel.restype = None
    _lib.evln_cancel.argtypes = [c_void_p]

    _lib.evln_session_peer_fingerprint.restype = c_int32
    _lib.evln_session_peer_fingerprint.argtypes = [c_void_p, POINTER(c_uint8), c_size_t, POINTER(c_size_t)]

    _lib.evln_session_run.restype = c_int32
    _lib.evln_session_run.argtypes = [
        c_void_p, c_char_p, POINTER(c_uint8), c_size_t,
        POINTER(c_size_t), POINTER(c_int32),
    ]

    # --------------------------------------------------------------------
    # ABI guard + lazy init
    # --------------------------------------------------------------------

    _abi = _lib.evln_abi_version()
    _lib_major, _lib_minor = (_abi >> 16) & 0xFFFF, _abi & 0xFFFF
    if _lib_major != __abi_version__[0]:
        raise RuntimeError(
            f"libevelin ABI mismatch: this SDK was built for v{__abi_version__[0]}, "
            f"loaded library reports v{_lib_major}"
        )

_init_lock = threading.Lock()
_init_done = False
def _ensure_init():
    global _init_done
    if _init_done:
        return
    lib = _get_lib()
    with _init_lock:
        if _init_done:
            return
        rc = lib.evln_init()
        if rc != 0:
            raise EvelinError(rc, "evln_init failed")
        _init_done = True

# --------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------

class EvelinError(Exception):
    """Raised when a libevelin call fails."""
    def __init__(self, code: int, msg: Optional[str] = None):
        self.code = code
        if _lib is not None:
            self.errstr = _lib.evln_strerror(code).decode("utf-8", "replace")
        else:
            self.errstr = f"<libevelin not loaded; code {code}>"
        super().__init__(f"{msg + ': ' if msg else ''}{self.errstr} (evln_status={code})")


def _check(rc: int, ctx: str = ""):
    if rc != 0:
        raise EvelinError(rc, ctx)


def libevelin_version() -> str:
    """The library's own version string (e.g. '1.4.0')."""
    return _lib.evln_version_string().decode("utf-8")


class Client:
    """An evelin client. Use as a context manager."""

    def __init__(
        self,
        identity: Union[str, Path],
        known_hosts: Optional[Union[str, Path]] = None,
    ):
        _ensure_init()
        self._handle = c_void_p()
        _check(_lib.evln_client_new(byref(self._handle)), "client_new")
        try:
            _check(
                _lib.evln_client_load_identity(self._handle, str(identity).encode("utf-8")),
                f"load_identity({identity})",
            )
            if known_hosts is not None:
                _check(
                    _lib.evln_client_known_hosts(self._handle, str(known_hosts).encode("utf-8")),
                    f"known_hosts({known_hosts})",
                )
        except BaseException:
            _lib.evln_client_free(self._handle)
            self._handle = None
            raise

    def connect(self, host: str, port: int, timeout_ms: int = 10000) -> "Session":
        sess = c_void_p()
        _check(
            _lib.evln_connect(self._handle, host.encode("utf-8"), port, timeout_ms, byref(sess)),
            f"connect({host}:{port})",
        )
        return Session(sess)

    def close(self):
        if self._handle:
            _lib.evln_client_free(self._handle)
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
        _check(_lib.evln_session_peer_fingerprint(self._handle, buf, 32, byref(written)),
               "peer_fingerprint")
        return bytes(buf)

    def run(self, cmd: str, capacity: int = 1 << 20) -> Tuple[bytes, int]:
        """Run cmd remotely; return (stdout_bytes, exit_code).

        capacity caps how much stdout is captured (default 1 MiB).
        """
        buf = (c_uint8 * capacity)()
        written = c_size_t()
        exit_code = c_int32()
        _check(_lib.evln_session_run(
            self._handle, cmd.encode("utf-8"),
            buf, capacity, byref(written), byref(exit_code),
        ), f"run({cmd!r})")
        return bytes(buf[:written.value]), int(exit_code.value)

    def cancel(self):
        if self._handle:
            _lib.evln_cancel(self._handle)

    def close(self):
        if self._handle:
            _lib.evln_session_free(self._handle)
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
