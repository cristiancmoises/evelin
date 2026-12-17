// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

// Package evelin is the Go SDK for the evelin post-quantum secure
// communication protocol. It binds to libevelin via cgo.
//
// Build requirements: cgo enabled (default); libevelin headers and
// shared library reachable via standard search paths or via
// CGO_CFLAGS / CGO_LDFLAGS.
//
//	export CGO_CFLAGS="-I/path/to/evelin/include"
//	export CGO_LDFLAGS="-L/path/to/evelin/lib -Wl,-rpath,/path/to/evelin/lib -levelin"
//	go build .
//
// Quick start:
//
//	c, err := evelin.NewClient("/home/me/.evelin/id")
//	if err != nil { log.Fatal(err) }
//	defer c.Close()
//	if err := c.SetKnownHosts("/home/me/.evelin/server-pins"); err != nil { log.Fatal(err) }
//	s, err := c.Connect("localhost", 22000, 10*time.Second)
//	if err != nil { log.Fatal(err) }
//	defer s.Close()
//	stdout, exit, err := s.Run("echo Quantum-secured!")
//	if err != nil { log.Fatal(err) }
//	fmt.Println(string(stdout), "exit:", exit)
package evelin

/*
#cgo LDFLAGS: -levelin
#include <evelin.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

// Version is the SDK's own version (matches libevelin v1.4.0).
const Version = "1.4.0"

// ABIVersion is the libevelin ABI major.minor that this SDK was built against.
var ABIVersion = struct{ Major, Minor uint16 }{1, 0}

var (
	initOnce sync.Once
	initErr  error
)

func ensureInit() error {
	initOnce.Do(func() {
		// Verify ABI compatibility before init — refusing fast is
		// safer than running with an incompatible runtime.
		abi := uint32(C.evln_abi_version())
		major := uint16(abi >> 16)
		if major != ABIVersion.Major {
			initErr = fmt.Errorf("evelin: libevelin ABI mismatch: SDK v%d, library v%d",
				ABIVersion.Major, major)
			return
		}
		rc := C.evln_init()
		if rc != 0 {
			initErr = newError(int32(rc), "evln_init")
		}
	})
	return initErr
}

// Error wraps a non-zero evln_status_t.
type Error struct {
	Code int32
	Op   string
	Msg  string
}

func (e *Error) Error() string {
	if e.Op != "" {
		return fmt.Sprintf("evelin: %s: %s (status=%d)", e.Op, e.Msg, e.Code)
	}
	return fmt.Sprintf("evelin: %s (status=%d)", e.Msg, e.Code)
}

func newError(code int32, op string) *Error {
	return &Error{
		Code: code,
		Op:   op,
		Msg:  C.GoString(C.evln_strerror(C.int32_t(code))),
	}
}

// Predefined errors for switch/errors.Is.
var (
	ErrInvalArg  = errors.New("invalid argument")
	ErrIO        = errors.New("io")
	ErrAuth      = errors.New("auth")
	ErrTimeout   = errors.New("timeout")
	ErrCancelled = errors.New("cancelled")
	ErrVerify    = errors.New("verify")
)

// LibevelinVersion returns the loaded library's version string.
func LibevelinVersion() string {
	return C.GoString(C.evln_version_string())
}

// Client is an evelin client holding identity + known-hosts state.
type Client struct {
	handle *C.evln_client_t
	mu     sync.Mutex
}

// NewClient loads an identity. Configure server pins with SetKnownHosts before Connect.
func NewClient(identityPath string) (*Client, error) {
	if err := ensureInit(); err != nil {
		return nil, err
	}
	c := &Client{}
	if rc := C.evln_client_new(&c.handle); rc != 0 {
		return nil, newError(int32(rc), "client_new")
	}
	cpath := C.CString(identityPath)
	defer C.free(unsafe.Pointer(cpath))
	if rc := C.evln_client_load_identity(c.handle, cpath); rc != 0 {
		C.evln_client_free(c.handle)
		return nil, newError(int32(rc), fmt.Sprintf("load_identity(%s)", identityPath))
	}
	runtime.SetFinalizer(c, (*Client).Close)
	return c, nil
}

// SetKnownHosts loads an independently verified server fingerprint list.
// Each non-comment UTF-8 line is exactly 64 hex digits; blank lines and #
// comments are allowed. This is not the CLI address/fingerprint file.
// Empty or malformed lists fail and leave previous valid pins unchanged.
func (c *Client) SetKnownHosts(path string) error {
	c.mu.Lock(); defer c.mu.Unlock()
	if c.handle == nil {
		return errors.New("evelin: client closed")
	}
	cp := C.CString(path); defer C.free(unsafe.Pointer(cp))
	if rc := C.evln_client_known_hosts(c.handle, cp); rc != 0 {
		return newError(int32(rc), "known_hosts")
	}
	return nil
}

// Connect opens a session with previously configured server pins. The timeout
// covers name resolution, dialing and the entire handshake; zero disables it.
// It does not impose a remote command execution deadline.
func (c *Client) Connect(host string, port uint16, timeout time.Duration) (*Session, error) {
	c.mu.Lock(); defer c.mu.Unlock()
	if c.handle == nil {
		return nil, errors.New("evelin: client closed")
	}
	ch := C.CString(host); defer C.free(unsafe.Pointer(ch))
	ms := C.uint32_t(timeout.Milliseconds())
	var sh *C.evln_session_t
	if rc := C.evln_connect(c.handle, ch, C.uint16_t(port), ms, &sh); rc != 0 {
		return nil, newError(int32(rc), fmt.Sprintf("connect(%s:%d)", host, port))
	}
	s := &Session{handle: sh}
	runtime.SetFinalizer(s, (*Session).Close)
	return s, nil
}

// Close releases resources. Safe to call multiple times.
func (c *Client) Close() error {
	c.mu.Lock(); defer c.mu.Unlock()
	if c.handle != nil {
		C.evln_client_free(c.handle)
		c.handle = nil
	}
	return nil
}

// Session is a live, authenticated session.
type Session struct {
	handle *C.evln_session_t
	mu     sync.Mutex

	// Close takes mu before cancelMu so Cancel can interrupt a running operation.
	// cancelMu keeps the handle alive until the native cancellation call returns.
	cancelMu sync.Mutex
}

// PeerFingerprint returns the 32-byte ML-DSA-87 identity fingerprint.
func (s *Session) PeerFingerprint() ([]byte, error) {
	s.mu.Lock(); defer s.mu.Unlock()
	if s.handle == nil {
		return nil, errors.New("evelin: session closed")
	}
	buf := make([]byte, 32)
	var written C.size_t
	if rc := C.evln_session_peer_fingerprint(
		s.handle, (*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(32), &written,
	); rc != 0 {
		return nil, newError(int32(rc), "peer_fingerprint")
	}
	return buf[:written], nil
}

// Run executes cmd remotely and collects up to 1MiB of stdout.
func (s *Session) Run(cmd string) ([]byte, int32, error) {
	return s.RunWithCapacity(cmd, 1<<20)
}

// RunWithCapacity is Run with a custom stdout capture cap.
func (s *Session) RunWithCapacity(cmd string, capacity int) ([]byte, int32, error) {
	s.mu.Lock(); defer s.mu.Unlock()
	if s.handle == nil {
		return nil, 0, errors.New("evelin: session closed")
	}
	cc := C.CString(cmd); defer C.free(unsafe.Pointer(cc))
	buf := make([]byte, capacity)
	var written C.size_t
	var exit C.int32_t
	rc := C.evln_session_run(s.handle, cc,
		(*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(capacity), &written, &exit)
	if rc != 0 {
		return nil, 0, newError(int32(rc), fmt.Sprintf("run(%q)", cmd))
	}
	return buf[:written], int32(exit), nil
}

// Cancel signals any in-flight operation to abort. Thread-safe.
func (s *Session) Cancel() {
	s.cancelMu.Lock(); defer s.cancelMu.Unlock()
	if s.handle != nil {
		C.evln_cancel(s.handle)
	}
}

// Close releases resources. Safe to call multiple times.
func (s *Session) Close() error {
	s.mu.Lock(); defer s.mu.Unlock()
	s.cancelMu.Lock(); defer s.cancelMu.Unlock()
	if s.handle != nil {
		C.evln_session_free(s.handle)
		s.handle = nil
	}
	return nil
}
