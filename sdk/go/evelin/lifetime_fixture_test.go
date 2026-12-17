//go:build evelin_lifetime_test

// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
package evelin

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These two schedules check both the native lifetime rule and the lock order
// needed for Cancel to interrupt Run when Close is already waiting on Run.
func TestSessionCancelCloseLifetime(t *testing.T) {
	for _, closeBeforeCancel := range []bool{false, true} {
		name := "close_after_run_returns"
		if closeBeforeCancel {
			name = "close_waiting_on_run"
		}
		t.Run(name, func(t *testing.T) {
			s := newLifetimeFixture()
			if s == nil {
				t.Fatal("fixture allocation failed or preceding test left a live fixture")
			}
			var runDone, cancelDone, closeDone chan struct{}
			var runErr, closeErr error
			t.Cleanup(func() {
				unblockLifetimeAll()
				joined := true
				for _, done := range []chan struct{}{runDone, cancelDone, closeDone} {
					if done != nil && !lifetimeWaitDone(done) {
						t.Error("fixture goroutine did not stop during cleanup")
						joined = false
					}
				}
				if joined {
					if err := s.Close(); err != nil {
						t.Error(err)
					}
					if disposeLifetime() != 0 {
						t.Error("native fixture still active during teardown")
					}
				}
			})
			runDone = make(chan struct{})
			go func() {
				_, _, runErr = s.RunWithCapacity("fixture-command", 1)
				close(runDone)
			}()
			if rc := waitLifetimeEntered(false); rc != 0 {
				t.Fatalf("Run did not enter native fixture: wait status %d", rc)
			}
			startClose := func() {
				closeDone = make(chan struct{})
				go func() {
					closeErr = s.Close()
					close(closeDone)
				}()
			}
			if closeBeforeCancel {
				startClose()
				if !lifetimeWaitCloseDecision(t, closeDone) {
					t.Fatal("Close returned while Run was still in native code")
				}
			}
			cancelDone = make(chan struct{})
			go func() {
				s.Cancel()
				close(cancelDone)
			}()
			if rc := waitLifetimeEntered(true); rc != 0 {
				t.Fatalf("Cancel could not interrupt blocked Run: wait status %d", rc)
			}
			if !lifetimeWaitDone(runDone) {
				t.Fatal("Run did not return after native cancellation signal")
			}
			var nativeErr *Error
			if !errors.As(runErr, &nativeErr) || nativeErr.Code != 7 {
				t.Fatalf("Run error = %v, want EVLN_E_CANCELLED", runErr)
			}
			if !closeBeforeCancel {
				startClose()
			}
			lifetimeWaitCloseDecision(t, closeDone)
			before := observeLifetime()
			t.Logf("before releasing native Cancel: %+v", before)
			if before.activeCancels != 1 || before.activeRuns != 0 {
				t.Fatalf("fixture did not establish intended native schedule: %+v", before)
			}
			if before.freeCalls != 0 || before.overlappingFrees != 0 {
				t.Errorf("Close requested native destruction before Cancel returned: %+v", before)
			}
			releaseLifetimeCancel()
			if !lifetimeWaitDone(cancelDone) || !lifetimeWaitDone(closeDone) {
				t.Fatal("Cancel and Close did not finish after release")
			}
			if closeErr != nil {
				t.Fatal(closeErr)
			}
			after := observeLifetime()
			if after.freeCalls != 1 || after.overlappingFrees != 0 || after.invalidCalls != 0 || after.activeCancels != 0 {
				t.Errorf("invalid completed native lifetime: %+v", after)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s.Cancel()
			if _, err := s.PeerFingerprint(); err == nil {
				t.Error("fingerprint on closed session unexpectedly succeeded")
			}
			if final := observeLifetime(); final != after {
				t.Errorf("closed methods reached native fixture: before=%+v after=%+v", after, final)
			}
		})
	}
}

func lifetimeWaitDone(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	case <-time.After(3 * time.Second):
		return false
	}
}

// C barriers establish the interleaving. A Go 1.25 mutex-wait stack snapshot
// establishes that Close has reached its blocking point without using a sleep
// to infer non-completion. Timeouts bound failures; they are not success evidence.
// This observer is intentionally specific to the pinned Go runtime.
func lifetimeWaitCloseDecision(t *testing.T, done <-chan struct{}) bool {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	buf := make([]byte, 128<<10)
	for {
		select {
		case <-done:
			return false
		case <-deadline.C:
			t.Fatal("Close neither returned nor reached an observable mutex wait")
		default:
		}
		n := runtime.Stack(buf, true)
		if n == len(buf) {
			t.Fatal("goroutine snapshot exceeded bounded observation buffer")
		}
		for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
			header, _, _ := strings.Cut(stack, "\n")
			if strings.Contains(header, "[sync.Mutex.Lock") && strings.Contains(stack, "evelin.(*Session).Close(") {
				return true
			}
		}
		runtime.Gosched()
	}
}
