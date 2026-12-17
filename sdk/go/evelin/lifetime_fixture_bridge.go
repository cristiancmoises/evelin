//go:build evelin_lifetime_test

// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

// This bridge is enabled only for the lifetime regression build tag.
// Go does not permit import "C" directly in a _test.go file.
package evelin

/*
#cgo LDFLAGS: -pthread
#include "lifetime_fixture.h"
*/
import "C"

type lifetimeObservation struct {
	runCalls, activeRuns, cancelCalls, activeCancels int
	freeCalls, overlappingFrees, invalidCalls       int
}

func newLifetimeFixture() *Session {
	h := C.lifetime_new_session()
	if h == nil {
		return nil
	}
	return &Session{handle: h}
}

func waitLifetimeEntered(cancellation bool) int {
	var which C.int
	if cancellation {
		which = 1
	}
	return int(C.lifetime_wait_entered(which, 3000))
}

func observeLifetime() lifetimeObservation {
	o := C.lifetime_observe()
	return lifetimeObservation{
		runCalls: int(o.run_calls), activeRuns: int(o.active_runs),
		cancelCalls: int(o.cancel_calls), activeCancels: int(o.active_cancels),
		freeCalls: int(o.free_calls), overlappingFrees: int(o.overlapping_frees),
		invalidCalls: int(o.invalid_calls),
	}
}

func releaseLifetimeCancel() { C.lifetime_release_cancel() }
func unblockLifetimeAll()    { C.lifetime_unblock_all() }
func disposeLifetime() int   { return int(C.lifetime_dispose()) }
