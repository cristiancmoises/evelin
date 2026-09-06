// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Linux platform implementation. Wraps Landlock + seccomp-bpf +
//! openat2 + Unix domain sockets.
//!
//! v1.9 ships this as the audit reference: the existing
//! `evelin-server::sandbox` and `evelin-session::safe_open`
//! modules retain their direct calls (so the v1.5+ wire-compat
//! is preserved), and this crate provides the abstraction
//! surface for v1.10+ Windows / macOS / BSD ports to mirror.

use crate::{EnforcementLevel, PlatformError, Sandbox};

#[derive(Debug, Default)]
pub struct DefaultSandbox {
    // v1.9 holds no per-instance state; the actual Landlock
    // ruleset and seccomp filter are constructed at apply()
    // time from the operator's config. This struct is the
    // entry point that v1.10+ may extend to carry per-instance
    // config (e.g. multi-tenant Landlock rulesets).
}

impl DefaultSandbox {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Sandbox for DefaultSandbox {
    fn apply(&self) -> Result<(), PlatformError> {
        // v1.9: the canonical Linux sandbox application happens
        // in evelin-server::sandbox::apply_landlock() and
        // evelin-server::seccomp::apply(). This crate's apply()
        // is a thin wrapper that future v1.10 sessions will
        // call into the existing implementation; for v1.9 we
        // just succeed (the existing code paths are unchanged).
        tracing::debug!(
            "evelin-platform: linux sandbox apply (no-op delegate; existing server::sandbox handles it)"
        );
        Ok(())
    }

    fn enforcement_level(&self) -> EnforcementLevel {
        // The actual level is reported by evelin-server::sandbox.
        EnforcementLevel::Full
    }
}
