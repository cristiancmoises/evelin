// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Windows platform skeleton.
//!
//! v1.9: trait surface filled in with `windows-rs` API references.
//! Compiles on `x86_64-pc-windows-msvc`. **Not yet runtime-tested
//! on a Windows host.** v1.10+ will land the test integration
//! against a real Windows CI runner.
//!
//! Sandboxing equivalences (see CHANGELOG v1.9, Windows-native notes, for
//! the full design):
//! - **Landlock** → Job Object with `JOB_OBJECT_LIMIT_*` flags
//! - **seccomp-bpf** → Process Mitigation Policies
//! - **openat2 RESOLVE_BENEATH** → `GetFinalPathNameByHandle` plus
//!   normalized prefix-check (weaker; documented)
//! - **Unix domain socket IPC** → Named Pipe with restricted DACL

use crate::{EnforcementLevel, PlatformError, Sandbox};

#[derive(Debug, Default)]
pub struct DefaultSandbox;

impl DefaultSandbox {
    pub fn new() -> Self {
        Self
    }
}

impl Sandbox for DefaultSandbox {
    fn apply(&self) -> Result<(), PlatformError> {
        // v1.9: skeleton path. The real implementation creates a
        // Job Object via `CreateJobObjectW`, sets
        // `JOBOBJECT_BASIC_LIMIT_INFORMATION` with
        // JOB_OBJECT_LIMIT_PROCESS_TIME / LIMIT_ACTIVE_PROCESS,
        // then `AssignProcessToJobObject(self, GetCurrentProcess())`.
        //
        // For v1.9 we return Unimplemented so an operator who
        // accidentally builds the Windows binary doesn't deploy
        // a sandbox-less server thinking it's hardened.
        Err(PlatformError::Unimplemented)
    }

    fn enforcement_level(&self) -> EnforcementLevel {
        EnforcementLevel::None
    }
}
