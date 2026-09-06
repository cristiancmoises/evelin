// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! fallback stub. v1.9 ships an unimplemented sandbox so an
//! accidental fallback build doesn't deploy a sandbox-less
//! server. v1.10+ may add a real implementation against the
//! native primitives (App Sandbox / Capsicum / pledge+unveil).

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
        Err(PlatformError::Unimplemented)
    }
    fn enforcement_level(&self) -> EnforcementLevel {
        EnforcementLevel::None
    }
}
