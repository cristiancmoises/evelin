// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Mandatory process-local confinement for the Forgejo archive helper.

#![cfg(target_os = "linux")]

use crate::forgejo_archive::{ArchiveContentFds, ArchiveHooks};
use landlock::{
    ABI, Access, AccessFs, PathBeneath, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};
use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};
use std::fs::File;
use std::io;

/// Disable core dumps and same-UID ptrace/proc-fd attachment, then verify the
/// kernel retained the setting. Call this before opening the Forgejo root.
pub fn set_and_verify_non_dumpable() -> io::Result<()> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(io::Error::from)?;
    if dumpable_behavior().map_err(io::Error::from)? != DumpableBehavior::NotDumpable {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Forgejo archive helper remained dumpable",
        ));
    }
    Ok(())
}

/// Production archive hook that installs one fail-closed Landlock ruleset.
///
/// Inventory needs directory membership throughout the source tree, so the
/// pinned root receives only `ReadDir`. Every included regular file receives
/// an individual inode-bound `ReadFile` rule through an identity-checked
/// `O_PATH` descriptor. No directory receives broad `ReadFile`, which keeps
/// excluded `conf`, `custom`, keys, hook configuration, and credentials
/// unreadable even if this process runs under the Forgejo UID.
#[derive(Debug, Default)]
pub struct ForgejoArchiveLandlock {
    attempted: bool,
    fully_enforced: bool,
}

impl ForgejoArchiveLandlock {
    #[cfg(test)]
    pub fn attempted(&self) -> bool {
        self.attempted
    }

    #[cfg(test)]
    pub fn fully_enforced(&self) -> bool {
        self.fully_enforced
    }
}

impl ArchiveHooks for ForgejoArchiveLandlock {
    fn requires_content_confinement(&self) -> bool {
        true
    }

    fn after_inventory(
        &mut self,
        root: &File,
        content_files: &mut ArchiveContentFds<'_>,
        checkpoint: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        checkpoint()?;
        self.attempted = true;
        let abi = ABI::V1;
        let ruleset = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))
            .map_err(|error| landlock_error("handle access", error))?;
        checkpoint()?;
        let mut ruleset = ruleset
            .create()
            .map_err(|error| landlock_error("create ruleset", error))?;
        checkpoint()?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(root, AccessFs::ReadDir))
            .map_err(|error| landlock_error("add inventory rule", error))?;

        loop {
            checkpoint()?;
            let Some(content_file) = content_files.next() else {
                break;
            };
            let content_file = content_file?;
            checkpoint()?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(content_file, AccessFs::ReadFile))
                .map_err(|error| landlock_error("add content rule", error))?;
        }

        checkpoint()?;
        let status = ruleset
            .restrict_self()
            .map_err(|error| landlock_error("restrict helper", error))?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Forgejo archive Landlock was not fully enforced",
            ));
        }
        self.fully_enforced = true;
        checkpoint()?;
        Ok(())
    }
}

fn landlock_error(label: &'static str, error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!(
        "Forgejo archive Landlock {label} failed: {error:?}"
    ))
}
