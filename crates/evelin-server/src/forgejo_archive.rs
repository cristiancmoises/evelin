// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Deterministic, fd-relative Forgejo pax archive producer.
//!
//! The producer inventories the complete source tree before emitting bytes,
//! reopens every archived object beneath a pinned root with `openat2(2)`, and
//! requires an identical final inventory before writing the tar trailer. It
//! never reads the contents of excluded regular files.

#![cfg(target_os = "linux")]

use evelin_session::fixed_export::forgejo_policy::{
    ALLOW_ARCHIVED_SYMLINKS, INCLUDED_DATA_CHILDREN, INCLUDED_TOP_LEVEL, MAX_ARCHIVE_PATH_BYTES,
    NamespaceClass, REQUIRED_TOP_LEVEL, archive_path_is_allowed, canonical_policy_sha256,
    classify_data_child, classify_top_level,
};
use rustix::fs::{Mode, OFlags, RawDir, ResolveFlags};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const FORGEJO_ROOT: &str = "/var/lib/forgejo";
const ARCHIVER_POLICY_VERSION: &[u8] = b"evelin-forgejo-rust-pax-v3";
const BLOCK_LEN: usize = 512;
const MAX_PAX_BYTES: usize = 1024 * 1024;
const MAX_INVENTORY_ENTRIES: usize = 500_000;
const DEFAULT_MAX_CONTENT_RULES: u64 = 100_000;
const DIRECTORY_BUFFER_BYTES: usize = 64 * 1024;
const COPY_BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ArchiveLimits {
    pub max_archive_bytes: u64,
    pub max_members: u64,
    pub max_regular_bytes: u64,
    pub max_single_file_bytes: u64,
    /// Maximum exact-inode Landlock `ReadFile` rules allowed for one export.
    pub max_content_rules: u64,
}

impl ArchiveLimits {
    pub fn for_archive_bytes(max_archive_bytes: u64) -> Self {
        Self {
            max_archive_bytes,
            max_members: 250_000,
            max_regular_bytes: 40 * 1024 * 1024 * 1024,
            max_single_file_bytes: 16 * 1024 * 1024 * 1024,
            max_content_rules: DEFAULT_MAX_CONTENT_RULES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveReceipt {
    pub archive_bytes: u64,
    pub members: u64,
    pub regular_bytes: u64,
}

pub trait ArchiveOutput: Write {
    fn checkpoint(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub trait ArchiveHooks {
    /// Whether a production confinement hook must consume and authorize every
    /// inventoried regular-file descriptor before archive bytes are emitted.
    fn requires_content_confinement(&self) -> bool {
        false
    }

    fn after_inventory(
        &mut self,
        _root: &File,
        _content_files: &mut ArchiveContentFds<'_>,
        _checkpoint: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        Ok(())
    }

    fn after_regular_open(&mut self, _relative: &[u8]) -> io::Result<()> {
        Ok(())
    }

    fn before_final_rewalk(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[derive(Debug, Default)]
pub struct NoArchiveHooks;

#[cfg(test)]
impl ArchiveHooks for NoArchiveHooks {}

/// One-shot iterator of identity-checked `O_PATH` descriptors for every
/// included regular file in the initial inventory.  The production Landlock
/// hook consumes this iterator to grant `ReadFile` to exact inodes, never to a
/// broad directory containing excluded state.
///
/// Descriptors are opened lazily and transferred one at a time. The iterator
/// never retains all content descriptors, so repository object count does not
/// scale `RLIMIT_NOFILE`; kernel Landlock rule memory is separately bounded by
/// [`ArchiveLimits::max_content_rules`].
pub struct ArchiveContentFds<'a> {
    source: &'a SourceRoot,
    entries: std::vec::IntoIter<&'a InventoryEntry>,
    expected: usize,
    delivered: usize,
    failed: bool,
    exhausted: bool,
}

impl ArchiveContentFds<'_> {
    fn fully_consumed(&self) -> bool {
        self.exhausted && !self.failed && self.delivered == self.expected
    }
}

impl Iterator for ArchiveContentFds<'_> {
    type Item = io::Result<File>;

    fn next(&mut self) -> Option<Self::Item> {
        let Some(entry) = self.entries.next() else {
            self.exhausted = true;
            return None;
        };
        let result = self
            .source
            .open_path(&entry.relative, OFlags::PATH)
            .and_then(|file| {
                if Identity::from_metadata(&file.metadata()?) != entry.identity {
                    return Err(rejected(
                        "Forgejo regular identity changed before confinement",
                    ));
                }
                Ok(file)
            });
        match result {
            Ok(file) => {
                self.delivered += 1;
                Some(Ok(file))
            }
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Identity {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BindingIdentity {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}

impl BindingIdentity {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
        }
    }
}

impl Identity {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
            links: metadata.nlink(),
            size: metadata.len(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Directory,
    Regular,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InventoryEntry {
    relative: Vec<u8>,
    identity: Identity,
    kind: EntryKind,
    included: bool,
    link_target: Option<Vec<u8>>,
    directory_members: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Inventory {
    entries: BTreeMap<Vec<u8>, InventoryEntry>,
    source_uid: u32,
    source_gid: u32,
    members: u64,
    regular_bytes: u64,
    regular_files: u64,
}

struct SourceRoot {
    parent: File,
    root: File,
    root_name: OsString,
    parent_identity: BindingIdentity,
    root_identity: Identity,
    expected_uid: u32,
    expected_gid: u32,
}

impl SourceRoot {
    fn open(
        root_path: &Path,
        expected_uid: u32,
        require_root_owned_parent: bool,
    ) -> io::Result<Self> {
        if expected_uid == 0
            || !root_path.is_absolute()
            || root_path.file_name().is_none()
            || fs::canonicalize(root_path)? != root_path
        {
            return Err(rejected("Forgejo source root rejected"));
        }
        let parent_path = root_path
            .parent()
            .ok_or_else(|| rejected("Forgejo source parent rejected"))?;
        if fs::canonicalize(parent_path)? != parent_path {
            return Err(rejected("Forgejo source parent rejected"));
        }
        let parent_metadata = fs::symlink_metadata(parent_path)?;
        if !parent_metadata.is_dir()
            || (require_root_owned_parent
                && (parent_metadata.uid() != 0 || parent_metadata.mode() & 0o022 != 0))
        {
            return Err(rejected("Forgejo source parent rejected"));
        }
        let parent = rustix::fs::open(
            parent_path,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(io::Error::from)?;
        let parent_identity = BindingIdentity::from_metadata(&parent.metadata()?);
        if parent_identity != BindingIdentity::from_metadata(&parent_metadata) {
            return Err(rejected("Forgejo source parent identity changed"));
        }
        let root_name = root_path
            .file_name()
            .ok_or_else(|| rejected("Forgejo source root rejected"))?
            .to_os_string();
        let path_metadata = fs::symlink_metadata(root_path)?;
        let root = openat2_file(
            &parent,
            root_name.as_os_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        )?;
        let root_metadata = root.metadata()?;
        let root_identity = Identity::from_metadata(&root_metadata);
        let path_identity = Identity::from_metadata(&path_metadata);
        if root_identity != path_identity
            || !root_metadata.is_dir()
            || root_identity.uid != expected_uid
            || root_identity.gid == 0
            || root_identity.mode & 0o7022 != 0
        {
            return Err(rejected("Forgejo source root identity rejected"));
        }
        Ok(Self {
            parent,
            root,
            root_name,
            parent_identity,
            root_identity,
            expected_uid,
            expected_gid: root_identity.gid,
        })
    }

    fn verify_binding(&self) -> io::Result<()> {
        if BindingIdentity::from_metadata(&self.parent.metadata()?) != self.parent_identity {
            return Err(rejected("Forgejo source parent drifted"));
        }
        let reopened = openat2_file(
            &self.parent,
            self.root_name.as_os_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        )?;
        if Identity::from_metadata(&reopened.metadata()?) != self.root_identity {
            return Err(rejected("Forgejo source binding drifted"));
        }
        Ok(())
    }

    fn open_path(&self, relative: &[u8], flags: OFlags) -> io::Result<File> {
        let path = if relative.is_empty() {
            OsStr::new(".")
        } else {
            OsStr::from_bytes(relative)
        };
        openat2_file(&self.root, path, flags | OFlags::CLOEXEC | OFlags::NOFOLLOW)
    }

    fn capture_entry<O: ArchiveOutput>(
        &self,
        relative: &[u8],
        output: &mut O,
    ) -> io::Result<InventoryEntry> {
        output.checkpoint()?;
        let path_fd = self.open_path(relative, OFlags::PATH)?;
        let before = Identity::from_metadata(&path_fd.metadata()?);
        if before.device != self.root_identity.device {
            return Err(rejected("Forgejo source crossed a filesystem boundary"));
        }
        let metadata = path_fd.metadata()?;
        let kind = entry_kind(&metadata);
        let mut link_target = None;
        let mut directory_members = Vec::new();
        match kind {
            EntryKind::Directory => {
                let directory = self.open_path(relative, OFlags::RDONLY | OFlags::DIRECTORY)?;
                if Identity::from_metadata(&directory.metadata()?) != before {
                    return Err(rejected("Forgejo directory identity changed"));
                }
                directory_members = read_directory_members(&directory)?;
                if Identity::from_metadata(&directory.metadata()?) != before {
                    return Err(rejected("Forgejo directory changed while reading"));
                }
            }
            EntryKind::Symlink => {
                let target = rustix::fs::readlinkat(&path_fd, OsStr::new(""), Vec::new())
                    .map_err(io::Error::from)?;
                link_target = Some(target.into_bytes());
            }
            EntryKind::Regular | EntryKind::Other => {}
        }
        if Identity::from_metadata(&path_fd.metadata()?) != before {
            return Err(rejected("Forgejo entry changed while reading metadata"));
        }
        Ok(InventoryEntry {
            relative: relative.to_vec(),
            identity: before,
            kind,
            included: archive_path_is_allowed(relative),
            link_target,
            directory_members,
        })
    }

    fn walk<O: ArchiveOutput>(&self, output: &mut O) -> io::Result<Inventory> {
        self.verify_binding()?;
        let mut entries = BTreeMap::new();
        let mut pending = vec![Vec::<u8>::new()];
        while let Some(relative) = pending.pop() {
            if entries.len() >= MAX_INVENTORY_ENTRIES {
                return Err(rejected("Forgejo inventory entry limit exceeded"));
            }
            let entry = self.capture_entry(&relative, output)?;
            if entry.kind == EntryKind::Directory {
                for member in entry.directory_members.iter().rev() {
                    pending.push(join_relative(&relative, member)?);
                }
            }
            if entries.insert(relative, entry).is_some() {
                return Err(rejected("Forgejo inventory path duplicated"));
            }
        }
        let mut inventory = Inventory {
            entries,
            source_uid: self.expected_uid,
            source_gid: self.expected_gid,
            members: 0,
            regular_bytes: 0,
            regular_files: 0,
        };
        validate_inventory(&mut inventory)?;
        Ok(inventory)
    }
}

fn openat2_file(dir: &File, path: &OsStr, flags: OFlags) -> io::Result<File> {
    rustix::fs::openat2(
        dir,
        path,
        flags,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
    .map_err(io::Error::from)
}

fn read_directory_members(directory: &File) -> io::Result<Vec<Vec<u8>>> {
    let mut buffer = vec![MaybeUninit::<u8>::uninit(); DIRECTORY_BUFFER_BYTES];
    let mut reader = RawDir::new(directory, &mut buffer);
    let mut members = Vec::new();
    while let Some(entry) = reader.next() {
        let entry = entry.map_err(io::Error::from)?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if name.is_empty() || name.contains(&b'/') {
            return Err(rejected("Forgejo directory member rejected"));
        }
        if members.len() >= MAX_INVENTORY_ENTRIES {
            return Err(rejected("Forgejo directory membership limit exceeded"));
        }
        members.push(name.to_vec());
    }
    members.sort_unstable();
    if members.windows(2).any(|window| window[0] == window[1]) {
        return Err(rejected("Forgejo directory membership duplicated"));
    }
    Ok(members)
}

fn join_relative(parent: &[u8], child: &[u8]) -> io::Result<Vec<u8>> {
    let length = parent
        .len()
        .checked_add(usize::from(!parent.is_empty()))
        .and_then(|length| length.checked_add(child.len()))
        .ok_or_else(|| rejected("Forgejo path length overflow"))?;
    if length > MAX_ARCHIVE_PATH_BYTES {
        return Err(rejected("Forgejo path length limit exceeded"));
    }
    let mut result = Vec::with_capacity(length);
    result.extend_from_slice(parent);
    if !parent.is_empty() {
        result.push(b'/');
    }
    result.extend_from_slice(child);
    Ok(result)
}

fn entry_kind(metadata: &Metadata) -> EntryKind {
    if metadata.is_dir() {
        EntryKind::Directory
    } else if metadata.is_file() {
        EntryKind::Regular
    } else if metadata.file_type().is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::Other
    }
}

fn validate_inventory(inventory: &mut Inventory) -> io::Result<()> {
    let root = inventory
        .entries
        .get(b"".as_slice())
        .ok_or_else(|| rejected("Forgejo inventory root absent"))?;
    if root.kind != EntryKind::Directory
        || root.identity.uid != inventory.source_uid
        || root.identity.gid != inventory.source_gid
    {
        return Err(rejected("Forgejo inventory root rejected"));
    }
    validate_namespaces(inventory)?;

    let mut aliases = HashMap::<(u64, u64), Vec<&InventoryEntry>>::new();
    let mut members = 0u64;
    let mut regular_bytes = 0u64;
    let mut regular_files = 0u64;
    for entry in inventory.entries.values() {
        if matches!(entry.kind, EntryKind::Regular | EntryKind::Symlink) {
            aliases
                .entry((entry.identity.device, entry.identity.inode))
                .or_default()
                .push(entry);
        }
        if !entry.included {
            continue;
        }
        validate_archive_path(&entry.relative)?;
        if entry.kind == EntryKind::Other
            || (entry.kind == EntryKind::Symlink && !ALLOW_ARCHIVED_SYMLINKS)
            || entry.identity.uid != inventory.source_uid
            || entry.identity.gid != inventory.source_gid
            || (entry.kind != EntryKind::Symlink && entry.identity.mode & 0o7022 != 0)
        {
            return Err(rejected("Forgejo archived entry identity rejected"));
        }
        if !fits_octal(u64::from(entry.identity.uid), 8)
            || !fits_octal(u64::from(entry.identity.gid), 8)
        {
            return Err(rejected("Forgejo archived owner does not fit ustar"));
        }
        members = members
            .checked_add(1)
            .ok_or_else(|| rejected("Forgejo member count overflow"))?;
        if entry.kind == EntryKind::Regular {
            regular_files = regular_files
                .checked_add(1)
                .ok_or_else(|| rejected("Forgejo regular file count overflow"))?;
            regular_bytes = regular_bytes
                .checked_add(entry.identity.size)
                .ok_or_else(|| rejected("Forgejo regular byte count overflow"))?;
        }
    }
    for entries in aliases.values() {
        if !entries.iter().any(|entry| entry.included) {
            continue;
        }
        if entries.iter().any(|entry| !entry.included)
            || entries[0].identity.links
                != u64::try_from(entries.len())
                    .map_err(|_| rejected("Forgejo hardlink count overflow"))?
        {
            return Err(rejected(
                "Forgejo included entry has an untrusted hardlink alias",
            ));
        }
    }
    for entry in inventory.entries.values().filter(|entry| entry.included) {
        if entry.kind == EntryKind::Symlink {
            let target = entry
                .link_target
                .as_deref()
                .ok_or_else(|| rejected("Forgejo symlink target absent"))?;
            validate_symlink_target(&entry.relative, target, inventory)?;
        }
    }
    inventory.members = members;
    inventory.regular_bytes = regular_bytes;
    inventory.regular_files = regular_files;
    Ok(())
}

fn validate_namespaces(inventory: &Inventory) -> io::Result<()> {
    let root_members = &inventory
        .entries
        .get(b"".as_slice())
        .ok_or_else(|| rejected("Forgejo inventory root absent"))?
        .directory_members;
    for member in root_members {
        if classify_top_level(member) == NamespaceClass::Unknown {
            return Err(rejected("Forgejo root contains an unclassified member"));
        }
    }
    for required in INCLUDED_TOP_LEVEL {
        require_directory(inventory, required)?;
    }
    for required in REQUIRED_TOP_LEVEL {
        require_directory(inventory, required)?;
    }
    let data = inventory
        .entries
        .get(b"data".as_slice())
        .ok_or_else(|| rejected("Forgejo data root absent"))?;
    for member in &data.directory_members {
        if classify_data_child(member) == NamespaceClass::Unknown {
            return Err(rejected("Forgejo data contains an unclassified member"));
        }
    }
    for child in INCLUDED_DATA_CHILDREN {
        let mut path = b"data/".to_vec();
        path.extend_from_slice(child);
        require_directory(inventory, &path)?;
    }
    Ok(())
}

fn require_directory(inventory: &Inventory, path: &[u8]) -> io::Result<()> {
    let entry = inventory
        .entries
        .get(path)
        .ok_or_else(|| rejected("required Forgejo directory absent"))?;
    if entry.kind != EntryKind::Directory || !entry.included {
        return Err(rejected("required Forgejo directory rejected"));
    }
    Ok(())
}

fn validate_archive_path(path: &[u8]) -> io::Result<()> {
    if !archive_path_is_allowed(path) {
        return Err(rejected("Forgejo archive path rejected"));
    }
    Ok(())
}

fn validate_symlink_target(path: &[u8], target: &[u8], inventory: &Inventory) -> io::Result<()> {
    if target.is_empty()
        || target.len() > MAX_ARCHIVE_PATH_BYTES
        || target.starts_with(b"/")
        || target.iter().any(|byte| byte.is_ascii_control())
    {
        return Err(rejected("Forgejo symlink target rejected"));
    }
    let mut resolved: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
    resolved.pop();
    for component in target.split(|byte| *byte == b'/') {
        match component {
            b"" | b"." => {}
            b".." => {
                if resolved.pop().is_none() {
                    return Err(rejected("Forgejo symlink escapes archive root"));
                }
            }
            value => resolved.push(value),
        }
    }
    if resolved.is_empty() {
        return Err(rejected("Forgejo symlink target rejected"));
    }
    let mut normalized = Vec::new();
    for (index, component) in resolved.iter().enumerate() {
        if index != 0 {
            normalized.push(b'/');
        }
        normalized.extend_from_slice(component);
    }
    let target_entry = inventory
        .entries
        .get(&normalized)
        .ok_or_else(|| rejected("Forgejo symlink target is absent"))?;
    if !target_entry.included {
        return Err(rejected("Forgejo symlink target is excluded"));
    }
    Ok(())
}

struct BudgetOutput<'a, O> {
    inner: &'a mut O,
    written: u64,
    maximum: u64,
}

impl<O: ArchiveOutput> BudgetOutput<'_, O> {
    fn checkpoint(&mut self) -> io::Result<()> {
        self.inner.checkpoint()
    }
}

impl<O: ArchiveOutput> Write for BudgetOutput<'_, O> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = u64::try_from(bytes.len())
            .map_err(|_| rejected("Forgejo archive byte count overflow"))?;
        let total = self
            .written
            .checked_add(length)
            .filter(|total| *total <= self.maximum)
            .ok_or_else(|| rejected("Forgejo archive byte limit exceeded"))?;
        self.inner.write_all(bytes)?;
        self.written = total;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub fn export_archive<O: ArchiveOutput, H: ArchiveHooks>(
    root_path: &Path,
    source_owner_uid: u32,
    require_root_owned_parent: bool,
    output: &mut O,
    hooks: &mut H,
    limits: ArchiveLimits,
) -> io::Result<ArchiveReceipt> {
    if limits.max_archive_bytes < (BLOCK_LEN * 2) as u64
        || limits.max_members == 0
        || limits.max_regular_bytes == 0
        || limits.max_single_file_bytes == 0
        || limits.max_content_rules == 0
        || limits.max_content_rules > limits.max_members
        || limits.max_single_file_bytes > limits.max_regular_bytes
    {
        return Err(rejected("Forgejo archive limits rejected"));
    }
    let source = SourceRoot::open(root_path, source_owner_uid, require_root_owned_parent)?;
    let mut budget = BudgetOutput {
        inner: output,
        written: 0,
        maximum: limits.max_archive_bytes,
    };
    let inventory = source.walk(budget.inner)?;
    if inventory.members > limits.max_members
        || inventory.regular_bytes > limits.max_regular_bytes
        || inventory.regular_files > limits.max_content_rules
        || inventory.entries.values().any(|entry| {
            entry.included
                && entry.kind == EntryKind::Regular
                && entry.identity.size > limits.max_single_file_bytes
        })
    {
        return Err(rejected("Forgejo archive content limits exceeded"));
    }
    let content_entries: Vec<&InventoryEntry> = inventory
        .entries
        .values()
        .filter(|entry| entry.included && entry.kind == EntryKind::Regular)
        .collect();
    let mut content_files = ArchiveContentFds {
        source: &source,
        expected: content_entries.len(),
        entries: content_entries.into_iter(),
        delivered: 0,
        failed: false,
        exhausted: false,
    };
    budget.checkpoint()?;
    {
        let mut checkpoint = || budget.checkpoint();
        hooks.after_inventory(&source.root, &mut content_files, &mut checkpoint)?;
    }
    if hooks.requires_content_confinement() && !content_files.fully_consumed() {
        return Err(rejected(
            "Forgejo content confinement omitted an inventoried file",
        ));
    }
    budget.checkpoint()?;
    source.verify_binding()?;

    let mut member_index = 0u64;
    for entry in inventory.entries.values().filter(|entry| entry.included) {
        budget.checkpoint()?;
        emit_inventory_entry(&source, entry, member_index, &mut budget, hooks)?;
        member_index = member_index
            .checked_add(1)
            .ok_or_else(|| rejected("Forgejo archive member index overflow"))?;
    }
    hooks.before_final_rewalk()?;
    let final_inventory = source.walk(budget.inner)?;
    if final_inventory != inventory {
        return Err(rejected("Forgejo source changed during archive generation"));
    }
    budget.write_all(&[0u8; BLOCK_LEN * 2])?;
    budget.flush()?;
    Ok(ArchiveReceipt {
        archive_bytes: budget.written,
        members: inventory.members,
        regular_bytes: inventory.regular_bytes,
    })
}

fn emit_inventory_entry<O: ArchiveOutput, H: ArchiveHooks>(
    source: &SourceRoot,
    entry: &InventoryEntry,
    index: u64,
    output: &mut BudgetOutput<'_, O>,
    hooks: &mut H,
) -> io::Result<()> {
    match entry.kind {
        EntryKind::Directory => {
            if source.capture_entry(&entry.relative, output.inner)? != *entry {
                return Err(rejected(
                    "Forgejo directory changed before archive emission",
                ));
            }
            emit_headers(entry, index, output)?;
        }
        EntryKind::Symlink => {
            if source.capture_entry(&entry.relative, output.inner)? != *entry {
                return Err(rejected("Forgejo symlink changed before archive emission"));
            }
            emit_headers(entry, index, output)?;
        }
        EntryKind::Regular => {
            let mut file = source.open_path(&entry.relative, OFlags::RDONLY)?;
            if Identity::from_metadata(&file.metadata()?) != entry.identity {
                return Err(rejected("Forgejo regular file changed before reading"));
            }
            emit_headers(entry, index, output)?;
            hooks.after_regular_open(&entry.relative)?;
            let mut remaining = entry.identity.size;
            let mut buffer = vec![0u8; COPY_BUFFER_BYTES];
            while remaining != 0 {
                output.checkpoint()?;
                let take = usize::try_from(remaining.min(buffer.len() as u64))
                    .map_err(|_| rejected("Forgejo regular read length overflow"))?;
                file.read_exact(&mut buffer[..take])?;
                output.write_all(&buffer[..take])?;
                remaining -= take as u64;
            }
            let mut trailing = [0u8; 1];
            if file.read(&mut trailing)? != 0
                || Identity::from_metadata(&file.metadata()?) != entry.identity
                || source.capture_entry(&entry.relative, output.inner)? != *entry
            {
                return Err(rejected("Forgejo regular file changed while reading"));
            }
            write_padding(output, entry.identity.size)?;
        }
        EntryKind::Other => return Err(rejected("Forgejo special entry reached emitter")),
    }
    Ok(())
}

fn emit_headers<O: ArchiveOutput>(
    entry: &InventoryEntry,
    index: u64,
    output: &mut BudgetOutput<'_, O>,
) -> io::Result<()> {
    let pax = pax_payload(entry)?;
    if pax.len() > MAX_PAX_BYTES {
        return Err(rejected("Forgejo pax metadata limit exceeded"));
    }
    let pax_name = format!("PaxHeaders/{index:016x}");
    let pax_header = tar_header(
        pax_name.as_bytes(),
        b'x',
        0o600,
        entry.identity.uid,
        entry.identity.gid,
        u64::try_from(pax.len()).map_err(|_| rejected("Forgejo pax length overflow"))?,
        0,
    )?;
    output.write_all(&pax_header)?;
    output.write_all(&pax)?;
    write_padding(
        output,
        u64::try_from(pax.len()).map_err(|_| rejected("Forgejo pax length overflow"))?,
    )?;

    let file_name = format!("PaxFiles/{index:016x}");
    let type_flag = match entry.kind {
        EntryKind::Directory => b'5',
        EntryKind::Regular => b'0',
        EntryKind::Symlink => b'2',
        EntryKind::Other => return Err(rejected("Forgejo special entry reached header emitter")),
    };
    let raw_size = if type_flag == b'0' && fits_octal(entry.identity.size, 12) {
        entry.identity.size
    } else {
        0
    };
    let raw_mtime = u64::try_from(entry.identity.modified_seconds)
        .ok()
        .filter(|value| fits_octal(*value, 12))
        .unwrap_or(0);
    let header = tar_header(
        file_name.as_bytes(),
        type_flag,
        u64::from(entry.identity.mode & 0o7777),
        entry.identity.uid,
        entry.identity.gid,
        raw_size,
        raw_mtime,
    )?;
    output.write_all(&header)
}

fn pax_payload(entry: &InventoryEntry) -> io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    append_pax_record(&mut payload, b"path", &entry.relative)?;
    if let Some(target) = &entry.link_target {
        append_pax_record(&mut payload, b"linkpath", target)?;
    }
    let logical_size = if entry.kind == EntryKind::Regular {
        entry.identity.size
    } else {
        0
    };
    append_pax_record(&mut payload, b"size", logical_size.to_string().as_bytes())?;
    let mtime = format!(
        "{}.{:09}",
        entry.identity.modified_seconds, entry.identity.modified_nanoseconds
    );
    append_pax_record(&mut payload, b"mtime", mtime.as_bytes())?;
    Ok(payload)
}

fn append_pax_record(payload: &mut Vec<u8>, key: &[u8], value: &[u8]) -> io::Result<()> {
    let body = key
        .len()
        .checked_add(1)
        .and_then(|length| length.checked_add(value.len()))
        .and_then(|length| length.checked_add(1))
        .ok_or_else(|| rejected("Forgejo pax record length overflow"))?;
    let mut length = body
        .checked_add(2)
        .ok_or_else(|| rejected("Forgejo pax record length overflow"))?;
    loop {
        let next = body
            .checked_add(length.to_string().len())
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| rejected("Forgejo pax record length overflow"))?;
        if next == length {
            break;
        }
        length = next;
    }
    payload.extend_from_slice(length.to_string().as_bytes());
    payload.push(b' ');
    payload.extend_from_slice(key);
    payload.push(b'=');
    payload.extend_from_slice(value);
    payload.push(b'\n');
    Ok(())
}

fn tar_header(
    name: &[u8],
    type_flag: u8,
    mode: u64,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: u64,
) -> io::Result<[u8; BLOCK_LEN]> {
    if name.is_empty() || name.len() > 100 {
        return Err(rejected("Forgejo physical tar name rejected"));
    }
    let mut header = [0u8; BLOCK_LEN];
    header[..name.len()].copy_from_slice(name);
    write_octal(&mut header[100..108], mode)?;
    write_octal(&mut header[108..116], u64::from(uid))?;
    write_octal(&mut header[116..124], u64::from(gid))?;
    write_octal(&mut header[124..136], size)?;
    write_octal(&mut header[136..148], mtime)?;
    header[148..156].fill(b' ');
    header[156] = type_flag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    let checksum = format!("{checksum:06o}\0 ");
    if checksum.len() != 8 {
        return Err(rejected("Forgejo tar checksum overflow"));
    }
    header[148..156].copy_from_slice(checksum.as_bytes());
    Ok(header)
}

fn write_octal(field: &mut [u8], value: u64) -> io::Result<()> {
    if !fits_octal(value, field.len()) {
        return Err(rejected("Forgejo ustar numeric field overflow"));
    }
    let digits = field
        .len()
        .checked_sub(1)
        .ok_or_else(|| rejected("Forgejo ustar field rejected"))?;
    let encoded = format!("{value:0digits$o}");
    if encoded.len() != digits {
        return Err(rejected("Forgejo ustar numeric field rejected"));
    }
    field[..digits].copy_from_slice(encoded.as_bytes());
    field[digits] = 0;
    Ok(())
}

fn fits_octal(value: u64, field_len: usize) -> bool {
    let Some(digits) = field_len.checked_sub(1) else {
        return false;
    };
    let Some(bits) = digits.checked_mul(3) else {
        return false;
    };
    bits >= 64 || value < (1u64 << bits)
}

fn write_padding<O: ArchiveOutput>(output: &mut BudgetOutput<'_, O>, size: u64) -> io::Result<()> {
    let padding = (BLOCK_LEN as u64 - size % BLOCK_LEN as u64) % BLOCK_LEN as u64;
    let padding = usize::try_from(padding).map_err(|_| rejected("Forgejo padding overflow"))?;
    output.write_all(&[0u8; BLOCK_LEN][..padding])
}

pub fn update_definition_hash(digest: &mut Sha256) {
    digest.update(b"\0archive-policy\0");
    digest.update(ARCHIVER_POLICY_VERSION);
    digest.update(b"\0canonical-path-policy-sha256\0");
    digest.update(canonical_policy_sha256());
    digest.update(b"\0max-pax-bytes\0");
    digest.update((MAX_PAX_BYTES as u64).to_be_bytes());
    digest.update(b"\0max-inventory-entries\0");
    digest.update((MAX_INVENTORY_ENTRIES as u64).to_be_bytes());
    digest.update(b"\0default-max-content-rules\0");
    digest.update(DEFAULT_MAX_CONTENT_RULES.to_be_bytes());
}

fn rejected(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use evelin_session::fixed_export::forgejo_policy::{IGNORED_DATA_CHILDREN, IGNORED_TOP_LEVEL};
    use evelin_session::fixed_export::forgejo_tar::{ForgejoTarLimits, validate_forgejo_tar};
    use std::fs::OpenOptions;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    #[derive(Default)]
    struct VecOutput(Vec<u8>);

    impl Write for VecOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl ArchiveOutput for VecOutput {}

    fn fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        for name in INCLUDED_TOP_LEVEL {
            fs::create_dir(root.path().join(OsStr::from_bytes(name))).unwrap();
        }
        for name in IGNORED_TOP_LEVEL {
            let path = root.path().join(OsStr::from_bytes(name));
            if name.starts_with(b".") {
                fs::write(path, b"ignored").unwrap();
            } else {
                fs::create_dir(path).unwrap();
            }
        }
        for name in INCLUDED_DATA_CHILDREN {
            fs::create_dir(root.path().join("data").join(OsStr::from_bytes(name))).unwrap();
        }
        for name in IGNORED_DATA_CHILDREN {
            let path = root.path().join("data").join(OsStr::from_bytes(name));
            if name.starts_with(b"forgejo.db") {
                fs::write(path, b"ignored sqlite fixture").unwrap();
            } else {
                fs::create_dir(path).unwrap();
            }
        }
        let safe = root.path().join("data/attachments/safe-object");
        fs::write(&safe, b"safe").unwrap();
        fs::set_permissions(&safe, fs::Permissions::from_mode(0o640)).unwrap();
        root
    }

    fn export_with_hooks<H: ArchiveHooks>(root: &Path, hooks: &mut H) -> io::Result<Vec<u8>> {
        let uid = fs::metadata(root)?.uid();
        let mut output = VecOutput::default();
        export_archive(
            root,
            uid,
            false,
            &mut output,
            hooks,
            ArchiveLimits::for_archive_bytes(64 * 1024 * 1024),
        )?;
        Ok(output.0)
    }

    #[test]
    fn deterministic_archive_is_accepted_and_excludes_sensitive_state() {
        let root = fixture();
        let config = root
            .path()
            .join("forgejo-repositories/alice/example.git/config");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(config, b"must remain excluded").unwrap();
        let first = export_with_hooks(root.path(), &mut NoArchiveHooks).unwrap();
        let second = export_with_hooks(root.path(), &mut NoArchiveHooks).unwrap();
        assert_eq!(first, second);
        let receipt = validate_forgejo_tar(
            &mut std::io::Cursor::new(&first),
            ForgejoTarLimits::default(),
        )
        .unwrap();
        assert!(receipt.members > 0);
        assert_eq!(receipt.regular_bytes, 4);
        for excluded in [
            b"path=conf".as_slice(),
            b"path=custom".as_slice(),
            b"path=jwt".as_slice(),
            b"example.git/config".as_slice(),
            b"must remain excluded".as_slice(),
        ] {
            assert!(
                !first
                    .windows(excluded.len())
                    .any(|window| window == excluded)
            );
        }
    }

    #[test]
    fn long_pax_paths_roundtrip_through_the_shared_parser() {
        let root = fixture();
        let long_name = "p".repeat(180);
        fs::write(
            root.path().join("data/attachments").join(long_name),
            b"long-path-payload",
        )
        .unwrap();
        let archive = export_with_hooks(root.path(), &mut NoArchiveHooks).unwrap();
        validate_forgejo_tar(
            &mut std::io::Cursor::new(archive),
            ForgejoTarLimits::default(),
        )
        .unwrap();
    }

    #[test]
    fn included_symlink_is_rejected_by_default_policy() {
        let root = fixture();
        symlink(
            "safe-object",
            root.path().join("data/attachments/safe-link"),
        )
        .unwrap();
        assert!(export_with_hooks(root.path(), &mut NoArchiveHooks).is_err());
    }

    #[test]
    fn included_hardlinks_are_encoded_as_independent_regular_members() {
        let root = fixture();
        fs::hard_link(
            root.path().join("data/attachments/safe-object"),
            root.path().join("data/attachments/safe-alias"),
        )
        .unwrap();
        let archive = export_with_hooks(root.path(), &mut NoArchiveHooks).unwrap();
        let receipt = validate_forgejo_tar(
            &mut std::io::Cursor::new(archive),
            ForgejoTarLimits::default(),
        )
        .unwrap();
        assert_eq!(receipt.regular_bytes, 8);
    }

    struct AfterInventory<F>(Option<F>);

    impl<F: FnOnce() -> io::Result<()>> ArchiveHooks for AfterInventory<F> {
        fn after_inventory(
            &mut self,
            _root: &File,
            _content_files: &mut ArchiveContentFds<'_>,
            _checkpoint: &mut dyn FnMut() -> io::Result<()>,
        ) -> io::Result<()> {
            self.0.take().ok_or_else(|| rejected("test hook reused"))?()
        }
    }

    #[test]
    fn replacement_after_inventory_is_rejected() {
        let root = fixture();
        let safe = root.path().join("data/attachments/safe-object");
        let old = root.path().join("data/attachments/old-object");
        let mut hook = AfterInventory(Some(move || {
            fs::rename(&safe, &old)?;
            fs::write(&safe, b"evil")
        }));
        assert!(export_with_hooks(root.path(), &mut hook).is_err());
    }

    #[test]
    fn transient_hardlink_after_inventory_is_rejected() {
        let root = fixture();
        let safe = root.path().join("data/attachments/safe-object");
        let alias = root.path().join("data/attachments/transient-alias");
        let mut hook = AfterInventory(Some(move || {
            fs::hard_link(&safe, &alias)?;
            fs::remove_file(alias)
        }));
        assert!(export_with_hooks(root.path(), &mut hook).is_err());
    }

    struct BeforeFinal<F>(Option<F>);

    impl<F: FnOnce() -> io::Result<()>> ArchiveHooks for BeforeFinal<F> {
        fn before_final_rewalk(&mut self) -> io::Result<()> {
            self.0.take().ok_or_else(|| rejected("test hook reused"))?()
        }
    }

    #[test]
    fn transient_add_remove_before_final_rewalk_is_rejected() {
        let root = fixture();
        let transient = root.path().join("data/attachments/transient-object");
        let mut hook = BeforeFinal(Some(move || {
            fs::write(&transient, b"transient")?;
            fs::remove_file(transient)
        }));
        assert!(export_with_hooks(root.path(), &mut hook).is_err());
    }

    struct ModifyAfterOpen {
        path: PathBuf,
        fired: bool,
    }

    impl ArchiveHooks for ModifyAfterOpen {
        fn after_regular_open(&mut self, relative: &[u8]) -> io::Result<()> {
            if relative == b"data/attachments/safe-object" && !self.fired {
                self.fired = true;
                let mut file = OpenOptions::new().write(true).open(&self.path)?;
                file.write_all(b"evil")?;
                file.sync_all()?;
            }
            Ok(())
        }
    }

    #[test]
    fn in_place_modify_during_read_is_rejected() {
        let root = fixture();
        let mut hook = ModifyAfterOpen {
            path: root.path().join("data/attachments/safe-object"),
            fired: false,
        };
        assert!(export_with_hooks(root.path(), &mut hook).is_err());
        assert!(hook.fired);
    }

    #[derive(Default)]
    struct IncompleteConfinement;

    impl ArchiveHooks for IncompleteConfinement {
        fn requires_content_confinement(&self) -> bool {
            true
        }
    }

    #[test]
    fn mandatory_confinement_cannot_omit_inventoried_content() {
        let root = fixture();
        assert!(export_with_hooks(root.path(), &mut IncompleteConfinement).is_err());
    }

    #[derive(Default)]
    struct FailAfterOneContentFd;

    impl ArchiveHooks for FailAfterOneContentFd {
        fn requires_content_confinement(&self) -> bool {
            true
        }

        fn after_inventory(
            &mut self,
            _root: &File,
            content_files: &mut ArchiveContentFds<'_>,
            _checkpoint: &mut dyn FnMut() -> io::Result<()>,
        ) -> io::Result<()> {
            let _ = content_files
                .next()
                .ok_or_else(|| rejected("test content descriptor absent"))??;
            Err(rejected("synthetic confinement failure"))
        }
    }

    #[test]
    fn confinement_must_finish_before_any_archive_byte() {
        let root = fixture();
        let uid = fs::metadata(root.path()).unwrap().uid();
        let mut output = VecOutput::default();
        let result = export_archive(
            root.path(),
            uid,
            false,
            &mut output,
            &mut FailAfterOneContentFd,
            ArchiveLimits::for_archive_bytes(64 * 1024 * 1024),
        );
        assert!(result.is_err());
        assert!(output.0.is_empty());
    }

    #[test]
    fn cancellation_at_confinement_entry_opens_no_content_fd() {
        use crate::forgejo_export_sandbox::{ForgejoArchiveLandlock, set_and_verify_non_dumpable};
        use std::cell::Cell;
        use std::os::unix::fs::OpenOptionsExt;
        use std::process::{Command, Output, Stdio};
        use std::rc::Rc;
        use std::time::{Duration, Instant};

        const ROOT_ENV: &str = "EVELIN_FORGEJO_CONFINEMENT_CHECKPOINT_ROOT";
        const MODE_ENV: &str = "EVELIN_FORGEJO_CONFINEMENT_CHECKPOINT_MODE";
        const OBSERVATION: &str = "EVELIN_FORGEJO_CONFINEMENT_OBSERVATION ";
        const LOG_LIMIT: u64 = 16 * 1024;

        struct CheckpointOutput {
            bytes: VecOutput,
            at_confinement: Rc<Cell<bool>>,
            cancel: bool,
        }

        impl Write for CheckpointOutput {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.bytes.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.bytes.flush()
            }
        }

        impl ArchiveOutput for CheckpointOutput {
            fn checkpoint(&mut self) -> io::Result<()> {
                if self.cancel && self.at_confinement.get() {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "test cancellation at confinement entry",
                    ));
                }
                Ok(())
            }
        }

        struct ObservedLandlock {
            inner: ForgejoArchiveLandlock,
            at_confinement: Rc<Cell<bool>>,
            delivered: usize,
            consumed: bool,
        }

        impl ArchiveHooks for ObservedLandlock {
            fn requires_content_confinement(&self) -> bool {
                true
            }

            fn after_inventory(
                &mut self,
                root: &File,
                content_files: &mut ArchiveContentFds<'_>,
                checkpoint: &mut dyn FnMut() -> io::Result<()>,
            ) -> io::Result<()> {
                self.at_confinement.set(true);
                let result = self.inner.after_inventory(root, content_files, checkpoint);
                self.delivered = content_files.delivered;
                self.consumed = content_files.fully_consumed();
                result
            }
        }

        if let Some(root) = std::env::var_os(ROOT_ENV) {
            let mode = std::env::var(MODE_ENV).expect("child mode must be explicit");
            assert!(mode == "healthy" || mode == "cancel");
            let root = PathBuf::from(root);
            set_and_verify_non_dumpable().expect("child must disable dumps before source access");
            let metadata = fs::metadata(&root).expect("child fixture root");
            assert_ne!(
                metadata.uid(),
                0,
                "real Landlock control needs a non-root UID"
            );
            assert_ne!(
                metadata.gid(),
                0,
                "real Landlock control needs a non-root GID"
            );
            let baseline = if mode == "healthy" {
                Some(export_with_hooks(&root, &mut NoArchiveHooks).expect("healthy baseline"))
            } else {
                None
            };
            let at_confinement = Rc::new(Cell::new(false));
            let mut output = CheckpointOutput {
                bytes: VecOutput::default(),
                at_confinement: Rc::clone(&at_confinement),
                cancel: mode == "cancel",
            };
            let mut hooks = ObservedLandlock {
                inner: ForgejoArchiveLandlock::default(),
                at_confinement,
                delivered: 0,
                consumed: false,
            };
            let result = export_archive(
                &root,
                metadata.uid(),
                false,
                &mut output,
                &mut hooks,
                ArchiveLimits::for_archive_bytes(1024 * 1024),
            );
            let error_kind = result
                .as_ref()
                .err()
                .map(|error| format!("{:?}", error.kind()))
                .unwrap_or_else(|| "none".to_owned());
            let exact = baseline.as_ref() == Some(&output.bytes.0);
            let validated = validate_forgejo_tar(
                &mut std::io::Cursor::new(&output.bytes.0),
                ForgejoTarLimits::default(),
            )
            .is_ok_and(|receipt| receipt.regular_bytes == 11);
            let contents = mode == "healthy"
                && fs::read(root.join("data/attachments/first"))
                    .is_ok_and(|bytes| bytes == b"first")
                && fs::read(root.join("data/attachments/second"))
                    .is_ok_and(|bytes| bytes == b"second");
            println!(
                "{OBSERVATION}mode={mode} delivered={} consumed={} attempted={} enforced={} error={error_kind} bytes={} exact={exact} validated={validated} contents={contents}",
                hooks.delivered,
                hooks.consumed,
                hooks.inner.attempted(),
                hooks.inner.fully_enforced(),
                output.bytes.0.len(),
            );
            if mode == "healthy" {
                assert!(result.is_ok(), "real Landlock healthy export: {error_kind}");
                assert!(hooks.inner.fully_enforced());
                assert_eq!(hooks.delivered, 2);
                assert!(hooks.consumed && exact && validated && contents);
            }
            return;
        }

        fn read_log(path: &Path) -> io::Result<Vec<u8>> {
            let file = File::open(path)?;
            if file.metadata()?.len() > LOG_LIMIT {
                return Err(io::Error::other("child log exceeded fixture bound"));
            }
            let mut bytes = Vec::new();
            file.take(LOG_LIMIT + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > LOG_LIMIT {
                return Err(io::Error::other("child log grew beyond fixture bound"));
            }
            Ok(bytes)
        }

        fn run_child(root: &Path, logs: &Path, mode: &str) -> io::Result<Output> {
            let stdout_path = logs.join(format!("{mode}.stdout"));
            let stderr_path = logs.join(format!("{mode}.stderr"));
            let log = |path: &Path| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
            };
            let module = module_path!()
                .split_once("::")
                .map_or(module_path!(), |(_, module)| module);
            let mut command = Command::new(std::env::current_exe()?);
            command
                .args([
                    "--exact",
                    &format!("{module}::cancellation_at_confinement_entry_opens_no_content_fd"),
                    "--nocapture",
                ])
                .env_clear()
                .env(ROOT_ENV, root)
                .env(MODE_ENV, mode)
                .env("RUST_BACKTRACE", "0")
                .env("RUST_TEST_THREADS", "1")
                .stdin(Stdio::null())
                .stdout(log(&stdout_path)?)
                .stderr(log(&stderr_path)?);
            if let Some(library_path) = std::env::var_os("LD_LIBRARY_PATH") {
                command.env("LD_LIBRARY_PATH", library_path);
            }
            let mut child = command.spawn()?;
            let deadline = Instant::now() + Duration::from_secs(10);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    result => {
                        let killed = child.kill();
                        let reaped = child.wait();
                        return Err(io::Error::other(format!(
                            "child deadline/poll failure: {result:?}; kill={killed:?}; reap={reaped:?}"
                        )));
                    }
                }
            };
            Ok(Output {
                status,
                stdout: read_log(&stdout_path)?,
                stderr: read_log(&stderr_path)?,
            })
        }

        let root = tempfile::tempdir().unwrap();
        let logs = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(logs.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for name in INCLUDED_TOP_LEVEL {
            let path = root.path().join(OsStr::from_bytes(name));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for name in INCLUDED_DATA_CHILDREN {
            let path = root.path().join("data").join(OsStr::from_bytes(name));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for (name, contents) in [
            ("first", b"first".as_slice()),
            ("second", b"second".as_slice()),
        ] {
            let path = root.path().join("data/attachments").join(name);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(contents).unwrap();
        }
        let healthy = run_child(root.path(), logs.path(), "healthy");
        let cancelled = run_child(root.path(), logs.path(), "cancel");
        let root_cleanup = root.close();
        let log_cleanup = logs.close();
        assert!(
            root_cleanup.is_ok() && log_cleanup.is_ok(),
            "fixture cleanup must finish"
        );
        let healthy = healthy.expect("bounded healthy Landlock child");
        let cancelled = cancelled.expect("bounded cancellation Landlock child");
        assert!(healthy.status.success(), "healthy child: {healthy:?}");
        assert!(
            cancelled.status.success(),
            "cancellation child: {cancelled:?}"
        );
        let healthy_stdout = String::from_utf8(healthy.stdout).unwrap();
        assert_eq!(healthy_stdout.matches(OBSERVATION).count(), 1);
        let healthy_observation = healthy_stdout
            .split_once(OBSERVATION)
            .and_then(|(_, remainder)| remainder.lines().next())
            .expect("healthy real-Landlock observation");
        assert!(
            healthy_observation
                .contains("delivered=2 consumed=true attempted=true enforced=true error=none ")
        );
        assert!(healthy_observation.ends_with("exact=true validated=true contents=true"));
        let cancelled_stdout = String::from_utf8(cancelled.stdout).unwrap();
        assert_eq!(cancelled_stdout.matches(OBSERVATION).count(), 1);
        let cancelled_observation = cancelled_stdout
            .split_once(OBSERVATION)
            .and_then(|(_, remainder)| remainder.lines().next())
            .expect("cancellation observation");
        assert!(cancelled_observation.contains("error=BrokenPipe bytes=0 "));
        assert!(
            cancelled_observation.contains("delivered=0 consumed=false ")
                && cancelled_observation.contains("enforced=false "),
            "cancellation at confinement entry opened content descriptors or installed confinement: {cancelled_observation}"
        );
    }

    #[test]
    fn content_rule_cap_fails_before_confinement_or_output() {
        let root = fixture();
        fs::hard_link(
            root.path().join("data/attachments/safe-object"),
            root.path().join("data/attachments/safe-alias"),
        )
        .unwrap();
        let uid = fs::metadata(root.path()).unwrap().uid();
        let mut output = VecOutput::default();
        let mut limits = ArchiveLimits::for_archive_bytes(64 * 1024 * 1024);
        limits.max_content_rules = 1;
        let result = export_archive(
            root.path(),
            uid,
            false,
            &mut output,
            &mut NoArchiveHooks,
            limits,
        );
        assert!(result.is_err());
        assert!(output.0.is_empty());
    }
}
