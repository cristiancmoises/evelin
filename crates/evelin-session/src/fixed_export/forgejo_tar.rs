// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Purpose-specific, extraction-free validator for Forgejo pax-tar exports.
//!
//! The parser intentionally supports only the narrow ustar/pax subset emitted
//! by the fixed Forgejo producer. It does not invoke tar, a shell, an
//! interpreter, or a pathname. Errors contain no archive-controlled values.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read};

use super::forgejo_policy::{
    ALLOW_ARCHIVED_SYMLINKS, MAX_ARCHIVE_PATH_BYTES, REQUIRED_TOP_LEVEL, archive_path_is_allowed,
    canonical_relative_path_is_safe,
};

const BLOCK_LEN: usize = 512;
const MAX_PAX_BYTES: u64 = 1024 * 1024;
// Bound owned path storage independently of payload/member limits. A deep pax
// path can otherwise retain a separate allocation for every ancestor prefix.
// Count both maps and symlink targets, including copies held in both maps.
// The count bounds collection overhead; bytes bound the owned key contents.
const MAX_NAMESPACE_KEYS: usize = 500_000;
const MAX_NAMESPACE_KEY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgejoTarLimits {
    pub max_members: u64,
    pub max_regular_bytes: u64,
    pub max_single_file_bytes: u64,
}

impl Default for ForgejoTarLimits {
    fn default() -> Self {
        Self {
            max_members: 250_000,
            max_regular_bytes: 40 * 1024 * 1024 * 1024,
            max_single_file_bytes: 16 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgejoTarReceipt {
    pub members: u64,
    pub regular_bytes: u64,
    pub source_uid: u32,
    pub source_gid: u32,
}

#[derive(Debug)]
pub enum ForgejoTarError {
    InvalidLimits,
    Truncated,
    TrailingData,
    InvalidHeader,
    UnsupportedHeader,
    InvalidPax,
    UnsafePath,
    UnsafeLink,
    UnsafeMode,
    UnsafeOwner,
    DuplicatePath,
    PathTypeCollision,
    MemberLimit,
    ByteLimit,
    MissingRequiredRoot,
    EmptyArchive,
    Io(io::Error),
}

impl fmt::Display for ForgejoTarError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid Forgejo tar validation limits",
            Self::Truncated => "Forgejo tar stream is truncated",
            Self::TrailingData => "Forgejo tar stream has invalid trailing data",
            Self::InvalidHeader => "Forgejo tar header is invalid",
            Self::UnsupportedHeader => "Forgejo tar header type is unsupported",
            Self::InvalidPax => "Forgejo pax metadata is invalid",
            Self::UnsafePath => "Forgejo tar contains an unsafe path",
            Self::UnsafeLink => "Forgejo tar contains an unsafe link",
            Self::UnsafeMode => "Forgejo tar contains unsafe permissions",
            Self::UnsafeOwner => "Forgejo tar contains an unsafe or inconsistent owner",
            Self::DuplicatePath => "Forgejo tar contains a duplicate path",
            Self::PathTypeCollision => "Forgejo tar contains a path type collision",
            Self::MemberLimit => "Forgejo tar exceeds the member limit",
            Self::ByteLimit => "Forgejo tar exceeds a byte limit",
            Self::MissingRequiredRoot => "Forgejo tar omits required state roots",
            Self::EmptyArchive => "Forgejo tar is unexpectedly empty",
            Self::Io(_) => "Forgejo tar validation I/O failed",
        })
    }
}

impl std::error::Error for ForgejoTarError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ForgejoTarError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Directory,
    Regular,
    Symlink,
}

#[derive(Debug, Default)]
struct PaxOverrides {
    path: Option<Vec<u8>>,
    link_path: Option<Vec<u8>>,
    size: Option<u64>,
}

#[derive(Debug, Default)]
struct NamespaceBudget {
    keys: usize,
    key_bytes: usize,
}

impl NamespaceBudget {
    fn retain(&mut self, key: &[u8]) -> Result<(), ForgejoTarError> {
        let keys = self
            .keys
            .checked_add(1)
            .filter(|total| *total <= MAX_NAMESPACE_KEYS)
            .ok_or(ForgejoTarError::MemberLimit)?;
        let key_bytes = self
            .key_bytes
            .checked_add(key.len())
            .filter(|total| *total <= MAX_NAMESPACE_KEY_BYTES)
            .ok_or(ForgejoTarError::ByteLimit)?;
        self.keys = keys;
        self.key_bytes = key_bytes;
        Ok(())
    }
}

/// Validate exactly one complete fixed Forgejo pax archive.
pub fn validate_forgejo_tar<R: Read>(
    reader: &mut R,
    limits: ForgejoTarLimits,
) -> Result<ForgejoTarReceipt, ForgejoTarError> {
    if limits.max_members == 0
        || limits.max_regular_bytes == 0
        || limits.max_single_file_bytes == 0
        || limits.max_single_file_bytes > limits.max_regular_bytes
    {
        return Err(ForgejoTarError::InvalidLimits);
    }

    let mut seen = HashMap::<Vec<u8>, EntryKind>::new();
    let mut required_directories = HashSet::<Vec<u8>>::new();
    let mut namespace_budget = NamespaceBudget::default();
    let mut pending_pax: Option<PaxOverrides> = None;
    let mut members = 0u64;
    let mut physical_headers = 0u64;
    let mut regular_bytes = 0u64;
    let mut source_owner: Option<(u32, u32)> = None;
    let mut symlink_targets = Vec::<Vec<u8>>::new();
    let mut block = [0u8; BLOCK_LEN];

    loop {
        read_exact_required(reader, &mut block)?;
        if block.iter().all(|byte| *byte == 0) {
            read_exact_required(reader, &mut block)?;
            if block.iter().any(|byte| *byte != 0) {
                return Err(ForgejoTarError::TrailingData);
            }
            if pending_pax.is_some() {
                return Err(ForgejoTarError::InvalidPax);
            }
            require_zero_trailer(reader)?;
            break;
        }

        physical_headers = physical_headers
            .checked_add(1)
            .ok_or(ForgejoTarError::MemberLimit)?;
        if physical_headers > limits.max_members.saturating_mul(2) {
            return Err(ForgejoTarError::MemberLimit);
        }
        validate_header_checksum_and_magic(&block)?;
        let raw_mode = parse_octal(&block[100..108])?;
        let raw_size = parse_octal(&block[124..136])?;
        let type_flag = block[156];

        if raw_mode & 0o7022 != 0 && type_flag != b'2' {
            return Err(ForgejoTarError::UnsafeMode);
        }

        if type_flag == b'x' {
            if pending_pax.is_some() || raw_size > MAX_PAX_BYTES {
                return Err(ForgejoTarError::InvalidPax);
            }
            let raw_name = header_path(&block)?;
            validate_generic_path(&raw_name)?;
            let payload = read_small_payload(reader, raw_size)?;
            pending_pax = Some(parse_pax(&payload)?);
            continue;
        }
        if type_flag == b'g' || matches!(type_flag, b'L' | b'K' | b'S') {
            return Err(ForgejoTarError::UnsupportedHeader);
        }
        let uid = parse_nonroot_id(&block[108..116])?;
        let gid = parse_nonroot_id(&block[116..124])?;
        match source_owner {
            Some(owner) if owner != (uid, gid) => return Err(ForgejoTarError::UnsafeOwner),
            None => source_owner = Some((uid, gid)),
            Some(_) => {}
        }

        members = members.checked_add(1).ok_or(ForgejoTarError::MemberLimit)?;
        if members > limits.max_members {
            return Err(ForgejoTarError::MemberLimit);
        }

        let overrides = pending_pax.take().unwrap_or_default();
        let raw_path = overrides.path.unwrap_or(header_path(&block)?);
        let path = validate_archive_path(&raw_path)?;
        let header_link = header_string(&block[157..257])?;
        let link_path = overrides.link_path.unwrap_or(header_link);
        let size = overrides.size.unwrap_or(raw_size);
        let kind = match type_flag {
            0 | b'0' => EntryKind::Regular,
            b'2' if ALLOW_ARCHIVED_SYMLINKS => EntryKind::Symlink,
            b'5' => EntryKind::Directory,
            _ => return Err(ForgejoTarError::UnsupportedHeader),
        };
        if kind != EntryKind::Symlink && !link_path.is_empty() {
            return Err(ForgejoTarError::InvalidHeader);
        }
        if kind != EntryKind::Regular && size != 0 {
            return Err(ForgejoTarError::InvalidHeader);
        }

        match kind {
            EntryKind::Symlink => {
                let target = resolve_symlink_target(&path, &link_path)?;
                namespace_budget.retain(&target)?;
                symlink_targets.push(target);
            }
            EntryKind::Regular | EntryKind::Directory => {}
        }
        register_path(
            &path,
            kind,
            &mut seen,
            &mut required_directories,
            &mut namespace_budget,
        )?;

        if kind == EntryKind::Regular {
            if size > limits.max_single_file_bytes {
                return Err(ForgejoTarError::ByteLimit);
            }
            regular_bytes = regular_bytes
                .checked_add(size)
                .filter(|total| *total <= limits.max_regular_bytes)
                .ok_or(ForgejoTarError::ByteLimit)?;
        }
        discard_payload(reader, size)?;
    }

    if members == 0 || regular_bytes == 0 {
        return Err(ForgejoTarError::EmptyArchive);
    }
    for required in REQUIRED_TOP_LEVEL {
        if seen.get(*required) != Some(&EntryKind::Directory) {
            return Err(ForgejoTarError::MissingRequiredRoot);
        }
    }
    if symlink_targets
        .iter()
        .any(|target| !seen.contains_key(target))
    {
        return Err(ForgejoTarError::UnsafeLink);
    }
    let (source_uid, source_gid) = source_owner.ok_or(ForgejoTarError::EmptyArchive)?;
    Ok(ForgejoTarReceipt {
        members,
        regular_bytes,
        source_uid,
        source_gid,
    })
}

fn parse_nonroot_id(field: &[u8]) -> Result<u32, ForgejoTarError> {
    let value = parse_octal(field)?;
    let value = u32::try_from(value).map_err(|_| ForgejoTarError::UnsafeOwner)?;
    if value == 0 {
        return Err(ForgejoTarError::UnsafeOwner);
    }
    Ok(value)
}

fn read_exact_required<R: Read>(reader: &mut R, buffer: &mut [u8]) -> Result<(), ForgejoTarError> {
    reader.read_exact(buffer).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            ForgejoTarError::Truncated
        } else {
            ForgejoTarError::Io(error)
        }
    })
}

fn require_zero_trailer<R: Read>(reader: &mut R) -> Result<(), ForgejoTarError> {
    let mut block = [0u8; BLOCK_LEN];
    loop {
        let mut offset = 0usize;
        while offset < block.len() {
            match reader.read(&mut block[offset..]) {
                Ok(0) if offset == 0 => return Ok(()),
                Ok(0) => return Err(ForgejoTarError::TrailingData),
                Ok(read) => offset += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(ForgejoTarError::Io(error)),
            }
        }
        if block.iter().any(|byte| *byte != 0) {
            return Err(ForgejoTarError::TrailingData);
        }
    }
}

fn validate_header_checksum_and_magic(block: &[u8; BLOCK_LEN]) -> Result<(), ForgejoTarError> {
    if block.get(257..262) != Some(b"ustar")
        || !matches!(block[262], 0 | b' ')
        || !matches!(&block[263..265], b"00" | [b' ', 0])
    {
        return Err(ForgejoTarError::InvalidHeader);
    }
    let stored = parse_octal(&block[148..156])?;
    let checksum = block
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                u64::from(b' ')
            } else {
                u64::from(*byte)
            }
        })
        .sum::<u64>();
    if checksum != stored {
        return Err(ForgejoTarError::InvalidHeader);
    }
    Ok(())
}

fn parse_octal(field: &[u8]) -> Result<u64, ForgejoTarError> {
    if field.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Err(ForgejoTarError::UnsupportedHeader);
    }
    let mut value = 0u64;
    let mut saw_digit = false;
    let mut ended = false;
    for byte in field {
        match byte {
            b'0'..=b'7' if !ended => {
                saw_digit = true;
                value = value
                    .checked_mul(8)
                    .and_then(|current| current.checked_add(u64::from(byte - b'0')))
                    .ok_or(ForgejoTarError::InvalidHeader)?;
            }
            b' ' | 0 => {
                if saw_digit {
                    ended = true;
                }
            }
            _ => return Err(ForgejoTarError::InvalidHeader),
        }
    }
    saw_digit
        .then_some(value)
        .ok_or(ForgejoTarError::InvalidHeader)
}

fn header_string(field: &[u8]) -> Result<Vec<u8>, ForgejoTarError> {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    if field[end..].iter().any(|byte| *byte != 0) {
        return Err(ForgejoTarError::InvalidHeader);
    }
    Ok(field[..end].to_vec())
}

fn header_path(block: &[u8; BLOCK_LEN]) -> Result<Vec<u8>, ForgejoTarError> {
    let name = header_string(&block[0..100])?;
    let prefix = header_string(&block[345..500])?;
    if prefix.is_empty() {
        return Ok(name);
    }
    let mut path = Vec::with_capacity(prefix.len().saturating_add(1).saturating_add(name.len()));
    path.extend_from_slice(&prefix);
    path.push(b'/');
    path.extend_from_slice(&name);
    Ok(path)
}

fn read_small_payload<R: Read>(reader: &mut R, size: u64) -> Result<Vec<u8>, ForgejoTarError> {
    let length = usize::try_from(size).map_err(|_| ForgejoTarError::ByteLimit)?;
    let mut payload = vec![0u8; length];
    read_exact_required(reader, &mut payload)?;
    read_zero_padding(reader, size)?;
    Ok(payload)
}

fn discard_payload<R: Read>(reader: &mut R, size: u64) -> Result<(), ForgejoTarError> {
    let mut remaining = size;
    let mut buffer = [0u8; 1024 * 1024];
    while remaining != 0 {
        let take = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| ForgejoTarError::ByteLimit)?;
        read_exact_required(reader, &mut buffer[..take])?;
        remaining -= take as u64;
    }
    read_zero_padding(reader, size)
}

fn read_zero_padding<R: Read>(reader: &mut R, size: u64) -> Result<(), ForgejoTarError> {
    let padding = (BLOCK_LEN as u64 - size % BLOCK_LEN as u64) % BLOCK_LEN as u64;
    let mut bytes = [0u8; BLOCK_LEN];
    let length = usize::try_from(padding).map_err(|_| ForgejoTarError::InvalidHeader)?;
    read_exact_required(reader, &mut bytes[..length])?;
    if bytes[..length].iter().any(|byte| *byte != 0) {
        return Err(ForgejoTarError::InvalidHeader);
    }
    Ok(())
}

fn parse_pax(payload: &[u8]) -> Result<PaxOverrides, ForgejoTarError> {
    let mut overrides = PaxOverrides::default();
    let mut offset = 0usize;
    let mut keys = HashSet::<Vec<u8>>::new();
    while offset < payload.len() {
        let remaining = &payload[offset..];
        let space = remaining
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or(ForgejoTarError::InvalidPax)?;
        if space == 0 || remaining[..space].iter().any(|byte| !byte.is_ascii_digit()) {
            return Err(ForgejoTarError::InvalidPax);
        }
        let length_text =
            std::str::from_utf8(&remaining[..space]).map_err(|_| ForgejoTarError::InvalidPax)?;
        let length = length_text
            .parse::<usize>()
            .map_err(|_| ForgejoTarError::InvalidPax)?;
        if length <= space + 2 || length > remaining.len() || remaining[length - 1] != b'\n' {
            return Err(ForgejoTarError::InvalidPax);
        }
        let record = &remaining[space + 1..length - 1];
        let equals = record
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or(ForgejoTarError::InvalidPax)?;
        if equals == 0 {
            return Err(ForgejoTarError::InvalidPax);
        }
        let key = &record[..equals];
        let value = &record[equals + 1..];
        if !keys.insert(key.to_vec()) {
            return Err(ForgejoTarError::InvalidPax);
        }
        match key {
            b"path" => {
                validate_generic_path(value)?;
                overrides.path = Some(value.to_vec());
            }
            b"linkpath" => {
                validate_generic_link(value)?;
                overrides.link_path = Some(value.to_vec());
            }
            b"size" => {
                overrides.size = Some(parse_decimal(value)?);
            }
            b"mtime" => {
                validate_pax_time(value)?;
            }
            _ => return Err(ForgejoTarError::InvalidPax),
        }
        offset = offset
            .checked_add(length)
            .ok_or(ForgejoTarError::InvalidPax)?;
    }
    if offset != payload.len() {
        return Err(ForgejoTarError::InvalidPax);
    }
    Ok(overrides)
}

fn parse_decimal(value: &[u8]) -> Result<u64, ForgejoTarError> {
    if value.is_empty() || value.iter().any(|byte| !byte.is_ascii_digit()) {
        return Err(ForgejoTarError::InvalidPax);
    }
    let mut result = 0u64;
    for byte in value {
        result = result
            .checked_mul(10)
            .and_then(|current| current.checked_add(u64::from(byte - b'0')))
            .ok_or(ForgejoTarError::InvalidPax)?;
    }
    Ok(result)
}

fn validate_pax_time(value: &[u8]) -> Result<(), ForgejoTarError> {
    if value.is_empty() || value.len() > 64 {
        return Err(ForgejoTarError::InvalidPax);
    }
    let mut dots = 0usize;
    for (index, byte) in value.iter().enumerate() {
        if *byte == b'-' && index == 0 {
            continue;
        }
        if *byte == b'.' {
            dots += 1;
            if dots > 1 {
                return Err(ForgejoTarError::InvalidPax);
            }
        } else if !byte.is_ascii_digit() {
            return Err(ForgejoTarError::InvalidPax);
        }
    }
    Ok(())
}

fn validate_generic_link(value: &[u8]) -> Result<(), ForgejoTarError> {
    if value.is_empty()
        || value.len() > MAX_ARCHIVE_PATH_BYTES
        || value.iter().any(|byte| byte.is_ascii_control())
    {
        return Err(ForgejoTarError::UnsafeLink);
    }
    Ok(())
}

fn validate_generic_path(value: &[u8]) -> Result<Vec<u8>, ForgejoTarError> {
    canonical_components(value, false)
}

fn validate_archive_path(value: &[u8]) -> Result<Vec<u8>, ForgejoTarError> {
    canonical_components(value, true)
}

fn canonical_components(value: &[u8], require_allowlist: bool) -> Result<Vec<u8>, ForgejoTarError> {
    if !canonical_relative_path_is_safe(value) {
        return Err(ForgejoTarError::UnsafePath);
    }
    if require_allowlist && !archive_path_is_allowed(value) {
        return Err(ForgejoTarError::UnsafePath);
    }
    Ok(value.to_vec())
}

fn resolve_symlink_target(member: &[u8], target: &[u8]) -> Result<Vec<u8>, ForgejoTarError> {
    validate_generic_link(target)?;
    if target.starts_with(b"/") {
        return Err(ForgejoTarError::UnsafeLink);
    }
    let mut resolved: Vec<&[u8]> = member.split(|byte| *byte == b'/').collect::<Vec<_>>();
    resolved.pop();
    for part in target.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                if resolved.pop().is_none() {
                    return Err(ForgejoTarError::UnsafeLink);
                }
            }
            _ => resolved.push(part),
        }
    }
    if resolved.is_empty() {
        return Err(ForgejoTarError::UnsafeLink);
    }
    let mut path = Vec::new();
    for (index, part) in resolved.iter().enumerate() {
        if index != 0 {
            path.push(b'/');
        }
        path.extend_from_slice(part);
    }
    if !archive_path_is_allowed(&path) {
        return Err(ForgejoTarError::UnsafeLink);
    }
    Ok(path)
}

fn register_path(
    path: &[u8],
    kind: EntryKind,
    seen: &mut HashMap<Vec<u8>, EntryKind>,
    required_directories: &mut HashSet<Vec<u8>>,
    namespace_budget: &mut NamespaceBudget,
) -> Result<(), ForgejoTarError> {
    if seen.contains_key(path) {
        return Err(ForgejoTarError::DuplicatePath);
    }
    if required_directories.contains(path) && kind != EntryKind::Directory {
        return Err(ForgejoTarError::PathTypeCollision);
    }
    for (index, byte) in path.iter().enumerate() {
        if *byte != b'/' {
            continue;
        }
        let parent = &path[..index];
        if seen
            .get(parent)
            .is_some_and(|existing| *existing != EntryKind::Directory)
        {
            return Err(ForgejoTarError::PathTypeCollision);
        }
        if !required_directories.contains(parent) {
            namespace_budget.retain(parent)?;
            required_directories.insert(parent.to_vec());
        }
    }
    namespace_budget.retain(path)?;
    seen.insert(path.to_vec(), kind);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_budget_accepts_the_exact_key_count_and_rejects_another() {
        let mut budget = NamespaceBudget::default();
        for _ in 0..MAX_NAMESPACE_KEYS {
            budget.retain(b"a").unwrap();
        }
        assert!(matches!(
            budget.retain(b"a"),
            Err(ForgejoTarError::MemberLimit)
        ));
        assert_eq!(budget.keys, MAX_NAMESPACE_KEYS);
        assert_eq!(budget.key_bytes, MAX_NAMESPACE_KEYS);
    }

    #[test]
    fn namespace_budget_accepts_the_exact_byte_limit_and_rejects_another() {
        let key = [b'a'; MAX_ARCHIVE_PATH_BYTES];
        let mut budget = NamespaceBudget::default();
        for _ in 0..MAX_NAMESPACE_KEY_BYTES / key.len() {
            budget.retain(&key).unwrap();
        }
        assert!(matches!(
            budget.retain(b"a"),
            Err(ForgejoTarError::ByteLimit)
        ));
        assert_eq!(budget.keys, MAX_NAMESPACE_KEY_BYTES / key.len());
        assert_eq!(budget.key_bytes, MAX_NAMESPACE_KEY_BYTES);
    }

    #[test]
    fn namespace_budget_counts_each_retained_copy() {
        let mut budget = NamespaceBudget::default();
        budget.retain(b"data").unwrap();
        budget.retain(b"data").unwrap();
        assert_eq!(budget.keys, 2);
        assert_eq!(budget.key_bytes, 8);
    }
}
