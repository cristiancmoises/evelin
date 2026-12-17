// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin key storage.
//
// On-disk formats (v0.1, plain files; password-protection is a
// v0.2 feature with Argon2id-derived wrapping keys):
//
// Identity key file:
//
//   First line: `evelin-identity v1`
//   Second line: hex-encoded 32-byte ML-DSA-87 seed
//
// Authorized-keys file:
//
//   `# evelin-authorized-keys v1`
//   One non-comment line per authorized peer:
//     `<hex SHA-256 fingerprint>  <comment>`
//
// Comments (`#`-prefix) and blank lines are ignored. The
// fingerprint is matched verbatim; we never trust the comment.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

//! Evelin key storage.

pub mod ct_match;
pub mod known_hosts;
mod wrap;
pub use ct_match::FingerprintAllowList;
pub use known_hosts::{KnownHost, KnownHosts, KnownHostsError};
pub use wrap::{WrapParams, load_identity_file_passphrase, write_identity_file_passphrase};

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::atomic::{AtomicU64, Ordering};

    pub fn tempdir() -> TestDir {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let n = COUNT.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("evelin-test-{pid}-{n}"));
        std::fs::create_dir_all(&path).unwrap();
        TestDir { path }
    }

    #[derive(Debug)]
    pub struct TestDir {
        path: std::path::PathBuf,
    }

    impl TestDir {
        pub fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use evelin_core::{Error, Result};
use evelin_crypto::{ML_DSA_87_PK_LEN, SigPublicKey, SigSecretKey};

const IDENTITY_HEADER: &str = "evelin-identity v1";
const AUTHORIZED_HEADER: &str = "# evelin-authorized-keys v1";
const IDENTITY_FILE_MAX_BYTES: u64 = 16 * 1024;

/// Generate a new identity keypair and write it to `path`.
/// Refuses to overwrite an existing file.
///
/// On Unix, the file is created with mode 0o600. The check is
/// performed *after* creation; do not rely on this for
/// pre-existing key files (see `enforce_secure_perms`).
pub fn generate_identity_file(path: &Path) -> Result<SigPublicKey> {
    if path.exists() {
        return Err(Error::Config(format!(
            "identity file already exists: {}",
            path.display()
        )));
    }
    let sk = evelin_crypto::sig::generate_keypair_os();
    let pk = sk.public_key();
    write_identity_file(path, &sk)?;
    Ok(pk)
}

/// Write an existing keypair to `path`. Refuses to overwrite an
/// existing destination. Atomic: writes the bytes to a tmp file
/// in the same directory, fsyncs it, renames it into place, then
/// fsyncs the parent directory so the rename itself is durable
/// across power loss.
///
/// Crash-safety guarantees:
/// - mid-write crash leaves a `.tmp.<rand>` file behind but the
///   destination is never half-written;
/// - mid-rename crash either leaves the old destination (or
///   nothing, if it didn't exist) untouched, never a partial;
/// - successful return means the bytes are durable on disk.
pub fn write_identity_file(path: &Path, sk: &SigSecretKey) -> Result<()> {
    if path.exists() {
        return Err(Error::Config(format!(
            "identity file already exists: {}",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| Error::Config("destination has no parent dir".into()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| Error::Config("destination has no file name".into()))?
        .to_string_lossy()
        .into_owned();

    // Random-ish tmp suffix from time+pid+filename, hashed. Not
    // cryptographic — only needed to avoid collisions with
    // concurrent keygen invocations.
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(now_ns.to_be_bytes());
    hasher.update(pid.to_be_bytes());
    hasher.update(file_name.as_bytes());
    let suffix = hex::encode(&hasher.finalize()[..6]);
    let tmp_path = parent.join(format!(".{file_name}.evelin-keygen.{suffix}.tmp"));

    let seed = sk.to_seed();
    let body = format!("{}\n{}\n", IDENTITY_HEADER, hex::encode(seed));

    // Cleanup helper for any error path.
    let cleanup = |p: &Path| {
        let _ = fs::remove_file(p);
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
        {
            Ok(f) => f,
            Err(e) => return Err(Error::Io(e)),
        };
        if let Err(e) = f.write_all(body.as_bytes()) {
            cleanup(&tmp_path);
            return Err(Error::Io(e));
        }
        // fsync the file before renaming.
        if let Err(e) = f.sync_all() {
            cleanup(&tmp_path);
            return Err(Error::Io(e));
        }
        drop(f);
    }
    #[cfg(not(unix))]
    {
        let mut f = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(f) => f,
            Err(e) => return Err(Error::Io(e)),
        };
        if let Err(e) = f.write_all(body.as_bytes()) {
            cleanup(&tmp_path);
            return Err(Error::Io(e));
        }
        if let Err(e) = f.sync_all() {
            cleanup(&tmp_path);
            return Err(Error::Io(e));
        }
        drop(f);
    }

    // Atomic rename. On POSIX, rename(2) within the same
    // filesystem is atomic — readers either see the old path
    // (or nothing) or the fully-written new file, never a
    // partial.
    if let Err(e) = fs::rename(&tmp_path, path) {
        cleanup(&tmp_path);
        return Err(Error::Io(e));
    }

    // fsync the parent directory so the rename itself is durable
    // across power loss. Best-effort (some FS / VFS combinations
    // don't support directory fsync; we don't fail on it).
    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Load an identity keypair from `path`. Verifies the file
/// header and decodes the 32-byte seed.
///
/// On Unix, also calls `enforce_secure_perms` and refuses to
/// load files with mode broader than 0o600.
pub fn load_identity_file(path: &Path) -> Result<SigSecretKey> {
    let s = read_secure_identity_file(path)?;
    let mut lines = s.lines();
    let header = lines
        .next()
        .ok_or(Error::Config("identity file: missing header".into()))?;
    if header.trim() != IDENTITY_HEADER {
        return Err(Error::Config(format!(
            "identity file: bad header: {header:?}"
        )));
    }
    let seed_hex = lines
        .next()
        .ok_or(Error::Config("identity file: missing seed line".into()))?;
    let seed_vec = hex::decode(seed_hex.trim())
        .map_err(|_| Error::Config("identity file: seed not valid hex".into()))?;
    if seed_vec.len() != 32 {
        return Err(Error::Config(format!(
            "identity file: seed length {}, expected 32",
            seed_vec.len()
        )));
    }
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&seed_vec);
    Ok(SigSecretKey::from_seed(&seed_arr))
}

/// Verify that the identity-file permissions are not group- or
/// world-readable on Unix. No-op on other platforms.
pub fn enforce_secure_perms(path: &Path) -> Result<()> {
    let file = open_identity_file(path)?;
    validate_identity_file(&file, path)
}

pub(crate) fn read_secure_identity_file(path: &Path) -> Result<String> {
    let mut file = open_identity_file(path)?;
    validate_identity_file(&file, path)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(IDENTITY_FILE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > IDENTITY_FILE_MAX_BYTES {
        return Err(Error::Config(format!(
            "identity file {} exceeds {} bytes",
            path.display(),
            IDENTITY_FILE_MAX_BYTES
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| Error::Config(format!("identity file {} is not UTF-8", path.display())))
}

fn open_identity_file(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options.open(path).map_err(|error| {
        #[cfg(unix)]
        if error.raw_os_error() == Some(libc::ELOOP) {
            return Error::Config(format!(
                "identity file {} must not be a symbolic link",
                path.display()
            ));
        }
        Error::Io(error)
    })
}

fn validate_identity_file(file: &fs::File, path: &Path) -> Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::Config(format!(
            "identity file {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(Error::Config(format!(
                "identity file {} has insecure mode 0o{:o}; expected 0o600",
                path.display(),
                mode
            )));
        }
        if meta.nlink() != 1 {
            return Err(Error::Config(format!(
                "identity file {} must have exactly one hard link",
                path.display()
            )));
        }
    }
    Ok(())
}

/// One entry in the authorized-keys file.
#[derive(Debug, Clone)]
pub struct AuthorizedEntry {
    /// SHA-256 fingerprint of the peer's encoded ML-DSA-87
    /// public key.
    pub fingerprint: [u8; 32],
    /// Free-form comment (e.g. user name, hostname).
    pub comment: String,
}

/// Set of authorized peer fingerprints.
#[derive(Debug, Default, Clone)]
pub struct AuthorizedKeys {
    entries: Vec<AuthorizedEntry>,
}

impl AuthorizedKeys {
    /// Empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Load from a file. Missing file is *not* an error here
    /// — the caller decides whether an empty authorized-set is
    /// acceptable. We do return an error if the file exists
    /// but is malformed.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let s = fs::read_to_string(path)?;
        let mut entries = Vec::new();
        let mut header_seen = false;
        for (lineno, raw) in s.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if line == AUTHORIZED_HEADER {
                header_seen = true;
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            if !header_seen {
                return Err(Error::Config(format!(
                    "{}:{}: header missing or appears after entries",
                    path.display(),
                    lineno + 1
                )));
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let fp_hex = parts.next().unwrap_or("").trim();
            let comment = parts.next().unwrap_or("").trim().to_string();
            let fp_vec = hex::decode(fp_hex).map_err(|_| {
                Error::Config(format!(
                    "{}:{}: fingerprint not valid hex",
                    path.display(),
                    lineno + 1
                ))
            })?;
            if fp_vec.len() != 32 {
                return Err(Error::Config(format!(
                    "{}:{}: fingerprint length {}, expected 32",
                    path.display(),
                    lineno + 1,
                    fp_vec.len()
                )));
            }
            let mut fp = [0u8; 32];
            fp.copy_from_slice(&fp_vec);
            entries.push(AuthorizedEntry {
                fingerprint: fp,
                comment,
            });
        }
        Ok(Self { entries })
    }

    /// Insert a fingerprint with a comment.
    pub fn insert(&mut self, fingerprint: [u8; 32], comment: impl Into<String>) {
        self.entries.push(AuthorizedEntry {
            fingerprint,
            comment: comment.into(),
        });
    }

    /// True if `fp` is present.
    ///
    /// v2.9 /* CT-REQUIRED */: constant-time over the list. The
    /// previous implementation used `&e.fingerprint == fp`, whose
    /// timing leaks how many leading bytes of a supplied
    /// fingerprint match an authorized entry, and short-circuits
    /// on the first match (so an early-list hit returns faster
    /// than a late-list hit).
    ///
    /// Threat model honesty: an authorized fingerprint is a hash
    /// of a *public* key, and an attacker still needs the
    /// corresponding ML-DSA-87 + Ed25519 *private* keys to
    /// actually authenticate — so a timing oracle here leaks
    /// *which fingerprints are on the allow-list* (a confidentiality
    /// leak about who may log in), not an authentication bypass.
    /// Lower severity than a key-comparison leak, but the project's
    /// CT-everywhere policy plus the cheapness of the fix make it
    /// worth closing. It also removes the prior inconsistency where
    /// `ct_match::FingerprintAllowList` was the documented
    /// constant-time matcher yet this hot path bypassed it.
    ///
    /// We walk every entry on every call (no early exit) and OR
    /// the per-entry `subtle::ConstantTimeEq` result into a single
    /// `Choice` accumulator. Total time depends only on
    /// `entries.len()`, not on which entry matched.
    pub fn contains(&self, fp: &[u8; 32]) -> bool {
        use subtle::ConstantTimeEq;
        let mut hit = subtle::Choice::from(0u8);
        for e in &self.entries {
            // ct_eq over 32 bytes; OR so the loop body always runs.
            hit |= e.fingerprint.ct_eq(fp);
        }
        hit.unwrap_u8() == 1
    }
}

impl std::fmt::Display for AuthorizedKeys {
    /// Serialize to the on-disk format.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(AUTHORIZED_HEADER)?;
        f.write_str("\n")?;
        for e in &self.entries {
            f.write_str(&hex::encode(e.fingerprint))?;
            if !e.comment.is_empty() {
                f.write_str(" ")?;
                f.write_str(&e.comment)?;
            }
            f.write_str("\n")?;
        }
        Ok(())
    }
}

#[allow(dead_code)]
impl AuthorizedKeys {
    // marker block below; nothing here.

    /// Number of authorized entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Convenience: derive the fingerprint of a public key from
/// its encoded form (rather than a `SigPublicKey` instance).
pub fn fingerprint_of_encoded(bytes: &[u8; ML_DSA_87_PK_LEN]) -> Result<[u8; 32]> {
    let pk = SigPublicKey::from_bytes(bytes)?;
    Ok(pk.fingerprint())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip_via_disk() {
        let dir = tempdir();
        let path = dir.path().join("id.evelin");
        let pk = generate_identity_file(&path).unwrap();
        let sk = load_identity_file(&path).unwrap();
        assert_eq!(sk.public_key().fingerprint(), pk.fingerprint());
    }

    #[cfg(unix)]
    #[test]
    fn identity_loader_rejects_symlink_path() {
        use std::os::unix::fs::symlink;

        let dir = tempdir();
        let identity = dir.path().join("identity");
        generate_identity_file(&identity).unwrap();
        let alias = dir.path().join("identity-link");
        symlink(&identity, &alias).unwrap();

        assert!(matches!(load_identity_file(&alias), Err(Error::Config(_))));
    }

    #[cfg(unix)]
    #[test]
    fn identity_loader_rejects_hardlinked_file() {
        let dir = tempdir();
        let identity = dir.path().join("identity");
        generate_identity_file(&identity).unwrap();
        let alias = dir.path().join("identity-hardlink");
        std::fs::hard_link(&identity, &alias).unwrap();

        assert!(matches!(load_identity_file(&alias), Err(Error::Config(_))));
    }

    #[test]
    fn identity_loader_bounds_file_size() {
        let dir = tempdir();
        let identity = dir.path().join("identity");
        std::fs::write(&identity, vec![b'x'; IDENTITY_FILE_MAX_BYTES as usize + 1]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        assert!(matches!(
            load_identity_file(&identity),
            Err(Error::Config(message)) if message.contains("exceeds")
        ));
    }

    #[test]
    fn refuses_to_overwrite_existing_identity() {
        let dir = tempdir();
        let path = dir.path().join("id.evelin");
        let _ = generate_identity_file(&path).unwrap();
        let res = generate_identity_file(&path);
        assert!(matches!(res, Err(Error::Config(_))));
    }

    #[test]
    fn authorized_keys_load_and_contains() {
        let dir = tempdir();
        let path = dir.path().join("authorized");
        let mut ak = AuthorizedKeys::new();
        let fp1 = [0xAAu8; 32];
        let fp2 = [0xBBu8; 32];
        ak.insert(fp1, "alice@host");
        ak.insert(fp2, "bob");
        std::fs::write(&path, ak.to_string()).unwrap();

        let loaded = AuthorizedKeys::load(&path).unwrap();
        assert!(loaded.contains(&fp1));
        assert!(loaded.contains(&fp2));
        assert!(!loaded.contains(&[0xCCu8; 32]));
        assert_eq!(loaded.len(), 2);
    }

    #[test]
    fn authorized_keys_empty_for_missing_file() {
        let dir = tempdir();
        let ak = AuthorizedKeys::load(&dir.path().join("nope")).unwrap();
        assert!(ak.is_empty());
    }

    // v2.9: behavioral check that contains() is order-independent.
    // A constant-time matcher must return the same answer
    // regardless of WHERE in the list the match is, and must not
    // be confused by a near-miss (31 of 32 bytes equal).
    #[test]
    fn contains_is_order_independent_and_full_width() {
        let mut ak = AuthorizedKeys::new();
        ak.insert([0x11u8; 32], "first");
        ak.insert([0x22u8; 32], "middle");
        ak.insert([0x33u8; 32], "last");

        // Match at every position.
        assert!(ak.contains(&[0x11u8; 32]));
        assert!(ak.contains(&[0x22u8; 32]));
        assert!(ak.contains(&[0x33u8; 32]));

        // Near-miss: differ only in the LAST byte. A truncated or
        // short-circuiting comparison could wrongly accept.
        let mut almost = [0x22u8; 32];
        almost[31] = 0x23;
        assert!(!ak.contains(&almost));

        // Near-miss: differ only in the FIRST byte.
        let mut almost2 = [0x33u8; 32];
        almost2[0] = 0x32;
        assert!(!ak.contains(&almost2));

        // No match at all.
        assert!(!ak.contains(&[0x44u8; 32]));

        // Re-check first after others — order independence.
        assert!(ak.contains(&[0x11u8; 32]));
    }

    // v2.9 dudect-style timing sanity. Not a rigorous leakage
    // test (CI timing is noisy), but catches gross regressions:
    // matching the FIRST entry must not be dramatically faster
    // than matching the LAST entry of a long list. If someone
    // reintroduces `.any(|e| e == fp)` short-circuiting, the
    // first-match case becomes ~N times faster and this fails.
    #[test]
    fn contains_timing_is_position_independent() {
        use std::time::Instant;

        // Build a long list so short-circuit timing would be
        // obvious: 4096 entries.
        let n = 4096usize;
        let mut ak = AuthorizedKeys::new();
        for i in 0..n {
            let mut fp = [0u8; 32];
            fp[0] = (i & 0xff) as u8;
            fp[1] = ((i >> 8) & 0xff) as u8;
            ak.insert(fp, "");
        }
        // Target that matches the FIRST entry (i=0).
        let first = [0u8; 32];
        // Target that matches the LAST entry (i=n-1).
        let mut last = [0u8; 32];
        last[0] = ((n - 1) & 0xff) as u8;
        last[1] = (((n - 1) >> 8) & 0xff) as u8;

        let iters = 2000u32;
        // Warm up (page in, prime caches).
        for _ in 0..200 {
            std::hint::black_box(ak.contains(std::hint::black_box(&first)));
            std::hint::black_box(ak.contains(std::hint::black_box(&last)));
        }

        let t_first = {
            let start = Instant::now();
            for _ in 0..iters {
                std::hint::black_box(ak.contains(std::hint::black_box(&first)));
            }
            start.elapsed()
        };
        let t_last = {
            let start = Instant::now();
            for _ in 0..iters {
                std::hint::black_box(ak.contains(std::hint::black_box(&last)));
            }
            start.elapsed()
        };

        // With a constant-time walk, t_first ≈ t_last. With a
        // short-circuiting `==`, t_first would be ~n× faster.
        // Allow a generous 3× envelope to absorb CI noise; a
        // short-circuit regression on a 4096-entry list would
        // blow past this by orders of magnitude.
        let lo = t_first.as_nanos().min(t_last.as_nanos()).max(1);
        let hi = t_first.as_nanos().max(t_last.as_nanos());
        let ratio = hi as f64 / lo as f64;
        assert!(
            ratio < 3.0,
            "contains() timing is position-dependent (ratio {ratio:.2}): \
             first={t_first:?} last={t_last:?} — possible short-circuit regression"
        );
    }

    #[test]
    fn authorized_keys_rejects_bad_hex() {
        let dir = tempdir();
        let path = dir.path().join("bad");
        std::fs::write(&path, "# evelin-authorized-keys v1\nzzznotdec  comment\n").unwrap();
        let res = AuthorizedKeys::load(&path);
        assert!(matches!(res, Err(Error::Config(_))));
    }

    /// `write_identity_file` produces a file at the requested
    /// path with the bytes we asked for and mode 0o600 on Unix.
    #[test]
    fn write_identity_file_creates_secure_file() {
        let dir = tempdir();
        let path = dir.path().join("id");
        let sk = evelin_crypto::sig::generate_keypair_os();
        write_identity_file(&path, &sk).unwrap();

        // File exists with the exact content we expect.
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.starts_with(IDENTITY_HEADER));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    /// On a successful write, no `.tmp.*` files remain in the
    /// destination directory. Validates the rename + cleanup
    /// discipline of the atomic-write path.
    #[test]
    fn write_identity_file_leaves_no_tmp_artifacts() {
        let dir = tempdir();
        let path = dir.path().join("id");
        let sk = evelin_crypto::sig::generate_keypair_os();
        write_identity_file(&path, &sk).unwrap();

        let mut tmp_count = 0;
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.contains(".evelin-keygen.") && s.ends_with(".tmp") {
                tmp_count += 1;
            }
        }
        assert_eq!(tmp_count, 0, "no tmp artifacts must remain after success");
    }

    /// Refuses to overwrite an existing destination, so a typo
    /// against an existing identity file can never destroy it.
    #[test]
    fn write_identity_file_refuses_overwrite() {
        let dir = tempdir();
        let path = dir.path().join("id");
        std::fs::write(&path, b"already here").unwrap();
        let sk = evelin_crypto::sig::generate_keypair_os();
        let res = write_identity_file(&path, &sk);
        assert!(
            matches!(res, Err(Error::Config(_))),
            "must refuse to overwrite, got {res:?}"
        );
        // Untouched.
        assert_eq!(std::fs::read(&path).unwrap(), b"already here");
    }

    /// On Unix, refuses to write when the parent directory is
    /// not writable. Validates the failure-path cleanup
    /// discipline.
    ///
    /// Skipped when running as root (uid 0) because root
    /// bypasses DAC permissions.
    #[cfg(unix)]
    #[test]
    fn write_identity_file_refuses_when_parent_unwritable() {
        // Skip if uid 0 — root ignores read-only directory mode.
        // Read uid from /proc to avoid pulling in another dep
        // and to keep the crate's #![forbid(unsafe_code)] intact.
        let is_root = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .map(|l| l.split_whitespace().next() == Some("0"))
            })
            .unwrap_or(false);
        if is_root {
            eprintln!("skipped: running as root");
            return;
        }

        let dir = tempdir();
        let sub = dir.path().join("ro");
        std::fs::create_dir(&sub).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        let path = sub.join("id");
        let sk = evelin_crypto::sig::generate_keypair_os();
        let res = write_identity_file(&path, &sk);
        // Restore writable for tempdir cleanup.
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(res.is_err(), "must fail when tmp open fails");
        // Destination must NOT have been created.
        assert!(!path.exists());
    }

    // Use the shared test_support::tempdir.
    use super::test_support::tempdir;
}
