// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! `known_hosts` — multi-host fingerprint registry for Evelin
//! clients. Equivalent of `~/.ssh/known_hosts`.
//!
//! ## File format
//!
//! Plain text, one entry per line:
//!
//! ```text
//! # evelin-known-hosts v1
//! host:port  evelin-pk  <64-char-hex-fingerprint>  [optional comment]
//! ```
//!
//! Comments start with `#`. The `evelin-pk` literal is a
//! type-tag for forward-compat (when we add other key types,
//! the second column becomes `evelin-pk-v2` etc).
//!
//! ## Trust model
//!
//! When `client.toml` pins `server_fingerprint`, that pin
//! always wins — `known_hosts` is consulted only when the
//! pinned fingerprint is empty or absent.
//!
//! On first contact with a host *not* in `known_hosts`, the
//! client refuses to connect and tells the user how to add
//! the entry (TOFU is *not* automatic — too dangerous on the
//! first connection over an untrusted network).

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHost {
    pub host: String,
    pub fingerprint: [u8; 32],
    pub comment: String,
}

#[derive(Debug, Default)]
pub struct KnownHosts {
    pub entries: Vec<KnownHost>,
}

#[derive(Debug, thiserror::Error)]
pub enum KnownHostsError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed line {line}: {msg}")]
    BadLine { line: usize, msg: String },
    #[error("hex decode failed: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("missing header (expected `# evelin-known-hosts v1`)")]
    BadHeader,
}

const HEADER: &str = "# evelin-known-hosts v1";

impl KnownHosts {
    /// Load from disk. Returns an empty `KnownHosts` if the
    /// file does not exist (so callers can append safely).
    pub fn load(path: &Path) -> Result<Self, KnownHostsError> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(e) => return Err(KnownHostsError::Io(e)),
        };
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, KnownHostsError> {
        let mut entries = Vec::new();
        let mut header_seen = false;

        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if line == HEADER {
                header_seen = true;
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            if !header_seen {
                return Err(KnownHostsError::BadHeader);
            }
            let mut iter = line.split_whitespace();
            let host = match iter.next() {
                Some(s) => s,
                None => continue,
            };
            let kind = iter.next().ok_or_else(|| KnownHostsError::BadLine {
                line: i + 1,
                msg: "missing key-type field".into(),
            })?;
            let fp_hex = iter.next().ok_or_else(|| KnownHostsError::BadLine {
                line: i + 1,
                msg: "missing fingerprint field".into(),
            })?;
            // Anything after the third field is the comment, joined back.
            let comment_parts: Vec<&str> = iter.collect();
            let comment = comment_parts.join(" ");
            if kind != "evelin-pk" {
                return Err(KnownHostsError::BadLine {
                    line: i + 1,
                    msg: format!("unknown key type {kind:?}"),
                });
            }
            let fp_bytes = hex::decode(fp_hex).map_err(KnownHostsError::Hex)?;
            if fp_bytes.len() != 32 {
                return Err(KnownHostsError::BadLine {
                    line: i + 1,
                    msg: format!(
                        "fingerprint must be 32 bytes (64 hex chars), got {}",
                        fp_hex.len()
                    ),
                });
            }
            let mut fp = [0u8; 32];
            fp.copy_from_slice(&fp_bytes);
            entries.push(KnownHost {
                host: host.to_string(),
                fingerprint: fp,
                comment,
            });
        }
        Ok(Self { entries })
    }

    /// Look up an entry matching the host string exactly.
    pub fn lookup(&self, host: &str) -> Option<&KnownHost> {
        self.entries.iter().find(|e| e.host == host)
    }

    /// True if there's an entry for this host with this fingerprint.
    ///
    /// v2.9 /* CT-REQUIRED */: the fingerprint comparison is
    /// constant-time. Host-string matching is *not* constant-time
    /// (hostnames are not secret and vary in length), but once the
    /// host matches we compare the 32-byte fingerprint with
    /// `subtle::ConstantTimeEq` rather than `==`. This is the
    /// client-side server-identity check (trust-on-first-use
    /// pinning); a timing oracle on the fingerprint compare is
    /// low-severity (the fingerprint is public) but the project's
    /// CT-everywhere policy applies.
    pub fn matches(&self, host: &str, fingerprint: &[u8; 32]) -> bool {
        use subtle::ConstantTimeEq;
        let mut hit = subtle::Choice::from(0u8);
        for e in &self.entries {
            // Host equality gates the fingerprint compare, but we
            // still OR into the accumulator (no early return) so a
            // matching host late in the list isn't distinguishable
            // by total time from one early in the list.
            let host_eq = subtle::Choice::from(u8::from(e.host == host));
            hit |= e.fingerprint.ct_eq(fingerprint) & host_eq;
        }
        hit.unwrap_u8() == 1
    }

    /// Append a new entry. Returns the on-disk text written.
    /// Caller is responsible for permissions on the file.
    pub fn append(
        path: &Path,
        host: &str,
        fingerprint: &[u8; 32],
        comment: &str,
    ) -> Result<String, KnownHostsError> {
        let mut existed = path.exists();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut text = String::new();
        if !existed {
            text.push_str(HEADER);
            text.push('\n');
            existed = true;
        }
        text.push_str(host);
        text.push_str("  evelin-pk  ");
        text.push_str(&hex::encode(fingerprint));
        if !comment.is_empty() {
            text.push_str("  ");
            text.push_str(comment);
        }
        text.push('\n');
        let _ = existed;
        // Append, mode 0600.
        use std::io::Write;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)?;
            f.write_all(text.as_bytes())?;
        }
        #[cfg(not(unix))]
        {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            f.write_all(text.as_bytes())?;
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_with_header_and_one_entry() {
        let text = format!(
            "{HEADER}\nvps.example.com:2200  evelin-pk  {}  comment\n",
            "ab".repeat(32)
        );
        let kh = KnownHosts::parse(&text).unwrap();
        assert_eq!(kh.entries.len(), 1);
        let e = &kh.entries[0];
        assert_eq!(e.host, "vps.example.com:2200");
        assert_eq!(e.fingerprint, [0xab; 32]);
        assert_eq!(e.comment, "comment");
    }

    #[test]
    fn parse_rejects_missing_header() {
        let text = format!("vps.example.com:2200  evelin-pk  {}\n", "ab".repeat(32));
        assert!(matches!(
            KnownHosts::parse(&text),
            Err(KnownHostsError::BadHeader)
        ));
    }

    #[test]
    fn parse_rejects_short_fingerprint() {
        let text = format!("{HEADER}\nhost:port  evelin-pk  abcd\n");
        assert!(matches!(
            KnownHosts::parse(&text),
            Err(KnownHostsError::Hex(_)) | Err(KnownHostsError::BadLine { .. })
        ));
    }

    #[test]
    fn lookup_finds_exact_match() {
        let text = format!(
            "{HEADER}\na.example:2200  evelin-pk  {}\nb.example:2200  evelin-pk  {}\n",
            "11".repeat(32),
            "22".repeat(32)
        );
        let kh = KnownHosts::parse(&text).unwrap();
        assert_eq!(kh.lookup("a.example:2200").unwrap().fingerprint, [0x11; 32]);
        assert_eq!(kh.lookup("b.example:2200").unwrap().fingerprint, [0x22; 32]);
        assert!(kh.lookup("c.example:2200").is_none());
    }

    #[test]
    fn matches_is_strict() {
        let text = format!("{HEADER}\na.example:2200  evelin-pk  {}\n", "11".repeat(32));
        let kh = KnownHosts::parse(&text).unwrap();
        assert!(kh.matches("a.example:2200", &[0x11; 32]));
        assert!(!kh.matches("a.example:2200", &[0x22; 32]));
        assert!(!kh.matches("b.example:2200", &[0x11; 32]));
    }

    #[test]
    fn append_creates_with_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        KnownHosts::append(&path, "host:1", &[0x33; 32], "first").unwrap();
        let kh = KnownHosts::load(&path).unwrap();
        assert_eq!(kh.entries.len(), 1);
        assert_eq!(kh.entries[0].host, "host:1");
        assert_eq!(kh.entries[0].fingerprint, [0x33; 32]);
        assert_eq!(kh.entries[0].comment, "first");
    }

    #[test]
    fn append_does_not_duplicate_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        KnownHosts::append(&path, "h1:1", &[0x44; 32], "").unwrap();
        KnownHosts::append(&path, "h2:2", &[0x55; 32], "").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches(HEADER).count(), 1);
        let kh = KnownHosts::parse(&text).unwrap();
        assert_eq!(kh.entries.len(), 2);
    }
}
