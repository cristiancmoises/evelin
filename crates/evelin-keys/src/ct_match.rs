// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Constant-time fingerprint matching for use in operator
//! `allow` callbacks.
//!
//! ## Why
//!
//! The handshake's `allow` callback is given a 32-byte
//! ML-DSA-87 verifying-key fingerprint and must decide whether
//! to admit the peer. A naive implementation that does a
//! `HashMap<[u8;32], _>::contains_key` or a sequence of `==`
//! comparisons leaks information about the lookup path through
//! its timing — distinct fingerprints take measurably different
//! amounts of time to reject.
//!
//! For a remote attacker doing tens of thousands of handshake
//! attempts per second against a single server, the bias is
//! observable. Whether it's *exploitable* depends on what an
//! attacker could learn from "this fingerprint took 1ns longer
//! to reject than this other one" — usually the answer is "not
//! much, because rejected fingerprints don't help impersonate
//! anyone" — but defense in depth is cheap here, so do it.
//!
//! ## How
//!
//! `FingerprintAllowList` walks every entry on every lookup
//! and accumulates the comparison result with bitwise OR. Total
//! time depends only on `entries.len()`, never on which entry
//! matched (or which didn't). The underlying byte comparison is
//! also constant-time.
//!
//! Note: the *number* of entries can still be observed by an
//! attacker who can measure server load. For real anonymity of
//! list size, use a fixed-cap structure padded to the cap.
//!
//! ## Example
//!
//! ```rust
//! use evelin_keys::ct_match::FingerprintAllowList;
//!
//! let allow = FingerprintAllowList::from_iter([
//!     [0xaau8; 32],
//!     [0xbbu8; 32],
//! ]);
//!
//! assert!(allow.contains(&[0xaau8; 32]));
//! assert!(!allow.contains(&[0xccu8; 32]));
//! ```

use core::sync::atomic::{compiler_fence, Ordering};

/// Constant-time-comparison fingerprint allow-list. Lookup time
/// depends only on the *length* of the list, not on which (if
/// any) entry matched.
#[derive(Debug, Clone, Default)]
pub struct FingerprintAllowList {
    entries: Vec<[u8; 32]>,
}

impl FingerprintAllowList {
    /// Create an empty allow-list (everything rejected).
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Append a fingerprint. Order doesn't affect lookup
    /// timing; we walk the whole list every time.
    pub fn push(&mut self, fp: [u8; 32]) {
        self.entries.push(fp);
    }

    /// True iff `fp` matches any entry. Constant-time over the
    /// list length.
    ///
    /// Implementation detail: we OR the per-entry equality
    /// results into a single accumulator and only convert to
    /// `bool` at the end. The `compiler_fence` calls bracket
    /// the comparison loop so that LLVM cannot lift the
    /// conditional out and short-circuit.
    pub fn contains(&self, fp: &[u8; 32]) -> bool {
        compiler_fence(Ordering::SeqCst);
        let mut hit: u8 = 0;
        for entry in &self.entries {
            // ct_eq_32 returns 0xff on equal, 0x00 on differ.
            // OR into the accumulator so the loop body is
            // always executed regardless of an earlier match.
            hit |= ct_eq_32(entry, fp);
        }
        compiler_fence(Ordering::SeqCst);
        // After the loop, `hit` is either 0x00 (no match) or
        // 0xff (at least one match). Convert via the high bit.
        (hit >> 7) == 1
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True iff no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterator over the stored fingerprints. Order is
    /// insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.entries.iter()
    }
}

impl FromIterator<[u8; 32]> for FingerprintAllowList {
    fn from_iter<I: IntoIterator<Item = [u8; 32]>>(iter: I) -> Self {
        Self {
            entries: iter.into_iter().collect(),
        }
    }
}

/// Constant-time byte-array equality returning 0xff if equal,
/// 0x00 otherwise. Inlining is forbidden so the compiler can't
/// see the loop body and decide to bail out early.
#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    // `diff == 0` → all bytes equal → return 0xff.
    // `diff != 0` → at least one byte differs → return 0x00.
    // Implemented branchlessly: subtract 1 from `diff != 0 as u8`
    // (which is 0 or 1) and we get 0xff or 0x00 by underflow.
    let nonzero: u8 = ((diff | diff.wrapping_neg()) >> 7) & 1;
    nonzero.wrapping_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_list_rejects_everything() {
        let allow = FingerprintAllowList::new();
        assert!(!allow.contains(&[0u8; 32]));
        assert!(!allow.contains(&[0xffu8; 32]));
        assert!(allow.is_empty());
        assert_eq!(allow.len(), 0);
    }

    #[test]
    fn single_entry_matches_only_itself() {
        let mut allow = FingerprintAllowList::new();
        allow.push([0xaau8; 32]);
        assert!(allow.contains(&[0xaau8; 32]));
        assert!(!allow.contains(&[0xabu8; 32]));
        assert!(!allow.contains(&[0u8; 32]));
        assert!(!allow.contains(&[0xffu8; 32]));
    }

    #[test]
    fn from_iter_round_trip() {
        let allow: FingerprintAllowList = [[1u8; 32], [2u8; 32], [3u8; 32]]
            .into_iter()
            .collect();
        assert_eq!(allow.len(), 3);
        assert!(allow.contains(&[1u8; 32]));
        assert!(allow.contains(&[2u8; 32]));
        assert!(allow.contains(&[3u8; 32]));
        assert!(!allow.contains(&[4u8; 32]));
    }

    #[test]
    fn ct_eq_32_returns_ff_on_equal() {
        let a = [0x42u8; 32];
        let b = [0x42u8; 32];
        assert_eq!(ct_eq_32(&a, &b), 0xff);
    }

    #[test]
    fn ct_eq_32_returns_00_on_differ_anywhere() {
        let a = [0x42u8; 32];
        // Differ at byte 0
        let mut b = a;
        b[0] = 0x43;
        assert_eq!(ct_eq_32(&a, &b), 0x00);
        // Differ at byte 31 (last)
        let mut b = a;
        b[31] = 0x43;
        assert_eq!(ct_eq_32(&a, &b), 0x00);
        // Differ at one bit only
        let mut b = a;
        b[15] ^= 0x01;
        assert_eq!(ct_eq_32(&a, &b), 0x00);
    }

    #[test]
    fn timing_envelope_doesnt_short_circuit() {
        // We can't measure absolute timing in unit tests
        // reliably, but we can verify the *behavior* is
        // total: an early-list match doesn't change
        // observable outcomes for subsequent lookups.
        let mut allow = FingerprintAllowList::new();
        allow.push([0x11u8; 32]);
        allow.push([0x22u8; 32]);
        allow.push([0x33u8; 32]);
        // First entry matches.
        assert!(allow.contains(&[0x11u8; 32]));
        // Last entry matches.
        assert!(allow.contains(&[0x33u8; 32]));
        // Middle entry matches.
        assert!(allow.contains(&[0x22u8; 32]));
        // No entry matches.
        assert!(!allow.contains(&[0x44u8; 32]));
        // Re-check first entry after the others — order
        // independence.
        assert!(allow.contains(&[0x11u8; 32]));
    }

    #[test]
    fn iter_yields_insertion_order() {
        let mut allow = FingerprintAllowList::new();
        allow.push([1u8; 32]);
        allow.push([2u8; 32]);
        allow.push([3u8; 32]);
        let collected: Vec<&[u8; 32]> = allow.iter().collect();
        assert_eq!(collected.len(), 3);
        assert_eq!(*collected[0], [1u8; 32]);
        assert_eq!(*collected[1], [2u8; 32]);
        assert_eq!(*collected[2], [3u8; 32]);
    }
}
