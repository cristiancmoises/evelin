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

// v2.9: `subtle::ConstantTimeEq` replaced the hand-rolled
// constant-time byte comparison; the manual compiler_fence is no
// longer needed because `subtle` handles optimization-barrier
// concerns internally.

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
    /// v2.9: now delegates the byte comparison to
    /// `subtle::ConstantTimeEq` rather than the hand-rolled
    /// `ct_eq_32`. `subtle` is an audited, widely-reviewed
    /// constant-time primitives crate and is already a workspace
    /// dependency; preferring it over bespoke bit-twiddling
    /// reduces the chance of a compiler optimizing our own
    /// branchless code back into a branch.
    pub fn contains(&self, fp: &[u8; 32]) -> bool {
        use subtle::ConstantTimeEq;
        let mut hit = subtle::Choice::from(0u8);
        for entry in &self.entries {
            hit |= entry.ct_eq(fp);
        }
        hit.unwrap_u8() == 1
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
