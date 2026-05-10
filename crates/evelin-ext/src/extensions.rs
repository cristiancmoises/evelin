// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review

//! `EVLN-EXT-1.5` extension negotiation (v1.5.0).
//!
//! This module defines the bitfield exchanged by v1.5+ peers in the
//! second handshake flight. v1.4 peers omit the extension entirely;
//! both sides treat its absence as "all bits zero", which means the
//! session falls back to v1.4 behaviour.
//!
//! ## Wire format
//!
//! Two bytes, big-endian. v1.5 defines bits 0–2:
//!
//! | Bit  | Name        | Effect when set on both peers                  |
//! |------|-------------|------------------------------------------------|
//! | 0    | `RESUME`    | Session-resumption tickets enabled.            |
//! | 1    | `BIG_FRAME` | Negotiate up to 256 KiB record frames.         |
//! | 2    | `PIPELINE`  | Allow up-to-N records in flight per direction. |
//! | 3-15 | reserved    | Must be sent as zero, ignored on receipt.      |
//!
//! ## Negotiation rule
//!
//! Each peer advertises its supported set. Agreed = local AND peer.
//! No peer can unilaterally enable a feature; both must support it.
//!
//! ## Why not a TLV
//!
//! A bitfield is fixed-size (no length prefix to fuzz), atomic to
//! parse (no parser bugs possible), and covers all v1.5 features
//! with capacity for v1.6+ growth. If we ever need string- or
//! length-typed extensions we'll add a separate negotiated TLV blob,
//! not stretch this primitive.
//!
//! ## Downgrade resistance
//!
//! The advertised bitfield is part of the signed transcript. An
//! attacker cannot strip a bit on the wire because the receiver's
//! transcript would diverge from the sender's, and the signature
//! over the transcript would fail. See the Tamarin lemma
//! `downgrade_resistance` (added in v1.5).

use std::fmt;

/// Bit 0: session-resumption tickets.
pub const EXT_RESUME: u16 = 0b0000_0000_0000_0001;
/// Bit 1: negotiate large frame size.
pub const EXT_BIG_FRAME: u16 = 0b0000_0000_0000_0010;
/// Bit 2: pipelining.
pub const EXT_PIPELINE: u16 = 0b0000_0000_0000_0100;

/// Mask of currently-defined bits. Used to ignore future bits we
/// don't understand from a v1.6+ peer (forward compatibility).
pub const EXT_KNOWN_BITS: u16 = EXT_RESUME | EXT_BIG_FRAME | EXT_PIPELINE;

/// A v1.5 extension advertisement.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Extensions(pub u16);

impl Extensions {
    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn all_v1_5() -> Self {
        Self(EXT_KNOWN_BITS)
    }

    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    pub fn has(self, bit: u16) -> bool {
        self.0 & bit == bit && bit != 0
    }

    pub fn set(&mut self, bit: u16) {
        self.0 |= bit;
    }

    pub fn clear(&mut self, bit: u16) {
        self.0 &= !bit;
    }

    /// Compute the agreed extension set: `self AND peer`, masked to
    /// known bits. Bits we don't recognize are silently dropped —
    /// a v1.6 client advertising a v1.6 bit to a v1.5 server still
    /// gets all common v1.5 features.
    pub fn agree(self, peer: Extensions) -> Extensions {
        Extensions((self.0 & peer.0) & EXT_KNOWN_BITS)
    }

    pub fn encode(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    pub fn decode(b: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(b))
    }
}

impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if self.has(EXT_RESUME) { parts.push("RESUME"); }
        if self.has(EXT_BIG_FRAME) { parts.push("BIG_FRAME"); }
        if self.has(EXT_PIPELINE) { parts.push("PIPELINE"); }
        let unknown = self.0 & !EXT_KNOWN_BITS;
        if unknown != 0 {
            return write!(f, "Extensions({} | unknown=0x{:04x})", parts.join(" | "), unknown);
        }
        if parts.is_empty() {
            write!(f, "Extensions(empty)")
        } else {
            write!(f, "Extensions({})", parts.join(" | "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_has_no_bits() {
        let e = Extensions::empty();
        assert!(!e.has(EXT_RESUME));
        assert!(!e.has(EXT_BIG_FRAME));
        assert!(!e.has(EXT_PIPELINE));
    }

    #[test]
    fn set_clear_round_trip() {
        let mut e = Extensions::empty();
        e.set(EXT_RESUME);
        assert!(e.has(EXT_RESUME));
        e.clear(EXT_RESUME);
        assert!(!e.has(EXT_RESUME));
    }

    #[test]
    fn agree_is_intersection() {
        let local = Extensions::from_bits(EXT_RESUME | EXT_BIG_FRAME);
        let peer = Extensions::from_bits(EXT_RESUME | EXT_PIPELINE);
        let agreed = local.agree(peer);
        assert!(agreed.has(EXT_RESUME));
        assert!(!agreed.has(EXT_BIG_FRAME));
        assert!(!agreed.has(EXT_PIPELINE));
    }

    #[test]
    fn agree_drops_unknown_future_bits() {
        // A v1.6 peer might advertise bit 7. Our agree() must mask
        // that out — we can't enable a feature we don't implement.
        let local = Extensions::all_v1_5();
        let peer = Extensions::from_bits(0xFFFF);
        let agreed = local.agree(peer);
        assert_eq!(agreed.0, EXT_KNOWN_BITS);
    }

    #[test]
    fn empty_agreement_is_v1_4_compat() {
        // A v1.4 peer omits the extension entirely; we model that as
        // an all-zero advertisement.
        let local = Extensions::all_v1_5();
        let v14_peer = Extensions::empty();
        assert_eq!(local.agree(v14_peer), Extensions::empty());
    }

    #[test]
    fn encode_decode_roundtrip() {
        for bits in [0u16, EXT_RESUME, EXT_BIG_FRAME, EXT_PIPELINE,
                      EXT_RESUME | EXT_BIG_FRAME, 0xFFFF] {
            let e = Extensions::from_bits(bits);
            assert_eq!(Extensions::decode(e.encode()), e);
        }
    }

    #[test]
    fn debug_format_lists_set_bits() {
        let e = Extensions::from_bits(EXT_RESUME | EXT_BIG_FRAME);
        let s = format!("{:?}", e);
        assert!(s.contains("RESUME"));
        assert!(s.contains("BIG_FRAME"));
        assert!(!s.contains("PIPELINE"));
    }

    #[test]
    fn debug_format_empty() {
        assert_eq!(format!("{:?}", Extensions::empty()), "Extensions(empty)");
    }

    #[test]
    fn debug_format_unknown_bits_visible() {
        let e = Extensions::from_bits(0x8000);
        let s = format!("{:?}", e);
        assert!(s.contains("unknown=0x8000"));
    }

    #[test]
    fn agree_is_commutative() {
        // Important security property: order of agreement doesn't
        // change the outcome.
        let a = Extensions::from_bits(0b1011);
        let b = Extensions::from_bits(0b0111);
        assert_eq!(a.agree(b), b.agree(a));
    }

    #[test]
    fn cannot_unilaterally_enable() {
        // The whole point of agree() — even if local advertises
        // every bit, the agreed set is bounded by what peer offers.
        let local = Extensions::all_v1_5();
        let peer = Extensions::from_bits(EXT_RESUME);
        let agreed = local.agree(peer);
        assert_eq!(agreed, Extensions::from_bits(EXT_RESUME));
    }
}
