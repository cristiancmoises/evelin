// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review

//! `EVLN-EXT-1.5` extension negotiation primitive (v1.5.0).
//!
//! ## Status (corrected in v3.4): provided, but NOT wired into the
//! live connection path
//!
//! This module provides the **data type and combination logic** for
//! a future negotiated-extension mechanism. As of v3.4 it is **not**
//! exchanged on the wire by the shipping client or server: the live
//! connection path (see `evelin-client`/`evelin-server` `main`)
//! performs the handshake and then constructs the record layer at
//! **fixed build-time defaults** — it does not send or parse an
//! extension advertisement. The `Extensions` type is used only by
//! this crate's tests and the server CVE-regression tests.
//!
//! Practically this means the features below are controlled by the
//! build defaults, NOT by negotiation:
//!
//! - **Frame size**: since v2.5 the record layer defaults both
//!   sender and receiver to `MAX_FRAME_LEN_BIG` (1 MiB)
//!   unconditionally. The `BIG_FRAME` bit is therefore not needed to
//!   unlock large frames, and is not negotiated.
//! - **Pipeline depth / resume**: not wired to this bitfield in the
//!   live path either.
//!
//! ## Why there is NO live downgrade vulnerability today
//!
//! A downgrade attack strips a negotiated option on the wire. There
//! is no extension negotiation on the wire to strip: both peers use
//! the same fixed build-time frame size, so an active attacker
//! cannot force a weaker setting by tampering with an advertisement
//! that is never sent. The absence of negotiation is, for now, the
//! reason downgrade is not reachable — not a transcript binding.
//!
//! ## Wire format (of the primitive, if/when it is wired in)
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
//! ## Negotiation rule (of the primitive)
//!
//! Each peer advertises its supported set. Agreed = local AND peer.
//! No peer can unilaterally enable a feature; both must support it.
//! This `agree()` logic is implemented and tested here; it is simply
//! not driven by any live wire exchange yet.
//!
//! ## REQUIRED property if this is ever wired into the handshake
//!
//! If a future version exchanges this bitfield during connection
//! setup, the advertised bytes from BOTH peers MUST be folded into
//! the signed handshake transcript (e.g. via a new
//! `transcript_label::EXTENSIONS` label, alongside the existing
//! HELLO_CLIENT / HELLO_SERVER / FINISH labels), so that stripping
//! or flipping a bit on the wire makes the two transcripts diverge
//! and the transcript signature fail. The transcript today
//! (`HelloClient`/`HelloServer` bodies = kem material || id key ||
//! nonce) does NOT contain extension bits, because no extension
//! bits are exchanged. The regression test
//! `live_frame_size_is_fixed_default_not_negotiated` (in
//! `evelin-record`) pins the current fixed-default behaviour so this
//! requirement is not forgotten when negotiation is added.
//!
//! ## Note on the Tamarin model
//!
//! `verification/tamarin/evelin-v1.5-extensions.spthy` contains a
//! `downgrade_resistance` lemma, but it is marked **OPEN** (stated,
//! not machine-proven — no prover is run in this environment), and
//! that model assumes a hybrid `X25519_shared` KEX that the
//! transport does not implement (see the v3.3 correction: the
//! handshake is single ML-KEM-1024 + single ML-DSA-87). The lemma
//! therefore documents an intended property of an aspirational
//! design, not a verified property of the shipping code. Do not cite
//! it as proof of downgrade resistance for the current
//! implementation.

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
        if self.has(EXT_RESUME) {
            parts.push("RESUME");
        }
        if self.has(EXT_BIG_FRAME) {
            parts.push("BIG_FRAME");
        }
        if self.has(EXT_PIPELINE) {
            parts.push("PIPELINE");
        }
        let unknown = self.0 & !EXT_KNOWN_BITS;
        if unknown != 0 {
            return write!(
                f,
                "Extensions({} | unknown=0x{:04x})",
                parts.join(" | "),
                unknown
            );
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
        for bits in [
            0u16,
            EXT_RESUME,
            EXT_BIG_FRAME,
            EXT_PIPELINE,
            EXT_RESUME | EXT_BIG_FRAME,
            0xFFFF,
        ] {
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
