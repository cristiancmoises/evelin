// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Evelin v4 capability negotiation — Sprint 1 of the v4.0 arc.
//!
//! # Why this exists
//!
//! The v3.4 audit found that Evelin shipped an extension primitive
//! that was never wired into the live handshake, and that earlier
//! docs falsely claimed it was transcript-bound and
//! downgrade-resistant. The v3.8 cleanup removed the aspirational
//! formal models. v4.0 is the *constructive* resolution: a real,
//! wire-evolving, **transcript-bound** capability negotiation that
//! is downgrade-resistant by construction.
//!
//! # The one design rule that makes this secure
//!
//! In the v3.x handshake, the message **header**
//! (`magic || version || msg_type || reserved`) is NOT fed into the
//! transcript hash — only the message **body** is (see
//! `evelin-handshake`'s `encode_body` / the `transcript_label`
//! domain separation). Therefore a capability block placed in the
//! header would be unauthenticated and a man-in-the-middle could
//! strip or alter it (a classic downgrade). **All negotiated
//! capabilities live in the message body**, which is covered by the
//! transcript hash that both peers sign with ML-DSA-87. Any
//! tampering changes the two peers' transcripts and the signatures
//! fail to verify — the handshake aborts. That is the entire basis
//! of downgrade resistance here, and it is why this module only
//! ever produces a canonical byte block to be embedded in the
//! signed body, never in the header.
//!
//! # Wire format (canonical, deterministic)
//!
//! ```text
//! CapabilityBlock :=
//!     u16  count                      (number of capabilities, big-endian)
//!     Capability * count              (strictly ascending by id, no dups)
//!
//! Capability :=
//!     u16  id                         (big-endian)
//!     u16  value_len                  (big-endian, <= MAX_VALUE_LEN)
//!     u8   value[value_len]
//! ```
//!
//! The empty block (`count == 0`) encodes to exactly the two bytes
//! `00 00`. A v4 peer that offers no capabilities is therefore wire
//! distinguishable from a v3 peer only by the presence of those two
//! bytes in the (new, longer) v2-protocol body — the v1-protocol
//! body is unchanged and byte-identical, so default v1 deployments
//! are untouched. (The live wiring of the longer v2 body is
//! Sprint 2; this crate is the self-contained, fully-tested core
//! that Sprint 2 will embed.)
//!
//! Canonical encoding (ascending ids, no duplicates, minimal
//! length) means the byte block is a deterministic function of the
//! capability set, so both peers hash identical bytes and equality
//! checks are unambiguous.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Maximum byte length of a single capability value. Keeps a
/// malicious peer from inflating the handshake; capability values
/// are tiny (a frame-size log, a feature flag), never bulk data.
pub const MAX_VALUE_LEN: usize = 256;

/// Maximum number of capabilities in a block. Bounds parse work.
pub const MAX_CAPABILITIES: usize = 64;

/// Largest possible canonical encoding: the `u16` count prefix plus
/// `MAX_CAPABILITIES` maximal entries (`id` + `value_len` +
/// `MAX_VALUE_LEN` value bytes). 2 + 64×260 = 16 642 bytes. Anything
/// longer cannot be a canonical block and may be rejected *before*
/// it is read off a stream (deep-review finding F-5: the previous
/// framing bound was `u16::MAX`, which is vacuous).
pub const MAX_ENCODED_LEN: usize = 2 + MAX_CAPABILITIES * (2 + 2 + MAX_VALUE_LEN);

/// Smallest `MAX_FRAME_LOG2` a conformant peer may advertise:
/// 2^14 = 16 KiB, the protocol-v1 base frame size that every
/// implementation must accept. Advertising less is a protocol
/// violation: the local record layer clamps *up* to 16 KiB, so
/// honouring a smaller advertisement is impossible and silently
/// clamping would make the sender exceed what the peer said it
/// accepts (deep-review finding F-1). `negotiate` rejects it.
pub const MIN_MAX_FRAME_LOG2: u8 = 14;

/// Capability identifiers. New capabilities get new ids; ids are
/// never reused or renumbered (forward/backward compatibility).
///
/// Sprint 1 defines the registry and the negotiation machinery.
/// The *behavioural* wiring of each capability lands in later
/// sprints (see the v4.0 sprint plan), but the ids and their
/// negotiation semantics are fixed here.
pub mod cap {
    /// Maximum record-layer frame size the sender is willing to
    /// receive, expressed as a base-2 logarithm (e.g. 20 = 1 MiB).
    /// Negotiated to the **minimum** of the two peers' advertised
    /// values (each side promises never to send a frame larger than
    /// the peer accepts). Value: 1 byte, the log2.
    pub const MAX_FRAME_LOG2: u16 = 0x0001;

    /// Peer supports the rekey/ratchet refresh handshake. Boolean
    /// presence capability (value: empty). Negotiated as logical AND
    /// (enabled only if BOTH advertise it).
    pub const REKEY: u16 = 0x0002;
}

/// Errors from decoding an untrusted capability block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationError {
    /// Buffer ended mid-structure.
    Truncated,
    /// Trailing bytes after the declared capabilities.
    Trailing,
    /// Capabilities not in strictly ascending id order, or a
    /// duplicate id — violates canonical form (and is how a
    /// tamperer might try to smuggle ambiguity).
    NotCanonical,
    /// A value field exceeded `MAX_VALUE_LEN`.
    ValueTooLong,
    /// More than `MAX_CAPABILITIES` entries.
    TooMany,
    /// A *known* capability carried a value of the wrong shape
    /// (`MAX_FRAME_LOG2` must be exactly one byte; `REKEY` must be
    /// empty). Unknown ids stay opaque — strictness applies only
    /// where semantics are defined.
    MalformedValue(u16),
    /// `MAX_FRAME_LOG2` below the v1 base (2^14 = 16 KiB). A
    /// conformant peer must accept at least the v1 frame size.
    FrameLog2TooSmall(u8),
}

impl core::fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::Truncated => "capability block truncated",
            Self::Trailing => "trailing bytes after capability block",
            Self::NotCanonical => "capabilities not canonically ordered",
            Self::ValueTooLong => "capability value too long",
            Self::TooMany => "too many capabilities",
            Self::MalformedValue(_) => "known capability has malformed value",
            Self::FrameLog2TooSmall(_) => "advertised max frame below v1 base (16 KiB)",
        };
        f.write_str(s)
    }
}

/// An ordered set of capabilities (id -> value). The `BTreeMap`
/// guarantees ascending iteration, which is exactly the canonical
/// wire order, so encoding is deterministic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    map: BTreeMap<u16, Vec<u8>>,
}

impl Capabilities {
    /// An empty capability set (encodes to `00 00`).
    pub fn new() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }

    /// Insert/replace a capability. Errors (and does not insert) if
    /// the value is too long or the set is already full. Callers
    /// build their own offer, so a failure here is a programming
    /// error — but it must be *visible*: prior to v4.1 this returned
    /// an ignorable `bool`, so a silently dropped capability could
    /// ship an offer that didn't match operator intent (deep-review
    /// finding F-4). `Result` is `#[must_use]`; ignoring it is now a
    /// compile-time (`-D warnings`) failure.
    pub fn set(&mut self, id: u16, value: Vec<u8>) -> Result<(), NegotiationError> {
        if value.len() > MAX_VALUE_LEN {
            return Err(NegotiationError::ValueTooLong);
        }
        if !self.map.contains_key(&id) && self.map.len() >= MAX_CAPABILITIES {
            return Err(NegotiationError::TooMany);
        }
        self.map.insert(id, value);
        Ok(())
    }

    /// Convenience: set a presence-only (empty-value) capability.
    pub fn set_flag(&mut self, id: u16) -> Result<(), NegotiationError> {
        self.set(id, Vec::new())
    }

    /// Convenience: set a single-byte-valued capability.
    pub fn set_u8(&mut self, id: u16, v: u8) -> Result<(), NegotiationError> {
        self.set(id, alloc::vec![v])
    }

    /// Get a capability value, if present.
    pub fn get(&self, id: u16) -> Option<&[u8]> {
        self.map.get(&id).map(Vec::as_slice)
    }

    /// True if a capability id is present.
    pub fn has(&self, id: u16) -> bool {
        self.map.contains_key(&id)
    }

    /// Number of capabilities.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True if no capabilities.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Encode to the canonical byte block (ascending id order).
    /// This is the byte string that is embedded in the **signed**
    /// handshake body and fed to the transcript hash.
    pub fn encode(&self) -> Vec<u8> {
        // count(2) + sum(2 + 2 + value_len)
        let cap_bytes: usize = self.map.values().map(|v| 4 + v.len()).sum();
        let mut out = Vec::with_capacity(2 + cap_bytes);
        out.extend_from_slice(&(self.map.len() as u16).to_be_bytes());
        for (id, value) in &self.map {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    /// Decode from an **untrusted** byte block, enforcing canonical
    /// form. Non-canonical input (unordered/duplicate ids, trailing
    /// bytes, oversize values) is rejected — both because it is
    /// malformed and because canonical-only decoding removes any
    /// wiggle room a tamperer might use to make two peers compute
    /// different capability sets from "equivalent" bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, NegotiationError> {
        if buf.len() < 2 {
            return Err(NegotiationError::Truncated);
        }
        let count = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if count > MAX_CAPABILITIES {
            return Err(NegotiationError::TooMany);
        }
        let mut map = BTreeMap::new();
        let mut off = 2usize;
        let mut prev_id: Option<u16> = None;
        for _ in 0..count {
            // id(2) + value_len(2)
            let header_end = off.checked_add(4).ok_or(NegotiationError::Truncated)?;
            if header_end > buf.len() {
                return Err(NegotiationError::Truncated);
            }
            let id = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let vlen = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
            off = header_end;
            if vlen > MAX_VALUE_LEN {
                return Err(NegotiationError::ValueTooLong);
            }
            // strictly ascending, no duplicates
            match prev_id {
                Some(p) if id <= p => return Err(NegotiationError::NotCanonical),
                _ => {}
            }
            prev_id = Some(id);
            let value_end = off.checked_add(vlen).ok_or(NegotiationError::Truncated)?;
            if value_end > buf.len() {
                return Err(NegotiationError::Truncated);
            }
            let value = buf[off..value_end].to_vec();
            off = value_end;
            map.insert(id, value);
        }
        if off != buf.len() {
            return Err(NegotiationError::Trailing);
        }
        Ok(Self { map })
    }
}

/// The agreed outcome of negotiation: shared feature support and
/// advertised acceptance bounds, reduced to their agreed values. This is computed
/// identically on both sides from the two (authenticated) offers,
/// so both sides reach the same `Negotiated` set without a second
/// round trip.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Negotiated {
    /// Agreed max frame size as log2, if either offered MAX_FRAME_LOG2.
    /// `None` means use the caller's default; neither v2 peer offered a bound.
    pub max_frame_log2: Option<u8>,
    /// Rekey enabled iff both peers advertised REKEY.
    pub rekey: bool,
}

/// Validate the *shape* of one authenticated offer's known
/// capabilities (deep-review findings F-1, F-2). Unknown ids are
/// opaque and pass untouched; strictness applies only where the
/// semantics are defined:
///
/// - `MAX_FRAME_LOG2` must be exactly one byte (previously the first
///   byte was read and any trailing bytes silently ignored), and
///   must be ≥ [`MIN_MAX_FRAME_LOG2`] — the record layer clamps up
///   to 16 KiB, so a smaller advertisement cannot be honoured and
///   silently clamping would make this side *send* frames larger
///   than the peer said it accepts.
/// - `REKEY` must be empty (presence-only flag).
fn validate_offer(c: &Capabilities) -> Result<(), NegotiationError> {
    if let Some(v) = c.get(cap::MAX_FRAME_LOG2) {
        if v.len() != 1 {
            return Err(NegotiationError::MalformedValue(cap::MAX_FRAME_LOG2));
        }
        if v[0] < MIN_MAX_FRAME_LOG2 {
            return Err(NegotiationError::FrameLog2TooSmall(v[0]));
        }
    }
    if let Some(v) = c.get(cap::REKEY) {
        if !v.is_empty() {
            return Err(NegotiationError::MalformedValue(cap::REKEY));
        }
    }
    Ok(())
}

/// Compute the negotiated outcome from the client's and server's
/// (authenticated) capability offers.
///
/// Determinism: this is a pure function of the two offers and uses
/// only commutative/associative reductions (min, logical-AND), so
/// `negotiate(c, s)` and `negotiate(s, c)` agree on shared fields.
/// Because each offer is bound into the signed transcript, a
/// man-in-the-middle cannot alter either input without aborting the
/// handshake — hence the negotiated result is itself authenticated.
///
/// v4.1: returns `Err` if either offer carries a *known* capability
/// in an invalid shape (see [`validate_offer`]). Both peers call
/// this with the same `(client, server)` argument order and the same
/// transcript-bound inputs, so on a malformed offer both compute the
/// identical error and abort coherently — a strict-validation
/// failure cannot desynchronise the two sides.
pub fn negotiate(
    client: &Capabilities,
    server: &Capabilities,
) -> Result<Negotiated, NegotiationError> {
    validate_offer(client)?;
    validate_offer(server)?;
    let max_frame_log2 = match (
        client.get(cap::MAX_FRAME_LOG2),
        server.get(cap::MAX_FRAME_LOG2),
    ) {
        // validate_offer guarantees exactly one byte each.
        (Some(c), Some(s)) => Some(c[0].min(s[0])),
        // An omitted capability cannot cancel the other side's advertised
        // acceptance bound. This also keeps both peers' reduction identical.
        (Some(c), None) => Some(c[0]),
        (None, Some(s)) => Some(s[0]),
        (None, None) => None,
    };
    let rekey = client.has(cap::REKEY) && server.has(cap::REKEY);
    Ok(Negotiated {
        max_frame_log2,
        rekey,
    })
}

/// Map an operator-facing frame size in KiB to the on-wire
/// `MAX_FRAME_LOG2` exponent. Accepts exactly the record layer's
/// supported range — powers of two in `[16, 1024]` KiB — and returns
/// the exponent in `[14, 20]`. Anything else is `None`: config
/// validation must reject it at startup rather than round silently.
pub fn log2_for_kib(kib: u32) -> Option<u8> {
    if !(16..=1024).contains(&kib) || !kib.is_power_of_two() {
        return None;
    }
    // kib = 2^t  ⇒  bytes = 2^(t+10)
    Some((kib.trailing_zeros() + 10) as u8)
}

impl Negotiated {
    /// The negotiated maximum frame length in bytes, if a frame size
    /// was negotiated. `2^max_frame_log2`, computed with saturating
    /// shift so an out-of-range exponent maps to `usize::MAX` (the
    /// record layer then clamps into its supported range). Returns
    /// `None` when no frame size was negotiated (v1, or neither side
    /// offered), in which case the caller keeps its default. In v2,
    /// a bound advertised by either peer is retained.
    pub fn max_frame_bytes(&self) -> Option<usize> {
        self.max_frame_log2.map(|log2| {
            if (log2 as u32) >= usize::BITS {
                usize::MAX
            } else {
                1usize << log2
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn empty_block_is_two_zero_bytes() {
        let c = Capabilities::new();
        assert_eq!(c.encode(), vec![0u8, 0u8]);
        let back = Capabilities::decode(&[0, 0]).unwrap();
        assert!(back.is_empty());
    }

    #[test]
    fn roundtrip_canonical() {
        let mut c = Capabilities::new();
        c.set_u8(cap::MAX_FRAME_LOG2, 20).unwrap();
        c.set_flag(cap::REKEY).unwrap();
        let enc = c.encode();
        let dec = Capabilities::decode(&enc).unwrap();
        assert_eq!(c, dec);
        assert_eq!(dec.get(cap::MAX_FRAME_LOG2), Some(&[20u8][..]));
        assert!(dec.has(cap::REKEY));
    }

    #[test]
    fn encode_is_ascending_by_id() {
        // Insert out of order; encode must still be ascending.
        let mut c = Capabilities::new();
        c.set_flag(cap::REKEY).unwrap(); // id 2
        c.set_u8(cap::MAX_FRAME_LOG2, 18).unwrap(); // id 1
        let enc = c.encode();
        // count=2, then id 0x0001 before id 0x0002
        assert_eq!(&enc[0..2], &[0x00, 0x02]);
        assert_eq!(&enc[2..4], &[0x00, 0x01]); // first cap id = 1
    }

    #[test]
    fn decode_rejects_unordered_ids() {
        // count=2, id=2 then id=1 (descending) -> NotCanonical
        let buf = [0, 2, 0, 2, 0, 0, 0, 1, 0, 0];
        assert_eq!(
            Capabilities::decode(&buf),
            Err(NegotiationError::NotCanonical)
        );
    }

    #[test]
    fn decode_rejects_duplicate_ids() {
        // count=2, id=1 twice -> NotCanonical (id <= prev)
        let buf = [0, 2, 0, 1, 0, 0, 0, 1, 0, 0];
        assert_eq!(
            Capabilities::decode(&buf),
            Err(NegotiationError::NotCanonical)
        );
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        // count=0 but 1 trailing byte
        let buf = [0, 0, 0xFF];
        assert_eq!(Capabilities::decode(&buf), Err(NegotiationError::Trailing));
    }

    #[test]
    fn decode_rejects_truncated_header() {
        assert_eq!(Capabilities::decode(&[0]), Err(NegotiationError::Truncated));
        // count=1 but no capability bytes
        assert_eq!(
            Capabilities::decode(&[0, 1]),
            Err(NegotiationError::Truncated)
        );
        // count=1, id+len present claiming 5 value bytes, none follow
        assert_eq!(
            Capabilities::decode(&[0, 1, 0, 1, 0, 5]),
            Err(NegotiationError::Truncated)
        );
    }

    #[test]
    fn decode_rejects_oversize_count() {
        let buf = [0xFF, 0xFF]; // count = 65535 > MAX_CAPABILITIES
        assert_eq!(Capabilities::decode(&buf), Err(NegotiationError::TooMany));
    }

    #[test]
    fn decode_rejects_oversize_value() {
        // count=1, id=1, value_len=257 (> MAX_VALUE_LEN)
        let buf = [0, 1, 0, 1, 0x01, 0x01];
        assert_eq!(
            Capabilities::decode(&buf),
            Err(NegotiationError::ValueTooLong)
        );
    }

    #[test]
    fn negotiate_frame_size_takes_minimum() {
        let mut c = Capabilities::new();
        c.set_u8(cap::MAX_FRAME_LOG2, 22).unwrap(); // client accepts up to 4 MiB
        let mut s = Capabilities::new();
        s.set_u8(cap::MAX_FRAME_LOG2, 20).unwrap(); // server accepts up to 1 MiB
        let n = negotiate(&c, &s).unwrap();
        assert_eq!(n.max_frame_log2, Some(20)); // min
        // commutative on the shared field
        assert_eq!(negotiate(&s, &c).unwrap().max_frame_log2, Some(20));
    }

    #[test]
    fn negotiate_frame_size_retains_either_peers_bound() {
        let empty = Capabilities::new();
        for log2 in [14, 20, 22] {
            let mut bounded = Capabilities::new();
            bounded.set_u8(cap::MAX_FRAME_LOG2, log2).unwrap();
            assert_eq!(
                negotiate(&bounded, &empty).unwrap().max_frame_log2,
                Some(log2)
            );
            assert_eq!(
                negotiate(&empty, &bounded).unwrap().max_frame_log2,
                Some(log2)
            );
        }
        assert_eq!(negotiate(&empty, &empty).unwrap().max_frame_log2, None);
    }

    // ---- v4.1 deep-review fixes ----

    // F-1: an advertisement below the v1 base (2^14 = 16 KiB) cannot
    // be honoured (the record layer clamps up), so it must abort —
    // not silently clamp the sender above what the peer accepts.
    // Both argument orders produce the same error (coherent abort).
    #[test]
    fn negotiate_rejects_frame_log2_below_v1_base() {
        let mut low = Capabilities::new();
        low.set_u8(cap::MAX_FRAME_LOG2, 13).unwrap(); // 8 KiB — below base
        let mut ok = Capabilities::new();
        ok.set_u8(cap::MAX_FRAME_LOG2, 20).unwrap();
        assert_eq!(
            negotiate(&low, &ok).unwrap_err(),
            NegotiationError::FrameLog2TooSmall(13)
        );
        assert_eq!(
            negotiate(&ok, &low).unwrap_err(),
            NegotiationError::FrameLog2TooSmall(13)
        );
        // exactly the base is conformant: 2^14 = 16 KiB
        let mut base = Capabilities::new();
        base.set_u8(cap::MAX_FRAME_LOG2, MIN_MAX_FRAME_LOG2)
            .unwrap();
        let n = negotiate(&base, &ok).unwrap();
        assert_eq!(n.max_frame_bytes(), Some(16 * 1024));
    }

    // F-2: known capabilities are validated strictly — a multi-byte
    // MAX_FRAME_LOG2 (previously: first byte read, rest silently
    // ignored) and a non-empty REKEY (previously: presence-only
    // check) now abort. Unknown ids remain opaque.
    #[test]
    fn negotiate_rejects_malformed_known_values() {
        let ok = {
            let mut c = Capabilities::new();
            c.set_u8(cap::MAX_FRAME_LOG2, 20).unwrap();
            c
        };
        let mut multi = Capabilities::new();
        multi.set(cap::MAX_FRAME_LOG2, alloc::vec![20, 0]).unwrap();
        assert_eq!(
            negotiate(&multi, &ok).unwrap_err(),
            NegotiationError::MalformedValue(cap::MAX_FRAME_LOG2)
        );

        let mut rekey_val = Capabilities::new();
        rekey_val.set(cap::REKEY, alloc::vec![1]).unwrap();
        assert_eq!(
            negotiate(&ok, &rekey_val).unwrap_err(),
            NegotiationError::MalformedValue(cap::REKEY)
        );

        // unknown ids stay opaque: any value shape passes
        let mut unknown = Capabilities::new();
        unknown.set(0x7777, alloc::vec![1, 2, 3]).unwrap();
        assert!(negotiate(&unknown, &ok).is_ok());
    }

    // F-5 support: MAX_ENCODED_LEN is exactly the codec's canonical
    // maximum — locked by constructing the maximal block.
    #[test]
    fn max_encoded_len_locks_to_codec_maximum() {
        let mut caps = Capabilities::new();
        for id in 0..MAX_CAPABILITIES as u16 {
            caps.set(id, alloc::vec![0xAA; MAX_VALUE_LEN]).unwrap();
        }
        let enc = caps.encode();
        assert_eq!(enc.len(), MAX_ENCODED_LEN);
        // and it still decodes (the bound is reachable, not slack)
        assert_eq!(Capabilities::decode(&enc).unwrap(), caps);
    }

    // MIN_MAX_FRAME_LOG2 is locked to the record layer's v1 base so
    // the two constants cannot drift apart silently.
    #[test]
    fn min_frame_log2_locks_to_record_layer_base() {
        assert_eq!(
            1usize << MIN_MAX_FRAME_LOG2,
            evelin_core::protocol::MAX_FRAME_LEN
        );
    }

    // v4.1 feature: operator KiB → wire exponent mapping. Exact
    // range, no silent rounding.
    #[test]
    fn log2_for_kib_table() {
        assert_eq!(log2_for_kib(16), Some(14));
        assert_eq!(log2_for_kib(32), Some(15));
        assert_eq!(log2_for_kib(64), Some(16));
        assert_eq!(log2_for_kib(256), Some(18));
        assert_eq!(log2_for_kib(1024), Some(20));
        assert_eq!(log2_for_kib(0), None);
        assert_eq!(log2_for_kib(8), None); // below record-layer floor
        assert_eq!(log2_for_kib(48), None); // not a power of two
        assert_eq!(log2_for_kib(2048), None); // above record-layer cap
        // consistency with the negotiated-bytes path
        for kib in [16u32, 32, 64, 128, 256, 512, 1024] {
            let log2 = log2_for_kib(kib).unwrap();
            let n = Negotiated {
                max_frame_log2: Some(log2),
                rekey: false,
            };
            assert_eq!(n.max_frame_bytes(), Some(kib as usize * 1024));
        }
    }

    #[test]
    fn negotiate_rekey_is_logical_and() {
        let mut both = Capabilities::new();
        both.set_flag(cap::REKEY).unwrap();
        assert!(negotiate(&both, &both).unwrap().rekey);

        let neither = Capabilities::new();
        assert!(!negotiate(&both, &neither).unwrap().rekey);
        assert!(!negotiate(&neither, &both).unwrap().rekey);
    }

    #[test]
    fn max_frame_bytes_converts_log2() {
        let mut c = Capabilities::new();
        c.set_u8(cap::MAX_FRAME_LOG2, 20).unwrap();
        let mut s = Capabilities::new();
        s.set_u8(cap::MAX_FRAME_LOG2, 18).unwrap();
        // min(20,18)=18 -> 2^18 = 262144
        assert_eq!(negotiate(&c, &s).unwrap().max_frame_bytes(), Some(262_144));
        // none negotiated -> None (caller keeps default)
        assert_eq!(Negotiated::default().max_frame_bytes(), None);
        // saturating on absurd exponent
        let n = Negotiated {
            max_frame_log2: Some(255),
            rekey: false,
        };
        assert_eq!(n.max_frame_bytes(), Some(usize::MAX));
    }

    /// Downgrade-resistance property at the data level: because the
    /// agreed result is a pure function of the two encoded offers,
    /// ANY change to either offer's bytes changes that offer's
    /// decoded capabilities (or fails to decode). In the live
    /// handshake those bytes are inside the signed transcript, so a
    /// flip either fails to decode or yields a different transcript
    /// hash → signature failure. Here we assert the data-level half:
    /// flipping any byte of a non-empty offer changes the decoded
    /// set or errors (never silently decodes to the same set).
    #[test]
    fn any_byte_flip_changes_or_breaks_decode() {
        let mut c = Capabilities::new();
        c.set_u8(cap::MAX_FRAME_LOG2, 20).unwrap();
        c.set_flag(cap::REKEY).unwrap();
        let base = c.encode();
        for i in 0..base.len() {
            for bit in 0..8 {
                let mut m = base.clone();
                m[i] ^= 1 << bit;
                if m == base {
                    continue;
                }
                match Capabilities::decode(&m) {
                    Err(_) => {}                       // tamper detected by codec
                    Ok(other) => assert_ne!(other, c), // or yields a different set
                }
            }
        }
    }

    // ---- v4.0 Sprint 6: deterministic property / fuzz coverage ----
    //
    // Same discipline as the v3.8 channel-wire fuzzing: a seeded LCG
    // (no new dependency, fully deterministic in CI) drives hundreds
    // of thousands of inputs through the untrusted `decode` path. The
    // capability decoder has length arithmetic, a bounded loop, and
    // slicing — exactly the shape that hides panics on adversarial
    // input. These assert the never-panic and roundtrip guarantees.

    struct Lcg(u64);
    impl Lcg {
        fn next_u32(&mut self) -> u32 {
            // Numerical Recipes LCG constants.
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 32) as u32
        }
        fn byte(&mut self) -> u8 {
            (self.next_u32() & 0xff) as u8
        }
        fn range(&mut self, n: usize) -> usize {
            if n == 0 {
                0
            } else {
                (self.next_u32() as usize) % n
            }
        }
    }

    // 1. Arbitrary bytes must never panic decode — it returns Ok or
    //    Err, never unwinds (no slice OOB, no overflow).
    #[test]
    fn fuzz_decode_never_panics_on_arbitrary_bytes() {
        let mut rng = Lcg(0x1234_5678_9abc_def0);
        for _ in 0..300_000 {
            let len = rng.range(40);
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                buf.push(rng.byte());
            }
            // must not panic; result is irrelevant
            let _ = Capabilities::decode(&buf);
        }
    }

    // 2. Bytes shaped like a plausible capability block (valid count,
    //    structured entries with random ids/lengths) must also never
    //    panic, exercising the loop/slice paths more deeply.
    #[test]
    fn fuzz_decode_never_panics_on_structured_bytes() {
        let mut rng = Lcg(0xfeed_face_dead_beef);
        for _ in 0..200_000 {
            let count = rng.range(70); // sometimes > MAX_CAPABILITIES
            let mut buf = Vec::new();
            buf.extend_from_slice(&(count as u16).to_be_bytes());
            for _ in 0..count.min(70) {
                let id = (rng.next_u32() as u16).to_be_bytes();
                let vlen = rng.range(300); // sometimes > MAX_VALUE_LEN
                buf.extend_from_slice(&id);
                buf.extend_from_slice(&(vlen as u16).to_be_bytes());
                // append a random (possibly short/long) value
                let actual = rng.range(vlen.max(1));
                for _ in 0..actual {
                    buf.push(rng.byte());
                }
            }
            let _ = Capabilities::decode(&buf);
        }
    }

    // 3. Roundtrip: any valid capability set survives encode→decode.
    #[test]
    fn fuzz_roundtrip_valid_capabilities() {
        let mut rng = Lcg(0x0bad_c0de_cafe_f00d);
        for _ in 0..50_000 {
            let mut caps = Capabilities::new();
            let n = rng.range(MAX_CAPABILITIES + 1);
            for _ in 0..n {
                let id = rng.next_u32() as u16;
                let vlen = rng.range(MAX_VALUE_LEN + 1);
                let mut v = Vec::with_capacity(vlen);
                for _ in 0..vlen {
                    v.push(rng.byte());
                }
                caps.set(id, v).unwrap(); // generated within limits; must insert
            }
            let enc = caps.encode();
            let dec = Capabilities::decode(&enc).expect("valid caps must decode");
            assert_eq!(dec, caps, "roundtrip mismatch");
            // canonical: re-encoding the decoded set is byte-identical
            assert_eq!(dec.encode(), enc, "encoding not canonical");
        }
    }

    // 4. Truncating a valid encoding at any point must Err (never
    //    panic) — the prefix is incomplete, not silently accepted.
    #[test]
    fn fuzz_truncated_valid_encodings_error_never_panic() {
        let mut rng = Lcg(0x5151_5151_2727_2727);
        for _ in 0..20_000 {
            let mut caps = Capabilities::new();
            let n = rng.range(8);
            for _ in 0..n {
                caps.set_u8(rng.next_u32() as u16, rng.byte()).unwrap();
            }
            let enc = caps.encode();
            if enc.len() <= 2 {
                continue;
            }
            let cut = 2 + rng.range(enc.len() - 2); // keep at least the count
            let truncated = &enc[..cut];
            if truncated.len() == enc.len() {
                continue;
            }
            // either a clean Err, or (if the cut happens to land on a
            // valid shorter block) a successful decode — never panic.
            let _ = Capabilities::decode(truncated);
        }
    }
}
