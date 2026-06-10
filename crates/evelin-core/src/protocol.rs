// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Protocol-level constants and small enums.
//!
//! Anything in this module that is read off the wire is
//! covered by the wire-format-stability commitment described
//! in `docs/LTS_POLICY.md`. Changes here are 2.0 territory.

use zeroize::Zeroize;

/// Magic bytes prefixing every Evelin connection. ASCII "EVLN".
pub const EVELIN_MAGIC: [u8; 4] = *b"EVLN";

/// Wire-protocol version. v0.1.0 ships v1.
pub const PROTOCOL_V1: u16 = 1;

/// Protocol version 2 (v4.0): adds a transcript-bound capability
/// block to the HelloClient/HelloServer bodies. Opt-in; v1 remains
/// the default and is byte-identical on the wire.
pub const PROTOCOL_V2: u16 = 2;

/// Length of a per-message nonce field (32 bytes, contributed
/// by each side and mixed into the transcript).
pub const NONCE_LEN: usize = 32;

/// Length of the session-derived AEAD key. Matches
/// ChaCha20-Poly1305 key length.
pub const SESSION_KEY_LEN: usize = 32;

/// Length of the transcript hash. SHA-512 → 64 bytes.
pub const TRANSCRIPT_HASH_LEN: usize = 64;

/// Maximum size of a single record-layer frame, including the
/// AEAD tag but excluding the 4-byte length prefix.
///
/// 16 KiB matches the conservative default many SSH-derived
/// protocols use. See `docs/THREAT_MODEL.md` D-2.
///
/// This is the **default** cap. When both peers offer the
/// `EVLN-EXT-1.5::BIG_FRAME` bit, the negotiated cap rises to
/// [`BIG_FRAME_LEN`] for the lifetime of the session.
/// Default maximum frame size on the wire. Matches v1.5 and earlier;
/// what every peer accepts unconditionally.
///
/// 16 KiB strikes a balance: large enough for most application-layer
/// messages to fit in one record (one AEAD seal/open), small enough
/// that a single-frame attack can't exhaust receiver memory before
/// the rate limiter notices.
pub const MAX_FRAME_LEN: usize = 16 * 1024;

/// Maximum frame size when the BIG_FRAME extension is negotiated
/// (v1.6+, raised in v2.1+). Improves throughput on large-file
/// transfers by reducing per-record AEAD overhead.
///
/// **v2.1: raised to 1 MiB** (was 256 KiB). On a 1 GiB transfer
/// this is now ~16,000× fewer AEAD ops vs the default frame
/// size. Memory cost: each in-flight frame allocates 1 MiB; with
/// the v2.1 default pipeline_depth=16 and channel_window=16 MiB,
/// per-channel high-water is ~16 MiB.
///
/// Operators on memory-constrained hosts can pin BIG_FRAME to
/// the v1.6 size via `[runtime] max_frame_bytes = 262144` in
/// server.toml.
pub const MAX_FRAME_LEN_BIG: usize = 1024 * 1024;

/// Direction tag mixed into AEAD nonces for key separation.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Client → server.
    ClientToServer = 0x01,
    /// Server → client.
    ServerToClient = 0x02,
}

impl Direction {
    /// Returns the opposite direction.
    pub const fn flip(self) -> Self {
        match self {
            Self::ClientToServer => Self::ServerToClient,
            Self::ServerToClient => Self::ClientToServer,
        }
    }

    /// Tag byte used in nonce derivation.
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// Wire-protocol version newtype. Distinct from the package
/// version (the spec evolves separately from the implementation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Zeroize)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// Latest version this build understands.
    pub const LATEST: Self = Self(PROTOCOL_V1);

    /// Returns true if this build can speak `other`. v0.1
    /// implements v1 only and refuses anything else.
    pub fn is_compatible_with(self, other: Self) -> bool {
        self == other && self == Self::LATEST
    }
}

/// HKDF info strings. Keep these stable — they are part of
/// the wire protocol's KDF derivation and a change here is
/// not interoperable.
pub mod kdf_info {
    /// HKDF info for the client→server AEAD key.
    pub const C2S_KEY: &[u8] = b"evelin v1 c2s key";
    /// HKDF info for the server→client AEAD key.
    pub const S2C_KEY: &[u8] = b"evelin v1 s2c key";
    /// HKDF info for an application-bound exporter key.
    pub const EXPORTER: &[u8] = b"evelin v1 exporter";
}

/// Domain-separation labels for transcript hashing. Each
/// message type gets a distinct label so the same bytes in
/// different positions can't be confused.
pub mod transcript_label {
    /// Transcript label for the client's first message.
    pub const HELLO_CLIENT: &[u8] = b"evelin/1/hello-client";
    /// Transcript label for the server's response.
    pub const HELLO_SERVER: &[u8] = b"evelin/1/hello-server";
    /// Transcript label for the client's `Finish` message.
    pub const FINISH: &[u8] = b"evelin/1/finish";

    // v4.0 (protocol v2): distinct labels so a v2 transcript — whose
    // HelloClient/HelloServer bodies carry an appended, signed
    // capability block — is domain-separated from a v1 transcript.
    // A peer parsing one version can never compute a transcript that
    // collides with the other version's, which (together with the
    // capability block living in the signed body) is what makes
    // version/capability downgrade abort the handshake.
    /// v2 transcript label for the client's first message.
    pub const HELLO_CLIENT_V2: &[u8] = b"evelin/2/hello-client";
    /// v2 transcript label for the server's response.
    pub const HELLO_SERVER_V2: &[u8] = b"evelin/2/hello-server";
    /// v2 transcript label for the client's `Finish` message.
    pub const FINISH_V2: &[u8] = b"evelin/2/finish";
}
