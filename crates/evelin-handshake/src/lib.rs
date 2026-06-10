// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Evelin handshake state machine.
//
// The protocol is a 3-message authenticated key exchange:
//
//   C → S: HelloClient { version, kem_pk, id_pk, nonce }
//   S → C: HelloServer { id_pk, kem_ct, nonce, server_sig }
//   C → S: Finish      { client_sig }
//
// After Finish, both sides hold:
//   - a verified peer identity (ML-DSA-87 public key);
//   - a 32-byte ML-KEM shared secret;
//   - a 64-byte transcript hash.
//
// From these, `evelin_crypto::derive_session_keys` produces
// the directional AEAD keys used by `evelin-record`.
//
// Authentication policy:
//   - The server side verifies the client's identity against
//     an authorized-keys set (caller-provided closure).
//   - The client side verifies the server's identity against
//     a known-host fingerprint (caller-provided closure).
//
// This crate is transport-agnostic: it consumes byte slices
// representing the wire messages and produces byte vectors
// representing the next message to send. The owner of the
// state machine is responsible for I/O and for tearing down
// the connection on any error.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

//! Evelin handshake state machine.

pub mod client;
pub mod messages;
pub mod server;
#[cfg(feature = "io")]
pub mod framing;

pub use client::ClientHandshake;
pub use messages::{
    HELLO_CLIENT_LEN, HELLO_SERVER_LEN, FINISH_LEN, HEADER_LEN,
    HELLO_CLIENT_FIXED_BODY_LEN, HELLO_SERVER_FIXED_BODY_LEN,
    HELLO_SERVER_SIG_LEN, MAX_CAPS_BLOCK_LEN,
};
pub use server::ServerHandshake;
// v4.0: re-export the negotiation surface so transport code can
// build offers and read the negotiated outcome without depending on
// evelin-negotiation directly.
pub use evelin_negotiation::{cap, log2_for_kib, Capabilities, Negotiated};

use evelin_core::Result;
use evelin_crypto::{Aead, SigPublicKey};

/// Result of a successful handshake.
///
/// Holds the authenticated peer identity and the two AEAD
/// codecs ready to encrypt/decrypt records. Drop this to
/// destroy all session key material.
pub struct HandshakeOutput {
    /// Verified identity of the remote peer.
    pub peer_identity: SigPublicKey,
    /// AEAD for outbound (this side encrypts).
    pub outbound: Aead,
    /// AEAD for inbound (this side decrypts).
    pub inbound: Aead,
    /// Final transcript hash (useful for channel binding /
    /// exporter values).
    pub transcript_hash: [u8; 64],
    /// v4.0: the negotiated capability outcome. Default (no
    /// capabilities) for protocol v1 connections.
    pub negotiated: Negotiated,
}

impl core::fmt::Debug for HandshakeOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeOutput")
            .field("peer_identity", &self.peer_identity)
            .finish_non_exhaustive()
    }
}

/// Closure type for authorizing a peer's verifying-key
/// fingerprint. Returns `Ok(())` if authorized.
pub type AuthorizeFn = dyn Fn(&[u8; 32]) -> Result<()>;
