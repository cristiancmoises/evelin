// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Client side of the Evelin handshake.

use evelin_core::{Direction, Error, Result, Transcript, transcript_label};
use evelin_crypto::{
    Aead, KemDecapKey, SigPublicKey, SigSecretKey, derive_session_keys, kem, os_rng,
};
use evelin_negotiation::{negotiate, Capabilities, Negotiated};

use crate::messages::{Finish, HelloClient, HelloServer};
use crate::HandshakeOutput;

/// Authorize a server's verifying-key fingerprint. The closure
/// is called with the SHA-256 of the encoded ML-DSA-87
/// verifying key. Return `Ok(())` to accept, or
/// `Err(Error::Unauthorized)` to reject.
pub type ServerAuthorizer<'a> = &'a (dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync);

/// Driver for the client-side handshake.
///
/// Holds the long-term identity key, the ephemeral KEM
/// keypair, and the running transcript. Consumed when the
/// handshake completes (or fails).
pub struct ClientHandshake<'a> {
    identity: SigSecretKey,
    kem_dk: KemDecapKey,
    transcript: Transcript,
    client_nonce: [u8; 32],
    authorize_server: ServerAuthorizer<'a>,
    /// The capability set this client offered (`None` for v1).
    offer: Option<Capabilities>,
}

impl<'a> core::fmt::Debug for ClientHandshake<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientHandshake").finish_non_exhaustive()
    }
}

impl<'a> ClientHandshake<'a> {
    /// Build the first message and the in-flight state.
    ///
    /// `offer` selects the protocol version: `None` ⇒ protocol v1
    /// (byte-identical to pre-v4.0 on the wire); `Some(caps)` ⇒
    /// protocol v2, offering `caps` in the signed handshake body.
    ///
    /// Returns the bytes to send to the server.
    pub fn start(
        identity: SigSecretKey,
        authorize_server: ServerAuthorizer<'a>,
        offer: Option<Capabilities>,
    ) -> Result<(Self, Vec<u8>)> {
        let mut rng = os_rng();
        let (kem_dk, kem_ek) = kem::generate_keypair(&mut rng);

        let mut nonce = [0u8; 32];
        use rand_core::Rng as _;
        rng.fill_bytes(&mut nonce);

        let hc = HelloClient {
            kem_pk: kem_ek,
            id_pk: identity.public_key(),
            nonce,
            capabilities: offer.clone(),
        };
        let on_wire = hc.encode();

        let label = if offer.is_some() {
            transcript_label::HELLO_CLIENT_V2
        } else {
            transcript_label::HELLO_CLIENT
        };
        let mut transcript = Transcript::new();
        transcript.extend(label, &hc.encode_body());

        let st = ClientHandshake {
            identity,
            kem_dk,
            transcript,
            client_nonce: nonce,
            authorize_server,
            offer,
        };
        Ok((st, on_wire))
    }

    /// Process the server's `HelloServer` and produce the
    /// final `Finish`. Consumes `self` and returns the
    /// handshake output (session keys + verified peer
    /// identity).
    pub fn finish(mut self, server_msg_bytes: &[u8]) -> Result<(HandshakeOutput, Vec<u8>)> {
        let v2 = self.offer.is_some();
        let hs = HelloServer::decode(server_msg_bytes, v2)?;

        // The server must answer in the same protocol version the
        // client offered: a v2 client requires a v2 HelloServer
        // (carrying the server's capability block), and a v1 client
        // requires a v1 HelloServer. A version mismatch here means a
        // downgrade/upgrade was attempted in flight — reject.
        if hs.capabilities.is_some() != v2 {
            return Err(Error::Wire("protocol version mismatch"));
        }

        let (lbl_hs, lbl_finish) = if v2 {
            (
                transcript_label::HELLO_SERVER_V2,
                transcript_label::FINISH_V2,
            )
        } else {
            (transcript_label::HELLO_SERVER, transcript_label::FINISH)
        };

        // 1. Authorize the server's identity *before* doing
        //    any expensive work that would consume the
        //    encapsulation. This keeps an attacker who can
        //    impersonate a server from forcing extra work.
        (self.authorize_server)(&hs.id_pk.fingerprint())?;

        // 2. Verify the server signature is over the partial
        //    transcript ending at HelloServer-without-sig.
        let mut tx_partial = self.transcript.clone();
        tx_partial.extend(lbl_hs, &hs.encode_body_unsigned());
        let partial_hash = tx_partial.snapshot();
        hs.id_pk.verify(&partial_hash, &hs.server_sig)?;

        // 3. Now that the signature checks out, decapsulate
        //    the shared secret.
        let shared_secret = self.kem_dk.decapsulate(&hs.kem_ct);

        // 4. Append the (now signature-included) HelloServer
        //    body to the transcript.
        self.transcript.extend(lbl_hs, &hs.encode_body_unsigned());

        // 5. Compute the transcript hash over which the client
        //    signs to prove knowledge of the identity key.
        let mut tx_for_client_sig = self.transcript.clone();
        // No content for the FINISH label; the labelled
        // empty extend is what creates the binding.
        tx_for_client_sig.extend(lbl_finish, &[]);
        let finish_hash = tx_for_client_sig.snapshot();

        let client_sig = self.identity.sign(&finish_hash)?;

        // 6. Build the Finish message.
        let finish = Finish {
            client_sig: client_sig.clone(),
        };
        let version = if v2 {
            evelin_core::PROTOCOL_V2
        } else {
            evelin_core::PROTOCOL_V1
        };
        let on_wire = finish.encode(version);

        // 7. Append the FINISH (with the signature) to the
        //    transcript and finalize the session-key derivation.
        self.transcript
            .extend(lbl_finish, finish.client_sig.0.as_ref());
        let transcript_hash = self.transcript.finalize();

        // 8. Compute the negotiated capability outcome from the two
        //    (now authenticated) offers. Both peers run the same
        //    pure reduction over the same transcript-bound inputs,
        //    so they agree without an extra round trip.
        let negotiated = match (&self.offer, &hs.capabilities) {
            // v4.1: strict offer validation (F-1/F-2). Both peers run
            // the same check over the same transcript-bound inputs,
            // so a malformed offer aborts coherently on both ends.
            (Some(c), Some(s)) => {
                negotiate(c, s).map_err(|_| Error::Wire("invalid capability offer"))?
            }
            _ => Negotiated::default(),
        };

        let session = derive_session_keys(&shared_secret, &transcript_hash);
        let outbound = Aead::new(&session.c2s, Direction::ClientToServer);
        let inbound = Aead::new(&session.s2c, Direction::ServerToClient);

        Ok((
            HandshakeOutput {
                peer_identity: SigPublicKey::clone(&hs.id_pk),
                outbound,
                inbound,
                transcript_hash,
                negotiated,
            },
            on_wire,
        ))
    }

    /// The client nonce, exposed for debugging only.
    #[doc(hidden)]
    pub fn debug_client_nonce(&self) -> [u8; 32] {
        self.client_nonce
    }
}
