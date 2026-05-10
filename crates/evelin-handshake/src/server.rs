// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Server side of the Evelin handshake.

use evelin_core::{Direction, Result, Transcript, transcript_label};
use evelin_crypto::{Aead, SigPublicKey, SigSecretKey, derive_session_keys, os_rng};

use crate::messages::{Finish, HelloClient, HelloServer};
use crate::HandshakeOutput;

/// Authorize a client's verifying-key fingerprint. The closure
/// is called with the SHA-256 of the encoded ML-DSA-87
/// verifying key. Return `Ok(())` to accept.
pub type ClientAuthorizer<'a> = &'a (dyn Fn(&[u8; 32]) -> Result<()> + Send + Sync);

/// Driver for the server-side handshake.
pub struct ServerHandshake<'a> {
    identity: SigSecretKey,
    transcript: Transcript,
    client_id_pk: SigPublicKey,
    shared_secret: evelin_crypto::KemSharedSecret,
    _phantom: core::marker::PhantomData<&'a ()>,
}

impl<'a> core::fmt::Debug for ServerHandshake<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerHandshake").finish_non_exhaustive()
    }
}

impl<'a> ServerHandshake<'a> {
    /// Process the client's `HelloClient`, produce the
    /// `HelloServer` to send, and stash state to verify the
    /// final `Finish`.
    pub fn respond(
        identity: SigSecretKey,
        client_msg_bytes: &[u8],
        authorize_client: ClientAuthorizer<'a>,
    ) -> Result<(Self, Vec<u8>)> {
        let hc = HelloClient::decode(client_msg_bytes)?;

        // 1. Authorize the client's identity early.
        (authorize_client)(&hc.id_pk.fingerprint())?;

        // 2. Build the transcript starting from HelloClient.
        let mut transcript = Transcript::new();
        transcript.extend(transcript_label::HELLO_CLIENT, &hc.encode_body());

        // 3. Encapsulate to the client's ephemeral KEM key.
        let mut rng = os_rng();
        let (kem_ct, shared_secret) = hc.kem_pk.encapsulate(&mut rng);

        // 4. Pick the server nonce.
        let mut nonce = [0u8; 32];
        use rand_core::Rng as _;
        rng.fill_bytes(&mut nonce);

        // 5. Compute the partial transcript through
        //    HelloServer-without-sig and sign it.
        let server_id_pk = identity.public_key();
        let pre_sig_body_partial = HelloServerPartial {
            id_pk: &server_id_pk,
            kem_ct: &kem_ct.0,
            nonce: &nonce,
        }
        .encode_body();

        let mut tx_partial = transcript.clone();
        tx_partial.extend(transcript_label::HELLO_SERVER, &pre_sig_body_partial);
        let partial_hash = tx_partial.snapshot();
        let server_sig = identity.sign(&partial_hash)?;

        // 6. Build the full HelloServer.
        let hs = HelloServer {
            id_pk: server_id_pk,
            kem_ct,
            nonce,
            server_sig,
        };
        let on_wire = hs.encode();

        // 7. Now append the HelloServer body (the bytes the
        //    client will hash to verify the signature) to the
        //    canonical transcript.
        transcript.extend(transcript_label::HELLO_SERVER, &hs.encode_body_unsigned());

        let st = ServerHandshake {
            identity,
            transcript,
            client_id_pk: hc.id_pk,
            shared_secret,
            _phantom: core::marker::PhantomData,
        };
        Ok((st, on_wire))
    }

    /// Process the client's `Finish`. Consumes `self` and
    /// returns the handshake output.
    pub fn finalize(mut self, finish_bytes: &[u8]) -> Result<HandshakeOutput> {
        let fin = Finish::decode(finish_bytes)?;

        // 1. The client signs over the transcript through the
        //    end of FINISH-with-empty-content (matches client
        //    side).
        let mut tx_for_client_sig = self.transcript.clone();
        tx_for_client_sig.extend(transcript_label::FINISH, &[]);
        let finish_hash = tx_for_client_sig.snapshot();

        // 2. Verify the client signature against the client's
        //    advertised identity (already authorized in
        //    `respond`).
        self.client_id_pk.verify(&finish_hash, &fin.client_sig)?;

        // 3. Append FINISH (now with sig) to the canonical
        //    transcript.
        self.transcript
            .extend(transcript_label::FINISH, fin.client_sig.0.as_ref());
        let transcript_hash = self.transcript.finalize();

        // 4. Derive session keys.
        let session = derive_session_keys(&self.shared_secret, &transcript_hash);
        // The server encrypts s2c, decrypts c2s.
        let outbound = Aead::new(&session.s2c, Direction::ServerToClient);
        let inbound = Aead::new(&session.c2s, Direction::ClientToServer);

        let _ = self.identity; // keep identity alive across the call to satisfy zeroization on drop here.

        Ok(HandshakeOutput {
            peer_identity: self.client_id_pk,
            outbound,
            inbound,
            transcript_hash,
        })
    }
}

// Helper for the server-side partial transcript construction
// that does not require building a full `HelloServer` (which
// requires the signature it's trying to produce).
struct HelloServerPartial<'a> {
    id_pk: &'a SigPublicKey,
    kem_ct: &'a [u8],
    nonce: &'a [u8],
}

impl<'a> HelloServerPartial<'a> {
    fn encode_body(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(2592 + self.kem_ct.len() + self.nonce.len());
        v.extend_from_slice(self.id_pk.to_bytes().as_ref());
        v.extend_from_slice(self.kem_ct);
        v.extend_from_slice(self.nonce);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClientHandshake;
    use evelin_core::Error;
    use evelin_crypto::sig;

    #[test]
    fn end_to_end_handshake_succeeds_and_keys_match() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);

        let server_pk_fp = server_id.public_key().fingerprint();
        let client_pk_fp = client_id.public_key().fingerprint();

        let allow_server = move |fp: &[u8; 32]| -> Result<()> {
            if fp == &server_pk_fp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let allow_client = move |fp: &[u8; 32]| -> Result<()> {
            if fp == &client_pk_fp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };

        // Client sends HelloClient
        let (client_st, hc_bytes) =
            ClientHandshake::start(client_id, &allow_server).unwrap();

        // Server processes HelloClient and sends HelloServer
        let (server_st, hs_bytes) =
            ServerHandshake::respond(server_id, &hc_bytes, &allow_client).unwrap();

        // Client processes HelloServer and sends Finish
        let (mut client_out, fin_bytes) = client_st.finish(&hs_bytes).unwrap();

        // Server processes Finish
        let mut server_out = server_st.finalize(&fin_bytes).unwrap();

        // Both sides must derive the same transcript hash.
        assert_eq!(client_out.transcript_hash, server_out.transcript_hash);

        // The client's view of the peer is the server's pk; the
        // server's view of the peer is the client's pk.
        assert_eq!(
            client_out.peer_identity.fingerprint(),
            server_pk_fp
        );
        assert_eq!(
            server_out.peer_identity.fingerprint(),
            client_pk_fp
        );

        // AEAD codecs are correctly paired: client outbound
        // (c2s) decrypts on server inbound, and vice versa.
        let pt = b"hello evelin";
        let ct = client_out.outbound.seal(pt).unwrap();
        let recovered = server_out.inbound.open(&ct).unwrap();
        assert_eq!(recovered.as_slice(), pt);

        let pt2 = b"hello back";
        let ct2 = server_out.outbound.seal(pt2).unwrap();
        let rec2 = client_out.inbound.open(&ct2).unwrap();
        assert_eq!(rec2.as_slice(), pt2);
    }

    #[test]
    fn unauthorized_server_rejected_by_client() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);

        let deny_all = |_fp: &[u8; 32]| -> Result<()> { Err(Error::Unauthorized) };
        let allow_all = |_fp: &[u8; 32]| -> Result<()> { Ok(()) };

        let (client_st, hc) =
            ClientHandshake::start(client_id, &deny_all).unwrap();
        let (_server_st, hs) =
            ServerHandshake::respond(server_id, &hc, &allow_all).unwrap();
        let res = client_st.finish(&hs);
        assert!(matches!(res, Err(Error::Unauthorized)));
    }

    #[test]
    fn unauthorized_client_rejected_by_server() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);

        let allow_all = |_fp: &[u8; 32]| -> Result<()> { Ok(()) };
        let deny_all = |_fp: &[u8; 32]| -> Result<()> { Err(Error::Unauthorized) };

        let (_client_st, hc) =
            ClientHandshake::start(client_id, &allow_all).unwrap();
        let res = ServerHandshake::respond(server_id, &hc, &deny_all);
        assert!(matches!(res, Err(Error::Unauthorized)));
    }

    #[test]
    fn tampered_server_signature_rejected() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);

        let allow_all = |_fp: &[u8; 32]| -> Result<()> { Ok(()) };

        let (client_st, hc) =
            ClientHandshake::start(client_id, &allow_all).unwrap();
        let (_server_st, mut hs) =
            ServerHandshake::respond(server_id, &hc, &allow_all).unwrap();

        // Flip a bit in the signature region (last bytes).
        let last = hs.len() - 1;
        hs[last] ^= 0x80;

        let res = client_st.finish(&hs);
        assert!(matches!(res, Err(Error::CryptoVerify)));
    }
}
