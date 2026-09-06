// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Server side of the Evelin handshake.

use evelin_core::{Direction, Error, Result, Transcript, transcript_label};
use evelin_crypto::{Aead, SigPublicKey, SigSecretKey, derive_session_keys, os_rng};
use evelin_negotiation::{Capabilities, Negotiated, negotiate};

use crate::HandshakeOutput;
use crate::messages::{Finish, HelloClient, HelloServer};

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
    /// `true` if the connection negotiated protocol v2.
    v2: bool,
    /// The negotiated capability outcome (default for v1).
    negotiated: Negotiated,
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
        server_offer: Option<Capabilities>,
    ) -> Result<(Self, Vec<u8>)> {
        // A server is "v2-capable" iff it has an offer to make. Only
        // then does it accept a v2 HelloClient; otherwise it behaves
        // exactly as a v1 server (byte-identical).
        let accept_v2 = server_offer.is_some();
        let hc = HelloClient::decode(client_msg_bytes, accept_v2)?;

        // The connection is v2 iff BOTH the client offered
        // capabilities AND this server is v2-capable. A v1 client
        // against a v2-capable server falls back to v1 cleanly
        // (server_offer is ignored, wire stays byte-identical).
        let v2 = hc.capabilities.is_some() && server_offer.is_some();

        // 1. Authorize the client's identity early.
        (authorize_client)(&hc.id_pk.fingerprint())?;

        let (lbl_hc, lbl_hs) = if v2 {
            (
                transcript_label::HELLO_CLIENT_V2,
                transcript_label::HELLO_SERVER_V2,
            )
        } else {
            (
                transcript_label::HELLO_CLIENT,
                transcript_label::HELLO_SERVER,
            )
        };

        // 2. Build the transcript starting from HelloClient (its
        //    body includes the client's capability block in v2; the
        //    canonical-only codec guarantees these bytes equal what
        //    the client hashed).
        let mut transcript = Transcript::new();
        transcript.extend(lbl_hc, &hc.encode_body());

        // 2b. Compute the negotiated outcome and the server's caps
        //     to send back (only in v2).
        let (server_caps, negotiated) = if v2 {
            let offer = server_offer.unwrap_or_default();
            let neg = match &hc.capabilities {
                // v4.1: strict offer validation (F-1/F-2); see
                // client.rs for the coherent-abort argument.
                Some(c) => {
                    negotiate(c, &offer).map_err(|_| Error::Wire("invalid capability offer"))?
                }
                None => Negotiated::default(),
            };
            (Some(offer), neg)
        } else {
            (None, Negotiated::default())
        };

        // 3. Encapsulate to the client's ephemeral KEM key.
        let mut rng = os_rng();
        let (kem_ct, shared_secret) = hc.kem_pk.encapsulate(&mut rng);

        // 4. Pick the server nonce.
        let mut nonce = [0u8; 32];
        use rand_core::Rng as _;
        rng.fill_bytes(&mut nonce);

        // 5. Compute the partial transcript through
        //    HelloServer-without-sig and sign it. The partial body
        //    MUST include the server's capability block so it
        //    matches the final body (minus the signature).
        let server_id_pk = identity.public_key();
        let pre_sig_body_partial = HelloServerPartial {
            id_pk: &server_id_pk,
            kem_ct: &kem_ct.0,
            nonce: &nonce,
            capabilities: server_caps.as_ref(),
        }
        .encode_body();

        let mut tx_partial = transcript.clone();
        tx_partial.extend(lbl_hs, &pre_sig_body_partial);
        let partial_hash = tx_partial.snapshot();
        let server_sig = identity.sign(&partial_hash)?;

        // 6. Build the full HelloServer.
        let hs = HelloServer {
            id_pk: server_id_pk,
            kem_ct,
            nonce,
            server_sig,
            capabilities: server_caps,
        };
        let on_wire = hs.encode();

        // 7. Now append the HelloServer body (the bytes the
        //    client will hash to verify the signature) to the
        //    canonical transcript.
        transcript.extend(lbl_hs, &hs.encode_body_unsigned());

        let st = ServerHandshake {
            identity,
            transcript,
            client_id_pk: hc.id_pk,
            shared_secret,
            v2,
            negotiated,
            _phantom: core::marker::PhantomData,
        };
        Ok((st, on_wire))
    }

    /// Process the client's `Finish`. Consumes `self` and
    /// returns the handshake output.
    pub fn finalize(mut self, finish_bytes: &[u8]) -> Result<HandshakeOutput> {
        let fin = Finish::decode(finish_bytes, self.v2)?;

        let lbl_finish = if self.v2 {
            transcript_label::FINISH_V2
        } else {
            transcript_label::FINISH
        };

        // 1. The client signs over the transcript through the
        //    end of FINISH-with-empty-content (matches client
        //    side).
        let mut tx_for_client_sig = self.transcript.clone();
        tx_for_client_sig.extend(lbl_finish, &[]);
        let finish_hash = tx_for_client_sig.snapshot();

        // 2. Verify the client signature against the client's
        //    advertised identity (already authorized in
        //    `respond`).
        self.client_id_pk.verify(&finish_hash, &fin.client_sig)?;

        // 3. Append FINISH (now with sig) to the canonical
        //    transcript.
        self.transcript
            .extend(lbl_finish, fin.client_sig.0.as_ref());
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
            negotiated: self.negotiated,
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
    capabilities: Option<&'a Capabilities>,
}

impl<'a> HelloServerPartial<'a> {
    fn encode_body(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(2592 + self.kem_ct.len() + self.nonce.len());
        v.extend_from_slice(self.id_pk.to_bytes().as_ref());
        v.extend_from_slice(self.kem_ct);
        v.extend_from_slice(self.nonce);
        if let Some(caps) = self.capabilities {
            // MUST match HelloServer::encode_body_unsigned exactly
            // (length-prefixed), or the server signs a body the
            // client cannot reproduce → CryptoVerify on the client.
            v.extend_from_slice(&crate::messages::encode_caps_framed(caps));
        }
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
        let (client_st, hc_bytes) = ClientHandshake::start(client_id, &allow_server, None).unwrap();

        // Server processes HelloClient and sends HelloServer
        let (server_st, hs_bytes) =
            ServerHandshake::respond(server_id, &hc_bytes, &allow_client, None).unwrap();

        // Client processes HelloServer and sends Finish
        let (mut client_out, fin_bytes) = client_st.finish(&hs_bytes).unwrap();

        // Server processes Finish
        let mut server_out = server_st.finalize(&fin_bytes).unwrap();

        // Both sides must derive the same transcript hash.
        assert_eq!(client_out.transcript_hash, server_out.transcript_hash);

        // The client's view of the peer is the server's pk; the
        // server's view of the peer is the client's pk.
        assert_eq!(client_out.peer_identity.fingerprint(), server_pk_fp);
        assert_eq!(server_out.peer_identity.fingerprint(), client_pk_fp);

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

    // v3.3: pin the ACTUAL cryptographic construction so the
    // documented security claims cannot silently drift from the
    // implementation.
    //
    // Background: docs once described the handshake as
    // "ML-KEM-1024 ×3 + X25519" KEX and "ML-DSA-87 + Ed25519 +
    // SPHINCS+" auth — a hybrid that was never implemented. The
    // real transport handshake is a SINGLE ML-KEM-1024
    // encapsulation and a SINGLE ML-DSA-87 signature per side.
    // This test asserts the exact wire sizes that encode that
    // construction: if anyone adds a second KEM, a classical DH
    // contribution, or a second signature, these sizes change and
    // this test fails — forcing the docs and this test to be
    // updated together, deliberately.
    #[test]
    fn handshake_construction_is_single_mlkem1024_single_mldsa87() {
        use evelin_core::{EVELIN_MAGIC, NONCE_LEN};
        use evelin_crypto::kem::{ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN};
        use evelin_crypto::sig::{ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN};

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

        let header = EVELIN_MAGIC.len() + 2 + 1 + 1; // magic||ver||type||reserved

        let (client_st, hc_bytes) = ClientHandshake::start(client_id, &allow_server, None).unwrap();
        // HelloClient = header || kem_pk(1568) || id_pk(2592) || nonce(32)
        // Exactly ONE ML-KEM-1024 ek and ONE ML-DSA-87 pk. A hybrid
        // (e.g. + X25519's 32-byte pk, or a 2nd KEM ek) would be larger.
        assert_eq!(
            hc_bytes.len(),
            header + ML_KEM_1024_EK_LEN + ML_DSA_87_PK_LEN + NONCE_LEN,
            "HelloClient size implies the KEX/auth construction is not single ML-KEM-1024 + single ML-DSA-87"
        );

        let (server_st, hs_bytes) =
            ServerHandshake::respond(server_id, &hc_bytes, &allow_client, None).unwrap();
        // HelloServer = header || id_pk(2592) || kem_ct(1568) || nonce(32) || server_sig(4627)
        // Exactly ONE ML-KEM-1024 ciphertext and ONE ML-DSA-87 signature.
        assert_eq!(
            hs_bytes.len(),
            header + ML_DSA_87_PK_LEN + ML_KEM_1024_CT_LEN + NONCE_LEN + ML_DSA_87_SIG_LEN,
            "HelloServer size implies more than one KEM ciphertext or more than one signature"
        );

        let (_client_out, fin_bytes) = client_st.finish(&hs_bytes).unwrap();
        // Finish = header || client_sig(4627). Exactly ONE signature
        // (no second classical signature appended).
        assert_eq!(
            fin_bytes.len(),
            header + ML_DSA_87_SIG_LEN,
            "Finish size implies more than one client signature"
        );

        let _server_out = server_st.finalize(&fin_bytes).unwrap();

        // Sanity on the primitive sizes themselves (NIST FIPS 203/204
        // category-5 parameter sets).
        assert_eq!(ML_KEM_1024_EK_LEN, 1568);
        assert_eq!(ML_KEM_1024_CT_LEN, 1568);
        assert_eq!(ML_DSA_87_PK_LEN, 2592);
        assert_eq!(ML_DSA_87_SIG_LEN, 4627);
    }

    #[test]
    fn unauthorized_server_rejected_by_client() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);

        let deny_all = |_fp: &[u8; 32]| -> Result<()> { Err(Error::Unauthorized) };
        let allow_all = |_fp: &[u8; 32]| -> Result<()> { Ok(()) };

        let (client_st, hc) = ClientHandshake::start(client_id, &deny_all, None).unwrap();
        let (_server_st, hs) = ServerHandshake::respond(server_id, &hc, &allow_all, None).unwrap();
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

        let (_client_st, hc) = ClientHandshake::start(client_id, &allow_all, None).unwrap();
        let res = ServerHandshake::respond(server_id, &hc, &deny_all, None);
        assert!(matches!(res, Err(Error::Unauthorized)));
    }

    #[test]
    fn tampered_server_signature_rejected() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);

        let allow_all = |_fp: &[u8; 32]| -> Result<()> { Ok(()) };

        let (client_st, hc) = ClientHandshake::start(client_id, &allow_all, None).unwrap();
        let (_server_st, mut hs) =
            ServerHandshake::respond(server_id, &hc, &allow_all, None).unwrap();

        // Flip a bit in the signature region (last bytes).
        let last = hs.len() - 1;
        hs[last] ^= 0x80;

        let res = client_st.finish(&hs);
        assert!(matches!(res, Err(Error::CryptoVerify)));
    }

    // ---- v4.0 Sprint 2: protocol v2 capability negotiation ----

    use crate::{Capabilities, cap};

    fn allowers(
        server_id: &evelin_crypto::SigSecretKey,
        client_id: &evelin_crypto::SigSecretKey,
    ) -> ([u8; 32], [u8; 32]) {
        (
            server_id.public_key().fingerprint(),
            client_id.public_key().fingerprint(),
        )
    }

    fn client_v2_offer() -> Capabilities {
        let mut c = Capabilities::new();
        c.set_u8(cap::MAX_FRAME_LOG2, 22).unwrap(); // accepts up to 4 MiB
        c.set_flag(cap::REKEY).unwrap();
        c
    }

    fn server_v2_offer() -> Capabilities {
        let mut s = Capabilities::new();
        s.set_u8(cap::MAX_FRAME_LOG2, 20).unwrap(); // accepts up to 1 MiB
        s.set_flag(cap::REKEY).unwrap();
        s
    }

    // v4.1 (F-1/F-2): a nonconforming-but-authenticated offer aborts
    // the handshake instead of being silently clamped/truncated.
    // The server validates BOTH offers in `respond` (the client runs
    // the identical `negotiate` in `finish`; the strict rules
    // themselves are unit-tested in evelin-negotiation).
    #[test]
    fn nonconforming_offer_aborts_handshake() {
        let mut rng = os_rng();

        // Scenario A — client advertises log2 = 10 (1 KiB): below
        // the v1 base the record layer can honour. Wire-valid,
        // semantically invalid → server aborts.
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let cfp = client_id.public_key().fingerprint();
        let allow_client = move |fp: &[u8; 32]| {
            if fp == &cfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let mut low = Capabilities::new();
        low.set_u8(cap::MAX_FRAME_LOG2, 10).unwrap();
        let (_st, hc) =
            ClientHandshake::start(client_id, &|_: &[u8; 32]| Ok(()), Some(low)).unwrap();
        let res = ServerHandshake::respond(server_id, &hc, &allow_client, Some(server_v2_offer()));
        assert!(
            matches!(res, Err(Error::Wire("invalid capability offer"))),
            "low frame-log2 must abort, got {res:?}"
        );

        // Scenario B — the server's OWN offer is malformed (REKEY
        // carrying a value): respond must refuse to build/sign it.
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let (_st, hc) =
            ClientHandshake::start(client_id, &|_: &[u8; 32]| Ok(()), Some(client_v2_offer()))
                .unwrap();
        let mut bad_server = Capabilities::new();
        bad_server.set(cap::REKEY, vec![1]).unwrap();
        let res =
            ServerHandshake::respond(server_id, &hc, &|_: &[u8; 32]| Ok(()), Some(bad_server));
        assert!(
            matches!(res, Err(Error::Wire("invalid capability offer"))),
            "malformed server offer must abort, got {res:?}"
        );
    }

    // v1↔v1 default path must remain byte-identical to pre-v4.0:
    // pin the exact HelloClient/HelloServer/Finish lengths and the
    // v1 header version byte. (The construction test above already
    // pins the field sizes; this guards the v4.0 changes did not
    // perturb the v1 wire.)
    #[test]
    fn v1_path_is_byte_identical_lengths_and_version() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let (sfp, cfp) = allowers(&server_id, &client_id);
        let allow_server = move |fp: &[u8; 32]| {
            if fp == &sfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let allow_client = move |fp: &[u8; 32]| {
            if fp == &cfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };

        let (client_st, hc) = ClientHandshake::start(client_id, &allow_server, None).unwrap();
        assert_eq!(hc.len(), crate::HELLO_CLIENT_LEN);
        assert_eq!(u16::from_be_bytes([hc[4], hc[5]]), evelin_core::PROTOCOL_V1);

        let (server_st, hs) =
            ServerHandshake::respond(server_id, &hc, &allow_client, None).unwrap();
        assert_eq!(hs.len(), crate::HELLO_SERVER_LEN);
        assert_eq!(u16::from_be_bytes([hs[4], hs[5]]), evelin_core::PROTOCOL_V1);

        let (out_c, fin) = client_st.finish(&hs).unwrap();
        assert_eq!(fin.len(), crate::FINISH_LEN);
        assert_eq!(
            u16::from_be_bytes([fin[4], fin[5]]),
            evelin_core::PROTOCOL_V1
        );
        let out_s = server_st.finalize(&fin).unwrap();

        assert_eq!(out_c.transcript_hash, out_s.transcript_hash);
        // v1 negotiates nothing.
        assert_eq!(out_c.negotiated, Negotiated::default());
        assert_eq!(out_s.negotiated, Negotiated::default());
    }

    // v2↔v2: capabilities are exchanged, transcript-bound, and both
    // sides agree on the negotiated outcome (min frame-log2, AND
    // rekey), with matching transcript hashes.
    #[test]
    fn v2_handshake_negotiates_and_keys_match() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let (sfp, cfp) = allowers(&server_id, &client_id);
        let allow_server = move |fp: &[u8; 32]| {
            if fp == &sfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let allow_client = move |fp: &[u8; 32]| {
            if fp == &cfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };

        let (client_st, hc) =
            ClientHandshake::start(client_id, &allow_server, Some(client_v2_offer())).unwrap();
        assert_eq!(u16::from_be_bytes([hc[4], hc[5]]), evelin_core::PROTOCOL_V2);
        assert!(hc.len() > crate::HELLO_CLIENT_LEN); // carries caps block

        let (server_st, hs) =
            ServerHandshake::respond(server_id, &hc, &allow_client, Some(server_v2_offer()))
                .unwrap();
        assert_eq!(u16::from_be_bytes([hs[4], hs[5]]), evelin_core::PROTOCOL_V2);

        let (mut out_c, fin) = client_st.finish(&hs).unwrap();
        let mut out_s = server_st.finalize(&fin).unwrap();

        assert_eq!(out_c.transcript_hash, out_s.transcript_hash);
        // min(22, 20) = 20; both advertised REKEY ⇒ true.
        assert_eq!(out_c.negotiated.max_frame_log2, Some(20));
        assert!(out_c.negotiated.rekey);
        assert_eq!(out_c.negotiated, out_s.negotiated);

        // AEAD still correctly paired under v2.
        let ct = out_c.outbound.seal(b"v2 works").unwrap();
        assert_eq!(out_s.inbound.open(&ct).unwrap().as_slice(), b"v2 works");
    }

    // v1 client ↔ v2-capable server: must fall back to v1 cleanly
    // (server ignores its own offer; wire stays byte-identical).
    #[test]
    fn v1_client_against_v2_server_falls_back_to_v1() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let (sfp, cfp) = allowers(&server_id, &client_id);
        let allow_server = move |fp: &[u8; 32]| {
            if fp == &sfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let allow_client = move |fp: &[u8; 32]| {
            if fp == &cfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };

        // client offers nothing (v1); server is v2-capable.
        let (client_st, hc) = ClientHandshake::start(client_id, &allow_server, None).unwrap();
        assert_eq!(u16::from_be_bytes([hc[4], hc[5]]), evelin_core::PROTOCOL_V1);

        let (server_st, hs) =
            ServerHandshake::respond(server_id, &hc, &allow_client, Some(server_v2_offer()))
                .unwrap();
        // server answered in v1 (byte-identical) despite being v2-capable.
        assert_eq!(hs.len(), crate::HELLO_SERVER_LEN);
        assert_eq!(u16::from_be_bytes([hs[4], hs[5]]), evelin_core::PROTOCOL_V1);

        let (out_c, fin) = client_st.finish(&hs).unwrap();
        let out_s = server_st.finalize(&fin).unwrap();
        assert_eq!(out_c.transcript_hash, out_s.transcript_hash);
        assert_eq!(out_c.negotiated, Negotiated::default());
    }

    // v2 client ↔ v1-only server: the old server rejects the v2
    // version byte (expected; server-first rollout). Models a v1
    // server by passing server_offer = None.
    #[test]
    fn v2_client_against_v1_server_is_rejected() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let (sfp, cfp) = allowers(&server_id, &client_id);
        let allow_server = move |fp: &[u8; 32]| {
            if fp == &sfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let allow_client = move |fp: &[u8; 32]| {
            if fp == &cfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };

        let (_client_st, hc) =
            ClientHandshake::start(client_id, &allow_server, Some(client_v2_offer())).unwrap();
        // v1-only server (no offer) must reject the v2 HelloClient.
        let res = ServerHandshake::respond(server_id, &hc, &allow_client, None);
        assert!(matches!(res, Err(Error::Wire(_))));
    }

    // Downgrade: a MITM strips the capability block and rewrites the
    // header to v1 between a v2 client and a v2 server. The server
    // (seeing v1) builds a v1 transcript; the client (which signed a
    // v2 transcript including its caps) gets a HelloServer it parses
    // as v1, so the offered/answered versions disagree and the
    // handshake aborts. Even if it didn't abort there, the server's
    // signature is over a v1 transcript that can't match the
    // client's v2 transcript.
    #[test]
    fn downgrade_v2_to_v1_by_mitm_aborts() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let (sfp, cfp) = allowers(&server_id, &client_id);
        let allow_server = move |fp: &[u8; 32]| {
            if fp == &sfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let allow_client = move |fp: &[u8; 32]| {
            if fp == &cfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };

        // Real v2 client.
        let (client_st, hc_v2) =
            ClientHandshake::start(client_id, &allow_server, Some(client_v2_offer())).unwrap();

        // MITM forges a v1 HelloClient: rewrite version to v1 and
        // truncate to the fixed v1 length (drops the caps block).
        let mut hc_forged = hc_v2.clone();
        hc_forged[4..6].copy_from_slice(&evelin_core::PROTOCOL_V1.to_be_bytes());
        hc_forged.truncate(crate::HELLO_CLIENT_LEN);

        // v2 server processes the forged v1 hello → answers v1.
        let (_server_st, hs_v1) = ServerHandshake::respond(
            server_id,
            &hc_forged,
            &allow_client,
            Some(server_v2_offer()),
        )
        .unwrap();
        assert_eq!(
            u16::from_be_bytes([hs_v1[4], hs_v1[5]]),
            evelin_core::PROTOCOL_V1
        );

        // The original v2 client receives a v1 HelloServer. Because
        // it offered v2, the version mismatch is detected and the
        // handshake aborts (no silent downgrade).
        let res = client_st.finish(&hs_v1);
        assert!(matches!(
            res,
            Err(Error::Wire(_)) | Err(Error::CryptoVerify)
        ));
    }

    // Tamper: flip a bit inside the client's capability block in
    // flight (v2↔v2). The server hashes the altered caps; its
    // signature is over a transcript the client cannot reproduce, so
    // the client rejects the server signature.
    #[test]
    fn tampered_client_capabilities_rejected() {
        let mut rng = os_rng();
        let server_id = sig::generate_keypair(&mut rng);
        let client_id = sig::generate_keypair(&mut rng);
        let (sfp, cfp) = allowers(&server_id, &client_id);
        let allow_server = move |fp: &[u8; 32]| {
            if fp == &sfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        let allow_client = move |fp: &[u8; 32]| {
            if fp == &cfp {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };

        let (client_st, hc) =
            ClientHandshake::start(client_id, &allow_server, Some(client_v2_offer())).unwrap();

        // Flip the last byte of the caps block (the REKEY flag area
        // / frame value), which is the final byte of the HelloClient
        // body in v2.
        let mut hc_t = hc.clone();
        let last = hc_t.len() - 1;
        hc_t[last] ^= 0x01;

        // Server may accept-decode the altered caps (still canonical)
        // and answer; OR reject if it became non-canonical. Either
        // way the client must not complete the handshake.
        match ServerHandshake::respond(server_id, &hc_t, &allow_client, Some(server_v2_offer())) {
            Err(_) => {} // server rejected the tampered hello
            Ok((_server_st, hs)) => {
                let res = client_st.finish(&hs);
                assert!(matches!(
                    res,
                    Err(Error::CryptoVerify) | Err(Error::Wire(_))
                ));
            }
        }
    }
}
