// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Wire formats for the three handshake messages.
//!
//! All messages are fixed-size: the protocol does not include
//! length prefixes inside the handshake. The transport layer
//! simply reads N bytes for the expected message at each step,
//! where N depends on the message kind.
//!
//! Layouts (all big-endian for multi-byte ints):
//!
//! `HelloClient` (NONCE_LEN + 4 + EK_LEN + PK_LEN bytes):
//!   magic(4) || version(2) || msg_type(1) || reserved(1) ||
//!   client_kem_pk(1568) || client_id_pk(2592) || client_nonce(32)
//!
//! `HelloServer` (4 + EK_LEN + ... ):
//!   magic(4) || version(2) || msg_type(1) || reserved(1) ||
//!   server_id_pk(2592) || kem_ct(1568) || server_nonce(32) ||
//!   server_sig(4627)
//!
//! `Finish`:
//!   magic(4) || version(2) || msg_type(1) || reserved(1) ||
//!   client_sig(4627)

use evelin_core::{Error, Result, EVELIN_MAGIC, NONCE_LEN, PROTOCOL_V1};
use evelin_crypto::{
    KemCiphertext, KemEncapKey, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN,
    SigPublicKey, SigSignature, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN,
};

const MSG_HELLO_CLIENT: u8 = 0x01;
const MSG_HELLO_SERVER: u8 = 0x02;
const MSG_FINISH: u8 = 0x03;

const HEADER_LEN: usize = 4 /* magic */ + 2 /* version */ + 1 /* msg_type */ + 1 /* reserved */;

/// Total size of a `HelloClient` message on the wire.
pub const HELLO_CLIENT_LEN: usize =
    HEADER_LEN + ML_KEM_1024_EK_LEN + ML_DSA_87_PK_LEN + NONCE_LEN;

/// Total size of a `HelloServer` message on the wire.
pub const HELLO_SERVER_LEN: usize =
    HEADER_LEN + ML_DSA_87_PK_LEN + ML_KEM_1024_CT_LEN + NONCE_LEN + ML_DSA_87_SIG_LEN;

/// Total size of a `Finish` message on the wire.
pub const FINISH_LEN: usize = HEADER_LEN + ML_DSA_87_SIG_LEN;

/// Decoded `HelloClient` (or fields ready to encode).
#[derive(Clone)]
pub struct HelloClient {
    /// Client's ephemeral ML-KEM-1024 public key.
    pub kem_pk: KemEncapKey,
    /// Client's long-term ML-DSA-87 verifying key.
    pub id_pk: SigPublicKey,
    /// Client-contributed 32-byte nonce.
    pub nonce: [u8; NONCE_LEN],
}

impl core::fmt::Debug for HelloClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HelloClient")
            .field("id_fingerprint", &hex::encode(self.id_pk.fingerprint()))
            .finish_non_exhaustive()
    }
}

/// Decoded `HelloServer`.
#[derive(Clone)]
pub struct HelloServer {
    /// Server's long-term ML-DSA-87 verifying key.
    pub id_pk: SigPublicKey,
    /// ML-KEM ciphertext encapsulating the shared secret to
    /// the client's ephemeral KEM key.
    pub kem_ct: KemCiphertext,
    /// Server-contributed 32-byte nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Server's signature over the partial transcript through
    /// HelloServer-without-sig.
    pub server_sig: SigSignature,
}

impl core::fmt::Debug for HelloServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HelloServer")
            .field("id_fingerprint", &hex::encode(self.id_pk.fingerprint()))
            .finish_non_exhaustive()
    }
}

/// Decoded `Finish`.
#[derive(Clone)]
pub struct Finish {
    /// Client's signature over the full transcript through
    /// HelloServer.
    pub client_sig: SigSignature,
}

impl core::fmt::Debug for Finish {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Finish").finish_non_exhaustive()
    }
}

fn write_header(out: &mut Vec<u8>, msg_type: u8) {
    out.extend_from_slice(&EVELIN_MAGIC);
    out.extend_from_slice(&PROTOCOL_V1.to_be_bytes());
    out.push(msg_type);
    out.push(0); // reserved
}

fn check_header(buf: &[u8], expected_msg: u8) -> Result<usize> {
    if buf.len() < HEADER_LEN {
        return Err(Error::Wire("handshake header truncated"));
    }
    if buf[0..4] != EVELIN_MAGIC {
        return Err(Error::Wire("evelin magic mismatch"));
    }
    let v = u16::from_be_bytes([buf[4], buf[5]]);
    if v != PROTOCOL_V1 {
        return Err(Error::Wire("unsupported protocol version"));
    }
    if buf[6] != expected_msg {
        return Err(Error::Wire("unexpected message type"));
    }
    if buf[7] != 0 {
        return Err(Error::Wire("reserved byte must be zero"));
    }
    Ok(HEADER_LEN)
}

impl HelloClient {
    /// Encode to wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_CLIENT_LEN);
        write_header(&mut out, MSG_HELLO_CLIENT);
        out.extend_from_slice(&self.kem_pk.to_bytes());
        out.extend_from_slice(self.id_pk.to_bytes().as_ref());
        out.extend_from_slice(&self.nonce);
        debug_assert_eq!(out.len(), HELLO_CLIENT_LEN);
        out
    }

    /// Encode the *body* (everything after the header). This
    /// is what gets fed into the transcript hasher under the
    /// `transcript_label::HELLO_CLIENT` label, so it does not
    /// include the header bytes (which are not part of the
    /// authenticated content).
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_CLIENT_LEN - HEADER_LEN);
        out.extend_from_slice(&self.kem_pk.to_bytes());
        out.extend_from_slice(self.id_pk.to_bytes().as_ref());
        out.extend_from_slice(&self.nonce);
        out
    }

    /// Decode from wire form. Validates the header and field
    /// sizes; cryptographic validation of the public keys is
    /// performed by the constructors.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != HELLO_CLIENT_LEN {
            return Err(Error::Wire("hello-client length"));
        }
        let mut off = check_header(buf, MSG_HELLO_CLIENT)?;

        let kem_pk_bytes: &[u8; ML_KEM_1024_EK_LEN] = buf[off..off + ML_KEM_1024_EK_LEN]
            .try_into()
            .map_err(|_| Error::Wire("hello-client kem pk slice"))?;
        let kem_pk = KemEncapKey::from_bytes(kem_pk_bytes)?;
        off += ML_KEM_1024_EK_LEN;

        let id_pk_bytes: &[u8; ML_DSA_87_PK_LEN] = buf[off..off + ML_DSA_87_PK_LEN]
            .try_into()
            .map_err(|_| Error::Wire("hello-client id pk slice"))?;
        let id_pk = SigPublicKey::from_bytes(id_pk_bytes)?;
        off += ML_DSA_87_PK_LEN;

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&buf[off..off + NONCE_LEN]);

        Ok(HelloClient { kem_pk, id_pk, nonce })
    }
}

impl HelloServer {
    /// Body bytes excluding the signature, used for transcript
    /// hashing during signature production / verification.
    pub fn encode_body_unsigned(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(ML_DSA_87_PK_LEN + ML_KEM_1024_CT_LEN + NONCE_LEN);
        out.extend_from_slice(self.id_pk.to_bytes().as_ref());
        out.extend_from_slice(&self.kem_ct.0);
        out.extend_from_slice(&self.nonce);
        out
    }

    /// Encode to wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_SERVER_LEN);
        write_header(&mut out, MSG_HELLO_SERVER);
        out.extend_from_slice(self.id_pk.to_bytes().as_ref());
        out.extend_from_slice(&self.kem_ct.0);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(self.server_sig.0.as_ref());
        debug_assert_eq!(out.len(), HELLO_SERVER_LEN);
        out
    }

    /// Decode from wire form.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != HELLO_SERVER_LEN {
            return Err(Error::Wire("hello-server length"));
        }
        let mut off = check_header(buf, MSG_HELLO_SERVER)?;

        let id_pk_bytes: &[u8; ML_DSA_87_PK_LEN] = buf[off..off + ML_DSA_87_PK_LEN]
            .try_into()
            .map_err(|_| Error::Wire("hello-server id pk slice"))?;
        let id_pk = SigPublicKey::from_bytes(id_pk_bytes)?;
        off += ML_DSA_87_PK_LEN;

        let mut kem_ct_arr = [0u8; ML_KEM_1024_CT_LEN];
        kem_ct_arr.copy_from_slice(&buf[off..off + ML_KEM_1024_CT_LEN]);
        let kem_ct = KemCiphertext(kem_ct_arr);
        off += ML_KEM_1024_CT_LEN;

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&buf[off..off + NONCE_LEN]);
        off += NONCE_LEN;

        let mut sig_arr = Box::new([0u8; ML_DSA_87_SIG_LEN]);
        sig_arr.copy_from_slice(&buf[off..off + ML_DSA_87_SIG_LEN]);
        let server_sig = SigSignature(sig_arr);

        Ok(HelloServer {
            id_pk,
            kem_ct,
            nonce,
            server_sig,
        })
    }
}

impl Finish {
    /// Encode to wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FINISH_LEN);
        write_header(&mut out, MSG_FINISH);
        out.extend_from_slice(self.client_sig.0.as_ref());
        debug_assert_eq!(out.len(), FINISH_LEN);
        out
    }

    /// Decode from wire form.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != FINISH_LEN {
            return Err(Error::Wire("finish length"));
        }
        let off = check_header(buf, MSG_FINISH)?;
        let mut sig_arr = Box::new([0u8; ML_DSA_87_SIG_LEN]);
        sig_arr.copy_from_slice(&buf[off..off + ML_DSA_87_SIG_LEN]);
        Ok(Finish {
            client_sig: SigSignature(sig_arr),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evelin_crypto::{kem, sig};

    #[test]
    fn hello_client_roundtrip() {
        let mut rng = evelin_crypto::os_rng();
        let (_dk, ek) = kem::generate_keypair(&mut rng);
        let id = sig::generate_keypair(&mut rng);
        let hc = HelloClient {
            kem_pk: ek,
            id_pk: id.public_key(),
            nonce: [3u8; NONCE_LEN],
        };
        let bytes = hc.encode();
        assert_eq!(bytes.len(), HELLO_CLIENT_LEN);
        let hc2 = HelloClient::decode(&bytes).unwrap();
        assert_eq!(hc.nonce, hc2.nonce);
        assert_eq!(hc.id_pk.fingerprint(), hc2.id_pk.fingerprint());
    }

    #[test]
    fn corrupted_magic_rejected() {
        let mut rng = evelin_crypto::os_rng();
        let (_dk, ek) = kem::generate_keypair(&mut rng);
        let id = sig::generate_keypair(&mut rng);
        let hc = HelloClient {
            kem_pk: ek,
            id_pk: id.public_key(),
            nonce: [0u8; NONCE_LEN],
        };
        let mut bytes = hc.encode();
        bytes[0] ^= 0x01;
        assert!(HelloClient::decode(&bytes).is_err());
    }

    #[test]
    fn wrong_message_type_rejected() {
        let mut rng = evelin_crypto::os_rng();
        let (_dk, ek) = kem::generate_keypair(&mut rng);
        let id = sig::generate_keypair(&mut rng);
        let hc = HelloClient {
            kem_pk: ek,
            id_pk: id.public_key(),
            nonce: [0u8; NONCE_LEN],
        };
        let mut bytes = hc.encode();
        bytes[6] = MSG_FINISH;
        assert!(HelloClient::decode(&bytes).is_err());
    }
}
