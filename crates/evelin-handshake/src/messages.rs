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

use evelin_core::{Error, Result, EVELIN_MAGIC, NONCE_LEN, PROTOCOL_V1, PROTOCOL_V2};
use evelin_crypto::{
    KemCiphertext, KemEncapKey, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN,
    SigPublicKey, SigSignature, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN,
};
use evelin_negotiation::Capabilities;

/// Maximum on-wire length of a v2 capability block (its `u16`
/// length prefix bounds it, and the negotiation layer caps the
/// content). Used to bound a v2 handshake read.
/// v4.1 (F-5): tightened from the vacuous `u16::MAX` to the codec's
/// actual canonical maximum (16 642 bytes) so an oversized block is
/// rejected *before* it is read off the stream.
pub const MAX_CAPS_BLOCK_LEN: usize = evelin_negotiation::MAX_ENCODED_LEN;

/// Encode a v2 capability block with a `u16` byte-length prefix:
/// `u16 caps_len || caps_bytes`. The length prefix makes the block
/// self-delimiting for stream framing; the inner bytes are the
/// canonical `Capabilities` encoding (which itself starts with a
/// `u16` count and is what the negotiation layer validates).
pub(crate) fn encode_caps_framed(caps: &Capabilities) -> Vec<u8> {
    let inner = caps.encode();
    // inner length is bounded by the negotiation limits well under
    // u16::MAX, but guard anyway.
    debug_assert!(inner.len() <= MAX_CAPS_BLOCK_LEN);
    let mut out = Vec::with_capacity(2 + inner.len());
    out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    out.extend_from_slice(&inner);
    out
}

/// Parse a length-prefixed v2 capability block at the start of
/// `rest`, returning the decoded capabilities and the number of
/// bytes consumed (prefix + block). Maps any error to a wire error.
fn decode_caps_framed(rest: &[u8]) -> Result<(Capabilities, usize)> {
    if rest.len() < 2 {
        return Err(Error::Wire("capability block length"));
    }
    let n = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    let end = 2usize
        .checked_add(n)
        .ok_or(Error::Wire("capability block length"))?;
    if end > rest.len() {
        return Err(Error::Wire("capability block truncated"));
    }
    let caps = Capabilities::decode(&rest[2..end]).map_err(|_| Error::Wire("capability block"))?;
    Ok((caps, end))
}

const MSG_HELLO_CLIENT: u8 = 0x01;
const MSG_HELLO_SERVER: u8 = 0x02;
const MSG_FINISH: u8 = 0x03;

/// Size of the fixed handshake header (`magic||version||type||reserved`).
pub const HEADER_LEN: usize = 4 /* magic */ + 2 /* version */ + 1 /* msg_type */ + 1 /* reserved */;

/// Byte length of the fixed (pre-capability) portion of a
/// HelloClient body: `kem_pk || id_pk || nonce`. In v2 a
/// length-prefixed capability block follows this on the wire.
pub const HELLO_CLIENT_FIXED_BODY_LEN: usize =
    ML_KEM_1024_EK_LEN + ML_DSA_87_PK_LEN + NONCE_LEN;

/// Byte length of the fixed (pre-capability) portion of a
/// HelloServer body: `id_pk || kem_ct || nonce`. In v2 a
/// length-prefixed capability block and then the signature follow.
pub const HELLO_SERVER_FIXED_BODY_LEN: usize =
    ML_DSA_87_PK_LEN + ML_KEM_1024_CT_LEN + NONCE_LEN;

/// Byte length of the trailing ML-DSA-87 signature on a HelloServer.
pub const HELLO_SERVER_SIG_LEN: usize = ML_DSA_87_SIG_LEN;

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
    /// v4.0: `None` = protocol v1 (byte-identical wire). `Some` =
    /// protocol v2; the canonical capability block is appended to
    /// the body, entering the signed transcript.
    pub capabilities: Option<Capabilities>,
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
    /// v4.0: `None` = protocol v1. `Some` = protocol v2; the
    /// server's canonical capability block is appended to the body
    /// (before the signature), entering the signed transcript.
    pub capabilities: Option<Capabilities>,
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

fn write_header(out: &mut Vec<u8>, msg_type: u8, version: u16) {
    out.extend_from_slice(&EVELIN_MAGIC);
    out.extend_from_slice(&version.to_be_bytes());
    out.push(msg_type);
    out.push(0); // reserved
}

/// Validate the header and return `(body_offset, version)`. The
/// version is a parse hint only (the header is NOT transcript-bound,
/// by design — see `evelin-negotiation`); authentication of the
/// negotiated capabilities comes from the capability block being in
/// the signed body. A v2-capable peer accepts both v1 and v2; a
/// v1-only peer (this function with `accept_v2 == false`) accepts
/// only v1, preserving strict v1 behaviour.
fn check_header(buf: &[u8], expected_msg: u8, accept_v2: bool) -> Result<(usize, u16)> {
    if buf.len() < HEADER_LEN {
        return Err(Error::Wire("handshake header truncated"));
    }
    if buf[0..4] != EVELIN_MAGIC {
        return Err(Error::Wire("evelin magic mismatch"));
    }
    let v = u16::from_be_bytes([buf[4], buf[5]]);
    let ok = v == PROTOCOL_V1 || (accept_v2 && v == PROTOCOL_V2);
    if !ok {
        return Err(Error::Wire("unsupported protocol version"));
    }
    if buf[6] != expected_msg {
        return Err(Error::Wire("unexpected message type"));
    }
    if buf[7] != 0 {
        return Err(Error::Wire("reserved byte must be zero"));
    }
    Ok((HEADER_LEN, v))
}

impl HelloClient {
    fn version(&self) -> u16 {
        if self.capabilities.is_some() {
            PROTOCOL_V2
        } else {
            PROTOCOL_V1
        }
    }

    /// Encode to wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_CLIENT_LEN);
        write_header(&mut out, MSG_HELLO_CLIENT, self.version());
        out.extend_from_slice(&self.kem_pk.to_bytes());
        out.extend_from_slice(self.id_pk.to_bytes().as_ref());
        out.extend_from_slice(&self.nonce);
        if let Some(caps) = &self.capabilities {
            out.extend_from_slice(&encode_caps_framed(caps));
        } else {
            debug_assert_eq!(out.len(), HELLO_CLIENT_LEN);
        }
        out
    }

    /// Encode the *body* (everything after the header). This
    /// is what gets fed into the transcript hasher under the
    /// `transcript_label::HELLO_CLIENT[_V2]` label, so it does not
    /// include the header bytes (which are not part of the
    /// authenticated content). In protocol v2 the canonical
    /// capability block is part of the body, so it is signed.
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_CLIENT_LEN - HEADER_LEN);
        out.extend_from_slice(&self.kem_pk.to_bytes());
        out.extend_from_slice(self.id_pk.to_bytes().as_ref());
        out.extend_from_slice(&self.nonce);
        if let Some(caps) = &self.capabilities {
            out.extend_from_slice(&encode_caps_framed(caps));
        }
        out
    }

    /// Decode from wire form. Validates the header and field
    /// sizes; cryptographic validation of the public keys is
    /// performed by the constructors. `accept_v2` gates whether a
    /// v2 (capability-carrying) message is accepted; a v1-only peer
    /// passes `false` and sees exactly the v1 behaviour.
    pub fn decode(buf: &[u8], accept_v2: bool) -> Result<Self> {
        // v1 is a fixed length; v2 is at least that plus the (>=2
        // byte) capability block.
        if buf.len() < HELLO_CLIENT_LEN {
            return Err(Error::Wire("hello-client length"));
        }
        let (mut off, ver) = check_header(buf, MSG_HELLO_CLIENT, accept_v2)?;
        // v1 must be exactly the fixed length (no trailing bytes).
        if ver == PROTOCOL_V1 && buf.len() != HELLO_CLIENT_LEN {
            return Err(Error::Wire("hello-client length"));
        }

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
        off += NONCE_LEN;

        let capabilities = if ver == PROTOCOL_V2 {
            let (caps, consumed) = decode_caps_framed(&buf[off..])?;
            if off + consumed != buf.len() {
                return Err(Error::Wire("hello-client trailing bytes"));
            }
            Some(caps)
        } else {
            None
        };

        Ok(HelloClient {
            kem_pk,
            id_pk,
            nonce,
            capabilities,
        })
    }
}

impl HelloServer {
    fn version(&self) -> u16 {
        if self.capabilities.is_some() {
            PROTOCOL_V2
        } else {
            PROTOCOL_V1
        }
    }

    /// Body bytes excluding the signature, used for transcript
    /// hashing during signature production / verification. In v2
    /// the capability block is part of this signed body (it sits
    /// before the signature on the wire).
    pub fn encode_body_unsigned(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(ML_DSA_87_PK_LEN + ML_KEM_1024_CT_LEN + NONCE_LEN);
        out.extend_from_slice(self.id_pk.to_bytes().as_ref());
        out.extend_from_slice(&self.kem_ct.0);
        out.extend_from_slice(&self.nonce);
        if let Some(caps) = &self.capabilities {
            out.extend_from_slice(&encode_caps_framed(caps));
        }
        out
    }

    /// Encode to wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_SERVER_LEN);
        write_header(&mut out, MSG_HELLO_SERVER, self.version());
        out.extend_from_slice(self.id_pk.to_bytes().as_ref());
        out.extend_from_slice(&self.kem_ct.0);
        out.extend_from_slice(&self.nonce);
        if let Some(caps) = &self.capabilities {
            out.extend_from_slice(&encode_caps_framed(caps));
        }
        // signature is always last, after the (optional) caps block.
        out.extend_from_slice(self.server_sig.0.as_ref());
        if self.capabilities.is_none() {
            debug_assert_eq!(out.len(), HELLO_SERVER_LEN);
        }
        out
    }

    /// Decode from wire form.
    pub fn decode(buf: &[u8], accept_v2: bool) -> Result<Self> {
        if buf.len() < HELLO_SERVER_LEN {
            return Err(Error::Wire("hello-server length"));
        }
        let (mut off, ver) = check_header(buf, MSG_HELLO_SERVER, accept_v2)?;
        if ver == PROTOCOL_V1 && buf.len() != HELLO_SERVER_LEN {
            return Err(Error::Wire("hello-server length"));
        }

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

        // In v2 a length-prefixed capability block sits between the
        // nonce and the signature; the signature is the final
        // ML_DSA_87_SIG_LEN bytes. Parse the framed caps block, then
        // require exactly the signature to remain.
        let capabilities = if ver == PROTOCOL_V2 {
            let (caps, consumed) = decode_caps_framed(&buf[off..])?;
            off += consumed;
            if off + ML_DSA_87_SIG_LEN != buf.len() {
                return Err(Error::Wire("hello-server length"));
            }
            Some(caps)
        } else {
            None
        };

        let mut sig_arr = Box::new([0u8; ML_DSA_87_SIG_LEN]);
        sig_arr.copy_from_slice(&buf[off..off + ML_DSA_87_SIG_LEN]);
        let server_sig = SigSignature(sig_arr);

        Ok(HelloServer {
            id_pk,
            kem_ct,
            nonce,
            server_sig,
            capabilities,
        })
    }
}

impl Finish {
    /// Encode to wire form. `version` selects the header version
    /// byte to match the negotiated protocol; the Finish carries no
    /// capability block (it is a bare client signature), so the
    /// version is a cosmetic parse hint here.
    pub fn encode(&self, version: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(FINISH_LEN);
        write_header(&mut out, MSG_FINISH, version);
        out.extend_from_slice(self.client_sig.0.as_ref());
        debug_assert_eq!(out.len(), FINISH_LEN);
        out
    }

    /// Decode from wire form.
    pub fn decode(buf: &[u8], accept_v2: bool) -> Result<Self> {
        if buf.len() != FINISH_LEN {
            return Err(Error::Wire("finish length"));
        }
        let (off, _ver) = check_header(buf, MSG_FINISH, accept_v2)?;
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
            capabilities: None,
        };
        let bytes = hc.encode();
        assert_eq!(bytes.len(), HELLO_CLIENT_LEN);
        let hc2 = HelloClient::decode(&bytes, false).unwrap();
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
            capabilities: None,
        };
        let mut bytes = hc.encode();
        bytes[0] ^= 0x01;
        assert!(HelloClient::decode(&bytes, false).is_err());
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
            capabilities: None,
        };
        let mut bytes = hc.encode();
        bytes[6] = MSG_FINISH;
        assert!(HelloClient::decode(&bytes, false).is_err());
    }
}
