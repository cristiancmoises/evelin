// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review

//! Resumption ticket plaintext format. See `evelin-server::resume`
//! for the encryption, replay-protection, and key-rotation logic
//! that wraps this type.

/// Length of the resumption secret carried in a ticket.
pub const RESUME_SECRET_LEN: usize = 32;

/// Length of the per-ticket replay-protection nonce.
pub const TICKET_NONCE_LEN: usize = 16;

/// Length of an XChaCha20-Poly1305 nonce (used to encrypt the ticket).
pub const XCHACHA_NONCE_LEN: usize = 24;

/// AEAD tag length.
pub const TAG_LEN: usize = 16;

/// Ticket format version. Bumped if the wire format changes.
pub const TICKET_VERSION: u8 = 1;

/// Decoded ticket plaintext. Always fixed-size (97 bytes encoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketPlaintext {
    pub version: u8,
    pub issued_at: u64,
    pub not_after: u64,
    pub nonce: [u8; TICKET_NONCE_LEN],
    pub client_fp: [u8; 32],
    pub resume_secret: [u8; RESUME_SECRET_LEN],
}

impl TicketPlaintext {
    /// Encoded length in bytes. Always exactly 97.
    pub const ENCODED_LEN: usize = 1 + 8 + 8 + TICKET_NONCE_LEN + 32 + RESUME_SECRET_LEN;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(self.version);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.client_fp);
        out.extend_from_slice(&self.resume_secret);
        debug_assert_eq!(out.len(), Self::ENCODED_LEN);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, &'static str> {
        if b.len() != Self::ENCODED_LEN {
            return Err("ticket plaintext: wrong length");
        }
        let version = b[0];
        if version != TICKET_VERSION {
            return Err("ticket plaintext: unknown version");
        }
        let issued_at = u64::from_be_bytes(b[1..9].try_into().unwrap());
        let not_after = u64::from_be_bytes(b[9..17].try_into().unwrap());
        let mut nonce = [0u8; TICKET_NONCE_LEN];
        nonce.copy_from_slice(&b[17..33]);
        let mut client_fp = [0u8; 32];
        client_fp.copy_from_slice(&b[33..65]);
        let mut resume_secret = [0u8; RESUME_SECRET_LEN];
        resume_secret.copy_from_slice(&b[65..97]);
        Ok(Self {
            version,
            issued_at,
            not_after,
            nonce,
            client_fp,
            resume_secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let p = TicketPlaintext {
            version: TICKET_VERSION,
            issued_at: 1_700_000_000,
            not_after: 1_700_604_800,
            nonce: [9; TICKET_NONCE_LEN],
            client_fp: [7; 32],
            resume_secret: [3; RESUME_SECRET_LEN],
        };
        assert_eq!(TicketPlaintext::decode(&p.encode()).unwrap(), p);
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(TicketPlaintext::decode(&[0u8; 96]).is_err());
        assert!(TicketPlaintext::decode(&[0u8; 98]).is_err());
        assert!(TicketPlaintext::decode(&[]).is_err());
    }

    #[test]
    fn rejects_unknown_version() {
        let p = TicketPlaintext {
            version: 99,
            issued_at: 0,
            not_after: 0,
            nonce: [0; TICKET_NONCE_LEN],
            client_fp: [0; 32],
            resume_secret: [0; RESUME_SECRET_LEN],
        };
        // Encoding always uses self.version, but the constant
        // contract is that decode rejects unknown versions.
        let bytes = p.encode();
        assert!(TicketPlaintext::decode(&bytes).is_err());
    }
}
