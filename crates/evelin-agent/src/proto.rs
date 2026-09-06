// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! Wire protocol for `evelin-agent`.
//!
//! All frames are length-prefixed: `u32 length BE` followed by
//! `length` bytes. The first byte of the payload is the op code.
//! Reply ops have the high bit set; the error op is `0xff`.
//!
//! Frame layout (request):
//!
//! ```text
//!     u32  total_payload_len  (BE)        — does NOT include itself
//!     u8   op
//!     u8[] body                            — per-op
//! ```
//!
//! See `main.rs` doc-comment for the per-op semantics.

#![forbid(unsafe_code)]

pub const OP_LIST: u8 = 0x01;
pub const OP_SIGN: u8 = 0x02;

pub const OP_LIST_REPLY: u8 = 0x81;
pub const OP_SIGN_REPLY: u8 = 0x82;
pub const OP_ERROR: u8 = 0xff;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("frame too short")]
    Short,
    #[error("trailing garbage in frame")]
    Trailing,
    #[error("unknown op: 0x{0:02x}")]
    BadOp(u8),
    #[error("error reply from agent: code={code} reason={reason}")]
    AgentError { code: u8, reason: String },
}

// ---------- request encoders (used by clients) ----------

pub fn encode_list_request() -> Vec<u8> {
    frame(OP_LIST, &[])
}

pub fn encode_sign_request(fp: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(32 + 4 + msg.len());
    body.extend_from_slice(fp);
    body.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    body.extend_from_slice(msg);
    frame(OP_SIGN, &body)
}

// ---------- request decoders (used by the agent) ----------

pub fn decode_sign_request(body: &[u8]) -> Result<([u8; 32], Vec<u8>), ProtoError> {
    if body.len() < 32 + 4 {
        return Err(ProtoError::Short);
    }
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&body[..32]);
    let msg_len = u32::from_be_bytes(body[32..36].try_into().unwrap()) as usize;
    // v3.9: checked_add so `36 + msg_len` (msg_len is a peer u32)
    // cannot overflow usize on a 32-bit target (debug panic / release
    // wrap). Same overflow class as the filecopy / Parser::take fixes.
    let want = 36usize.checked_add(msg_len).ok_or(ProtoError::Trailing)?;
    if body.len() != want {
        return Err(ProtoError::Trailing);
    }
    Ok((fp, body[36..].to_vec()))
}

// ---------- reply encoders (used by the agent) ----------

pub fn encode_list_reply(fps: &[[u8; 32]]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + fps.len() * 32);
    body.extend_from_slice(&(fps.len() as u32).to_be_bytes());
    for fp in fps {
        body.extend_from_slice(fp);
    }
    frame(OP_LIST_REPLY, &body)
}

pub fn encode_sign_reply(sig: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + sig.len());
    body.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    body.extend_from_slice(sig);
    frame(OP_SIGN_REPLY, &body)
}

pub fn encode_sign_error(code: u8, reason: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + 4 + reason.len());
    body.push(code);
    body.extend_from_slice(&(reason.len() as u32).to_be_bytes());
    body.extend_from_slice(reason.as_bytes());
    frame(OP_ERROR, &body)
}

// ---------- reply decoders (used by clients) ----------

pub fn decode_reply(buf: &[u8]) -> Result<Reply, ProtoError> {
    if buf.is_empty() {
        return Err(ProtoError::Short);
    }
    let op = buf[0];
    let body = &buf[1..];
    match op {
        OP_LIST_REPLY => {
            if body.len() < 4 {
                return Err(ProtoError::Short);
            }
            let n = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
            // v3.9: checked arithmetic so `4 + n * 32` (n is a peer
            // u32) cannot overflow usize on a 32-bit target before the
            // length check guards the per-element slices below.
            let want = n
                .checked_mul(32)
                .and_then(|v| v.checked_add(4))
                .ok_or(ProtoError::Trailing)?;
            if body.len() != want {
                return Err(ProtoError::Trailing);
            }
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let mut fp = [0u8; 32];
                fp.copy_from_slice(&body[4 + i * 32..4 + (i + 1) * 32]);
                out.push(fp);
            }
            Ok(Reply::List(out))
        }
        OP_SIGN_REPLY => {
            if body.len() < 4 {
                return Err(ProtoError::Short);
            }
            let n = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
            if body.len() != n.checked_add(4).ok_or(ProtoError::Trailing)? {
                return Err(ProtoError::Trailing);
            }
            Ok(Reply::Sign(body[4..].to_vec()))
        }
        OP_ERROR => {
            if body.len() < 5 {
                return Err(ProtoError::Short);
            }
            let code = body[0];
            let n = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
            if body.len() != n.checked_add(5).ok_or(ProtoError::Trailing)? {
                return Err(ProtoError::Trailing);
            }
            let reason = String::from_utf8_lossy(&body[5..]).to_string();
            Err(ProtoError::AgentError { code, reason })
        }
        other => Err(ProtoError::BadOp(other)),
    }
}

#[derive(Debug, Clone)]
pub enum Reply {
    List(Vec<[u8; 32]>),
    Sign(Vec<u8>),
}

fn frame(op: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + body.len());
    let total = 1 + body.len();
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.push(op);
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // v3.9: peer-supplied length fields near u32::MAX must be rejected
    // cleanly, never overflow the bounds-check arithmetic (debug panic
    // on 32-bit). Guards the same class as the filecopy / reverse_forward
    // / Parser::take fixes.
    #[test]
    fn decode_sign_request_huge_msg_len_rejected_not_panic() {
        let mut body = [0u8; 36].to_vec(); // 32B fp + 4B len
        body[32..36].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        assert!(matches!(
            decode_sign_request(&body),
            Err(ProtoError::Trailing)
        ));
    }

    #[test]
    fn decode_reply_huge_list_count_rejected_not_panic() {
        let mut buf = vec![OP_LIST_REPLY];
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // n ~4 GiB
        assert!(matches!(decode_reply(&buf), Err(ProtoError::Trailing)));
    }

    #[test]
    fn list_roundtrip() {
        let req = encode_list_request();
        // First 4 bytes = body len = 1 (just the op byte).
        assert_eq!(&req[..4], &1u32.to_be_bytes());
        assert_eq!(req[4], OP_LIST);
    }

    #[test]
    fn sign_roundtrip() {
        let fp = [0xabu8; 32];
        let msg = b"hello world";
        let req = encode_sign_request(&fp, msg);
        // skip the 4-byte length prefix + op byte
        let (back_fp, back_msg) = decode_sign_request(&req[5..]).unwrap();
        assert_eq!(back_fp, fp);
        assert_eq!(back_msg, msg);
    }

    #[test]
    fn list_reply_roundtrip() {
        let fps = vec![[0x11u8; 32], [0x22u8; 32]];
        let frame = encode_list_reply(&fps);
        let reply = decode_reply(&frame[4..]).unwrap();
        match reply {
            Reply::List(out) => assert_eq!(out, fps),
            _ => panic!("wrong reply variant"),
        }
    }

    #[test]
    fn sign_reply_roundtrip() {
        let sig = vec![0x55u8; 88];
        let frame = encode_sign_reply(&sig);
        let reply = decode_reply(&frame[4..]).unwrap();
        match reply {
            Reply::Sign(out) => assert_eq!(out, sig),
            _ => panic!("wrong reply variant"),
        }
    }

    #[test]
    fn error_reply_decodes() {
        let frame = encode_sign_error(7, "no such key");
        let res = decode_reply(&frame[4..]);
        match res {
            Err(ProtoError::AgentError { code, reason }) => {
                assert_eq!(code, 7);
                assert_eq!(reason, "no such key");
            }
            _ => panic!("expected AgentError, got {res:?}"),
        }
    }

    #[test]
    fn decode_rejects_trailing_garbage() {
        // Build a sign reply for a 4-byte sig but include 5 bytes.
        let mut buf = Vec::new();
        buf.push(OP_SIGN_REPLY);
        buf.extend_from_slice(&4u32.to_be_bytes());
        buf.extend_from_slice(&[0u8; 5]);
        assert!(matches!(decode_reply(&buf), Err(ProtoError::Trailing)));
    }
}
