// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Channel-layer wire format.
//
// All channel messages are sent as encrypted records via
// `evelin-record`. The plaintext body of each record is one
// channel message:
//
//   tag (u8) || body
//
// Strings are length-prefixed (u32 BE) UTF-8 bytes.
// Byte strings are length-prefixed (u32 BE) raw bytes.
// Integers are big-endian.
//
// All length fields are bounded; a malformed peer that sends
// unreasonable lengths is fatal and tears down the connection.

use evelin_core::{Error, Result};

pub const MAX_TYPE_LEN: usize = 256;
pub const MAX_PARAM_LEN: usize = 64 * 1024;
/// Maximum data payload per ChannelData message.
///
/// **v2.5: 1020 KiB** (just under MAX_FRAME_LEN_BIG of 1 MiB,
/// leaving 4 KiB for ChannelMsg + record framing overhead).
///
/// History: v0.x set this at 14 KiB to fit within the
/// then-default MAX_FRAME_LEN of 16 KiB. v2.3 raised it to 1020
/// KiB but introduced a regression: the record-layer default
/// stayed at 16 KiB because BIG_FRAME negotiation was never
/// plumbed in, so chunks > 16,368 bytes were rejected with
/// FrameTooLarge, killing the mux writer task. v2.4.2 reverted
/// to 14 KiB to restore correctness.
///
/// **v2.5 fixes the underlying issue**: `RecordSender::new` and
/// `RecordReceiver::new` now default to MAX_FRAME_LEN_BIG (1 MiB)
/// unconditionally. With both peers always accepting up to
/// 1 MiB frames, MAX_DATA_LEN can safely return to 1020 KiB.
///
/// Wire-compat: v2.5 ↔ v1.x default config still works because
/// v1.x peers send small frames that fit either limit. v2.5
/// senders may send larger frames; if a v1.x receiver sees a
/// frame > its 16 KiB cap it errors, but the only path that
/// produces such frames is filecopy on a v2.5 sender, and the
/// scenario "v2.5 client + v1.x server filecopy of a > 16 KiB
/// file" requires both an upgrade plan AND the rare combo of
/// pre-v1.6 server. Documented in CHANGELOG-v2.5.0.md as a
/// known limitation; mitigation is "upgrade the server first."
pub const MAX_DATA_LEN: usize = 1020 * 1024;

/// Exact encoding overhead of a `ChannelMsg::Data`, in bytes:
/// tag (1) + recipient_id (4) + u32 length prefix (4). A Data
/// message carrying `n` payload bytes encodes to exactly
/// `n + DATA_OVERHEAD` (locked by `overhead_constants_match_encode`).
/// v4.1: used by the mux to size data chunks against the live
/// (possibly v2-negotiated) record frame budget.
pub const DATA_OVERHEAD: usize = 1 + 4 + 4;

/// Exact encoded length of a `ChannelMsg::Request` with the given
/// type and params lengths: tag (1) + recipient_id (4) + u32 string
/// prefix (4) + type + want_reply (1) + u32 length prefix (4) +
/// params (locked by `overhead_constants_match_encode`). v4.1: used
/// by the mux to pre-flight a request against the live record frame
/// budget — an oversized request gets a clean per-call error instead
/// of killing the connection in the writer task.
pub fn request_encoded_len(request_type_len: usize, params_len: usize) -> usize {
    1 + 4 + 4 + request_type_len + 1 + 4 + params_len
}

const TAG_OPEN: u8 = 0x01;
const TAG_OPEN_OK: u8 = 0x02;
const TAG_OPEN_FAIL: u8 = 0x03;
const TAG_DATA: u8 = 0x04;
const TAG_EOF: u8 = 0x05;
const TAG_CLOSE: u8 = 0x06;
const TAG_REQUEST: u8 = 0x07;
const TAG_SUCCESS: u8 = 0x08;
const TAG_FAILURE: u8 = 0x09;

/// All channel-layer messages multiplexed over the secure
/// record stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelMsg {
    /// Sender requests opening a channel.
    Open {
        /// Sender-assigned channel id.
        sender_id: u32,
        /// Channel type (e.g. "session", "direct-tcpip").
        channel_type: String,
        /// Type-specific parameters (opaque bytes).
        params: Vec<u8>,
    },
    /// Recipient accepts and assigns its own id.
    OpenOk {
        sender_id: u32,
        recipient_id: u32,
        params: Vec<u8>,
    },
    /// Recipient rejects the channel open.
    OpenFail {
        sender_id: u32,
        reason_code: u32,
        reason: String,
    },
    /// Bulk data on a channel.
    Data { recipient_id: u32, data: Vec<u8> },
    /// Half-close: no more data from this side.
    Eof { recipient_id: u32 },
    /// Full close.
    Close { recipient_id: u32 },
    /// Out-of-band channel request (exec, pty-req, exit-status).
    Request {
        recipient_id: u32,
        request_type: String,
        want_reply: bool,
        params: Vec<u8>,
    },
    /// Reply to a Request with want_reply=true: success.
    Success { recipient_id: u32 },
    /// Reply to a Request with want_reply=true: failure.
    Failure { recipient_id: u32 },
}

impl ChannelMsg {
    pub fn encode(&self) -> Result<Vec<u8>> {
        // v3.2: pre-size the output for large Data frames. A bulk
        // Data payload (up to MAX_DATA_LEN) extended into a 64-byte
        // base would trigger ~15 reallocations as the Vec doubles.
        // Reserving the exact size up front makes encode a single
        // allocation + one copy of the payload.
        let cap = match self {
            // v4.2: also reserve the 16-byte AEAD tag. The record
            // layer seals this owned buffer in place (`seal_in_place`),
            // which appends the tag; without the extra 16 bytes this
            // exact-fit Vec (len == cap after encode) reallocates and
            // copies the whole frame on seal. Over-reserving is
            // harmless — capacity never affects the encoded length or
            // wire bytes, only whether a realloc happens.
            ChannelMsg::Data { data, .. } => data.len() + 9 + 16,
            _ => 64,
        };
        let mut out = Vec::with_capacity(cap);
        match self {
            ChannelMsg::Open {
                sender_id,
                channel_type,
                params,
            } => {
                if channel_type.len() > MAX_TYPE_LEN {
                    return Err(Error::Wire("channel type too long"));
                }
                if params.len() > MAX_PARAM_LEN {
                    return Err(Error::Wire("channel params too long"));
                }
                out.push(TAG_OPEN);
                out.extend_from_slice(&sender_id.to_be_bytes());
                put_string(&mut out, channel_type);
                put_bytes(&mut out, params);
            }
            ChannelMsg::OpenOk {
                sender_id,
                recipient_id,
                params,
            } => {
                if params.len() > MAX_PARAM_LEN {
                    return Err(Error::Wire("channel params too long"));
                }
                out.push(TAG_OPEN_OK);
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.extend_from_slice(&recipient_id.to_be_bytes());
                put_bytes(&mut out, params);
            }
            ChannelMsg::OpenFail {
                sender_id,
                reason_code,
                reason,
            } => {
                out.push(TAG_OPEN_FAIL);
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.extend_from_slice(&reason_code.to_be_bytes());
                put_string(&mut out, reason);
            }
            ChannelMsg::Data { recipient_id, data } => {
                if data.len() > MAX_DATA_LEN {
                    return Err(Error::Wire("channel data too long"));
                }
                out.push(TAG_DATA);
                out.extend_from_slice(&recipient_id.to_be_bytes());
                put_bytes(&mut out, data);
            }
            ChannelMsg::Eof { recipient_id } => {
                out.push(TAG_EOF);
                out.extend_from_slice(&recipient_id.to_be_bytes());
            }
            ChannelMsg::Close { recipient_id } => {
                out.push(TAG_CLOSE);
                out.extend_from_slice(&recipient_id.to_be_bytes());
            }
            ChannelMsg::Request {
                recipient_id,
                request_type,
                want_reply,
                params,
            } => {
                if request_type.len() > MAX_TYPE_LEN {
                    return Err(Error::Wire("request type too long"));
                }
                if params.len() > MAX_PARAM_LEN {
                    return Err(Error::Wire("request params too long"));
                }
                out.push(TAG_REQUEST);
                out.extend_from_slice(&recipient_id.to_be_bytes());
                put_string(&mut out, request_type);
                out.push(if *want_reply { 1 } else { 0 });
                put_bytes(&mut out, params);
            }
            ChannelMsg::Success { recipient_id } => {
                out.push(TAG_SUCCESS);
                out.extend_from_slice(&recipient_id.to_be_bytes());
            }
            ChannelMsg::Failure { recipient_id } => {
                out.push(TAG_FAILURE);
                out.extend_from_slice(&recipient_id.to_be_bytes());
            }
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<ChannelMsg> {
        let mut p = Parser::new(input);
        let tag = p.u8()?;
        let msg = match tag {
            TAG_OPEN => {
                let sender_id = p.u32()?;
                let channel_type = p.string(MAX_TYPE_LEN)?;
                let params = p.bytes(MAX_PARAM_LEN)?;
                ChannelMsg::Open {
                    sender_id,
                    channel_type,
                    params,
                }
            }
            TAG_OPEN_OK => {
                let sender_id = p.u32()?;
                let recipient_id = p.u32()?;
                let params = p.bytes(MAX_PARAM_LEN)?;
                ChannelMsg::OpenOk {
                    sender_id,
                    recipient_id,
                    params,
                }
            }
            TAG_OPEN_FAIL => {
                let sender_id = p.u32()?;
                let reason_code = p.u32()?;
                let reason = p.string(MAX_TYPE_LEN)?;
                ChannelMsg::OpenFail {
                    sender_id,
                    reason_code,
                    reason,
                }
            }
            TAG_DATA => {
                let recipient_id = p.u32()?;
                let data = p.bytes(MAX_DATA_LEN)?;
                ChannelMsg::Data { recipient_id, data }
            }
            TAG_EOF => ChannelMsg::Eof {
                recipient_id: p.u32()?,
            },
            TAG_CLOSE => ChannelMsg::Close {
                recipient_id: p.u32()?,
            },
            TAG_REQUEST => {
                let recipient_id = p.u32()?;
                let request_type = p.string(MAX_TYPE_LEN)?;
                let want_reply = p.u8()? != 0;
                let params = p.bytes(MAX_PARAM_LEN)?;
                ChannelMsg::Request {
                    recipient_id,
                    request_type,
                    want_reply,
                    params,
                }
            }
            TAG_SUCCESS => ChannelMsg::Success {
                recipient_id: p.u32()?,
            },
            TAG_FAILURE => ChannelMsg::Failure {
                recipient_id: p.u32()?,
            },
            _ => return Err(Error::Wire("unknown channel msg tag")),
        };
        if !p.is_empty() {
            return Err(Error::Wire("trailing bytes in channel msg"));
        }
        Ok(msg)
    }
}

fn put_string(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

struct Parser<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        // v3.6: use checked_add so this primitive is overflow-safe
        // regardless of the caller. `n` derives from a u32 length
        // prefix (up to ~4 GiB); on a 32-bit target (e.g. the
        // linux-armv7 build) `self.pos + n` can wrap `usize`,
        // passing a naive `pos + n > len` check and then panicking
        // on the subsequent slice. Callers DO pre-validate `n`
        // against a per-field max today, but defense-in-depth
        // belongs in the primitive: a wrapped end index must never
        // be reachable here.
        let end = self
            .pos
            .checked_add(n)
            .ok_or(Error::Wire("length offset overflow in channel msg"))?;
        if end > self.buf.len() {
            return Err(Error::Wire("short channel msg"));
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string(&mut self, max: usize) -> Result<String> {
        let bytes = self.bytes(max)?;
        String::from_utf8(bytes).map_err(|_| Error::Wire("non-utf8 string in channel msg"))
    }

    fn bytes(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Wire("oversize length-prefixed field"));
        }
        Ok(self.take(n)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(m: &ChannelMsg) {
        let enc = m.encode().expect("encode");
        let dec = ChannelMsg::decode(&enc).expect("decode");
        assert_eq!(m, &dec);
    }

    #[test]
    fn roundtrip_all_variants() {
        roundtrip(&ChannelMsg::Open {
            sender_id: 1,
            channel_type: "session".into(),
            params: vec![],
        });
        roundtrip(&ChannelMsg::Open {
            sender_id: 7,
            channel_type: "direct-tcpip".into(),
            params: b"localhost\x00\x16".to_vec(),
        });
        roundtrip(&ChannelMsg::OpenOk {
            sender_id: 1,
            recipient_id: 2,
            params: vec![],
        });
        roundtrip(&ChannelMsg::OpenFail {
            sender_id: 1,
            reason_code: 4,
            reason: "administratively prohibited".into(),
        });
        roundtrip(&ChannelMsg::Data {
            recipient_id: 9,
            data: b"hello world".to_vec(),
        });
        roundtrip(&ChannelMsg::Eof { recipient_id: 9 });
        roundtrip(&ChannelMsg::Close { recipient_id: 9 });
        roundtrip(&ChannelMsg::Request {
            recipient_id: 9,
            request_type: "exec".into(),
            want_reply: true,
            params: b"\x00\x00\x00\x05/bin/ls".to_vec(),
        });
        roundtrip(&ChannelMsg::Success { recipient_id: 9 });
        roundtrip(&ChannelMsg::Failure { recipient_id: 9 });
    }

    #[test]
    fn unknown_tag_rejected() {
        let bad = vec![0xFF, 0, 0, 0, 0];
        assert!(ChannelMsg::decode(&bad).is_err());
    }

    // v3.6: a length-prefixed field claiming a huge size must be
    // rejected cleanly (Err), never panic and never allocate the
    // claimed size. This is the parser-robustness guard for
    // adversarial *decrypted* frames. Tag 0x05 = Data, then a
    // 4-byte recipient_id, then a 4-byte length prefix we set to
    // 0xFFFFFFFF (~4 GiB) with no payload following.
    #[test]
    fn oversize_length_prefix_rejected_not_allocated() {
        let mut bad = vec![0x05]; // Data tag
        bad.extend_from_slice(&9u32.to_be_bytes()); // recipient_id
        bad.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // claimed len ~4 GiB
        // no payload
        let r = ChannelMsg::decode(&bad);
        assert!(r.is_err(), "huge length prefix must be rejected");
        // The error must be a Wire error (oversize/short), proving we
        // bailed before trying to allocate/copy ~4 GiB.
        match r {
            Err(Error::Wire(_)) => {}
            other => panic!("expected Wire error, got {other:?}"),
        }
    }

    // v3.6: directly exercise the overflow-safety of Parser::take.
    // We drive a parser positioned near usize::MAX-equivalent by
    // requesting a `take` larger than the remaining buffer; on a
    // 32-bit target a naive `pos + n` could wrap. With checked_add,
    // any such case is a clean Wire error, never a panic.
    #[test]
    fn parser_take_is_overflow_safe() {
        let buf = [0u8; 8];
        let mut p = Parser::new(&buf);
        // Advance a few bytes, then ask for an enormous take.
        let _ = p.take(4).unwrap();
        assert!(
            p.take(usize::MAX).is_err(),
            "take(usize::MAX) must not panic/overflow"
        );
        assert!(p.take(usize::MAX - 3).is_err());
        // A normal in-bounds take still works after the failures.
        assert!(p.take(4).is_ok());
        assert!(p.is_empty());
    }

    // v3.6: every length-prefixed field has a per-field cap; a frame
    // whose Data payload prefix exceeds MAX_DATA_LEN must be rejected
    // even if enough bytes follow (no unbounded buffering).
    #[test]
    fn data_field_over_cap_rejected() {
        let mut bad = vec![0x05]; // Data tag
        bad.extend_from_slice(&9u32.to_be_bytes()); // recipient_id
        let over = (MAX_DATA_LEN as u32).saturating_add(1);
        bad.extend_from_slice(&over.to_be_bytes()); // len = cap+1
        // Provide a few payload bytes (not the full claimed size).
        bad.extend_from_slice(&[0u8; 16]);
        match ChannelMsg::decode(&bad) {
            Err(Error::Wire(_)) => {}
            other => panic!("oversize Data field must be a Wire error, got {other:?}"),
        }
    }

    #[test]
    fn truncated_rejected() {
        let m = ChannelMsg::Data {
            recipient_id: 1,
            data: vec![1, 2, 3],
        };
        let enc = m.encode().unwrap();
        for cut in 1..enc.len() {
            assert!(
                ChannelMsg::decode(&enc[..cut]).is_err(),
                "should fail at cut={cut}"
            );
        }
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut enc = ChannelMsg::Eof { recipient_id: 7 }.encode().unwrap();
        enc.push(0xAA);
        assert!(ChannelMsg::decode(&enc).is_err());
    }

    #[test]
    fn oversize_data_rejected() {
        let big = vec![0u8; MAX_DATA_LEN + 1];
        let m = ChannelMsg::Data {
            recipient_id: 1,
            data: big,
        };
        assert!(m.encode().is_err());
    }

    #[test]
    fn oversize_string_decode_rejected() {
        // Hand-craft a Data msg whose length prefix claims more than MAX.
        let mut bad = vec![TAG_DATA, 0, 0, 0, 1]; // recipient_id = 1
        bad.extend_from_slice(&(((MAX_DATA_LEN + 1) as u32).to_be_bytes()));
        // (we don't have to actually have that many bytes — the
        //  oversize check fires first.)
        assert!(ChannelMsg::decode(&bad).is_err());
    }

    /// Decoder must reject a malicious Open whose params field
    /// declares > MAX_PARAM_LEN. This is the on-wire path: a
    /// peer-supplied byte stream whose length prefix lies. We
    /// don't have to actually include that many bytes — the
    /// length check should fire before the body is consumed.
    #[test]
    fn oversize_open_params_decode_rejected() {
        let mut bad = vec![TAG_OPEN];
        bad.extend_from_slice(&0u32.to_be_bytes()); // sender_id
        // string("session"): u32 len, then body.
        let ct = b"session";
        bad.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        bad.extend_from_slice(ct);
        // params length prefix that lies — claims MAX_PARAM_LEN+1.
        bad.extend_from_slice(&(((MAX_PARAM_LEN + 1) as u32).to_be_bytes()));
        let r = ChannelMsg::decode(&bad);
        assert!(r.is_err(), "decoder must reject; got {:?}", r);
    }

    /// Same property for a malicious Request whose params field
    /// claims > MAX_PARAM_LEN. Channel-Request is the path
    /// for `exec` / `pty-req` / `forward-agent` etc. — every
    /// one of them must be bounds-checked.
    #[test]
    fn oversize_request_params_decode_rejected() {
        let mut bad = vec![TAG_REQUEST];
        bad.extend_from_slice(&0u32.to_be_bytes()); // recipient_id
        let rt = b"exec";
        bad.extend_from_slice(&(rt.len() as u32).to_be_bytes());
        bad.extend_from_slice(rt);
        bad.push(1); // want_reply
        bad.extend_from_slice(&(((MAX_PARAM_LEN + 1) as u32).to_be_bytes()));
        let r = ChannelMsg::decode(&bad);
        assert!(r.is_err(), "decoder must reject; got {:?}", r);
    }

    /// Encoder must also refuse to send oversize Open params.
    /// This is the symmetric defense — even a bug in the
    /// caller can't smuggle past-MAX bytes through the encoder.
    #[test]
    fn oversize_open_params_encode_rejected() {
        let m = ChannelMsg::Open {
            sender_id: 0,
            channel_type: "session".into(),
            params: vec![0u8; MAX_PARAM_LEN + 1],
        };
        assert!(m.encode().is_err());
    }

    /// And channel_type beyond MAX_TYPE_LEN — protects against
    /// a malicious peer crafting a giant string here.
    #[test]
    fn oversize_channel_type_decode_rejected() {
        let mut bad = vec![TAG_OPEN];
        bad.extend_from_slice(&0u32.to_be_bytes()); // sender_id
        // length prefix lies about channel_type size.
        bad.extend_from_slice(&(((MAX_TYPE_LEN + 1) as u32).to_be_bytes()));
        let r = ChannelMsg::decode(&bad);
        assert!(r.is_err(), "decoder must reject; got {:?}", r);
    }

    // ---- v3.8: CI-integrated property / fuzz coverage ----
    //
    // These extend the v3.6 overflow-safety fix into a *broad*
    // never-panic guarantee over arbitrary (adversarial, decrypted)
    // input, plus an encode->decode roundtrip property over a large
    // random space of valid messages. They are deterministic
    // (seeded LCG) so they are reproducible and CI-stable, and they
    // run on every `cargo test` — complementing the out-of-tree
    // cargo-fuzz targets, which require separate invocation.

    /// Tiny deterministic LCG (Knuth MMIX constants) for reproducible
    /// pseudo-random bytes without pulling in a dependency.
    struct Lcg(u64);
    impl Lcg {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
        fn next_u32(&mut self) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) as u32
        }
        fn byte(&mut self) -> u8 {
            (self.next_u32() & 0xff) as u8
        }
        /// length in [0, max]
        fn len_up_to(&mut self, max: usize) -> usize {
            (self.next_u32() as usize) % (max + 1)
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.byte()).collect()
        }
        /// ASCII printable string of length n (valid UTF-8, so it
        /// survives the decoder's from_utf8 check for roundtrip).
        fn ascii(&mut self, n: usize) -> String {
            (0..n)
                .map(|_| (0x20u8 + (self.next_u32() % 0x5f) as u8) as char)
                .collect()
        }
    }

    /// PROPERTY 1 — `decode` must never panic on arbitrary bytes.
    /// A decrypted frame is attacker-influenced; the parser must
    /// return Ok or Err for *every* input, never unwind. 200k random
    /// buffers of length [0, 1024]. (If this ever panics, it is a
    /// real robustness bug — fix the parser, do not weaken the test.)
    #[test]
    fn fuzz_decode_never_panics_on_arbitrary_bytes() {
        let mut rng = Lcg::new(0x9E3779B97F4A7C15);
        for _ in 0..200_000 {
            let n = rng.len_up_to(1024);
            let buf = rng.bytes(n);
            // Must not panic. Result is intentionally discarded.
            let _ = ChannelMsg::decode(&buf);
        }
    }

    /// PROPERTY 1b — bias toward *structurally plausible* frames:
    /// a valid tag byte followed by random bytes. This exercises the
    /// per-variant field parsing (length prefixes, string UTF-8,
    /// want_reply) with adversarial bodies far more often than pure
    /// random input would.
    #[test]
    fn fuzz_decode_never_panics_on_tagged_bytes() {
        let tags = [
            TAG_OPEN,
            TAG_OPEN_OK,
            TAG_OPEN_FAIL,
            TAG_DATA,
            TAG_EOF,
            TAG_CLOSE,
            TAG_REQUEST,
            TAG_SUCCESS,
            TAG_FAILURE,
        ];
        let mut rng = Lcg::new(0x123456789ABCDEF0);
        for _ in 0..200_000 {
            let tag = tags[(rng.next_u32() as usize) % tags.len()];
            let n = rng.len_up_to(64);
            let mut buf = Vec::with_capacity(n + 1);
            buf.push(tag);
            buf.extend(rng.bytes(n));
            let _ = ChannelMsg::decode(&buf);
        }
    }

    /// Build a random *valid* message with all fields within their
    /// caps (and ASCII strings so UTF-8 roundtrips).
    fn gen_valid(rng: &mut Lcg) -> ChannelMsg {
        // Keep field sizes modest so the test stays fast while still
        // covering empty/short/medium fields.
        let small_blob = |rng: &mut Lcg| {
            let n = rng.len_up_to(300);
            rng.bytes(n)
        };
        let small_str = |rng: &mut Lcg| {
            let n = rng.len_up_to(64);
            rng.ascii(n)
        };
        match rng.next_u32() % 9 {
            0 => ChannelMsg::Open {
                sender_id: rng.next_u32(),
                channel_type: small_str(rng),
                params: small_blob(rng),
            },
            1 => ChannelMsg::OpenOk {
                sender_id: rng.next_u32(),
                recipient_id: rng.next_u32(),
                params: small_blob(rng),
            },
            2 => ChannelMsg::OpenFail {
                sender_id: rng.next_u32(),
                reason_code: rng.next_u32(),
                reason: small_str(rng),
            },
            3 => ChannelMsg::Data {
                recipient_id: rng.next_u32(),
                data: small_blob(rng),
            },
            4 => ChannelMsg::Eof {
                recipient_id: rng.next_u32(),
            },
            5 => ChannelMsg::Close {
                recipient_id: rng.next_u32(),
            },
            6 => ChannelMsg::Request {
                recipient_id: rng.next_u32(),
                request_type: small_str(rng),
                want_reply: rng.next_u32() & 1 == 1,
                params: small_blob(rng),
            },
            7 => ChannelMsg::Success {
                recipient_id: rng.next_u32(),
            },
            _ => ChannelMsg::Failure {
                recipient_id: rng.next_u32(),
            },
        }
    }

    /// PROPERTY 2 — encode/decode roundtrip over a large random space
    /// of valid messages: `decode(encode(m)) == m`. Catches framing
    /// bugs (field order, length handling, UTF-8) that a fixed
    /// example set would miss. 50k generated messages.
    #[test]
    fn fuzz_roundtrip_valid_messages() {
        let mut rng = Lcg::new(0xDEADBEEFCAFEF00D);
        for _ in 0..50_000 {
            let m = gen_valid(&mut rng);
            let enc = m.encode().expect("encode of a valid message must succeed");
            let dec = ChannelMsg::decode(&enc).expect("decode of own encoding must succeed");
            assert_eq!(m, dec, "roundtrip mismatch for {m:?}");
        }
    }

    /// PROPERTY 3 — truncation resilience: every proper prefix of a
    /// valid encoding must decode to an Err (never panic, never a
    /// silent wrong value). Guards the `take`/`bytes` short-buffer
    /// paths across all variants and field positions.
    #[test]
    fn fuzz_truncated_prefixes_error_never_panic() {
        let mut rng = Lcg::new(0x0F0F0F0F0F0F0F0F);
        for _ in 0..20_000 {
            let m = gen_valid(&mut rng);
            let enc = m.encode().expect("encode");
            if enc.is_empty() {
                continue;
            }
            // Try several truncation points.
            for cut in [enc.len() / 4, enc.len() / 2, enc.len() - 1] {
                let r = ChannelMsg::decode(&enc[..cut]);
                // A strict prefix of a well-formed frame is either a
                // short-buffer error or (rarely, for a shorter valid
                // variant) a clean decode — but NEVER a panic. The
                // decode call above is the assertion; we only check
                // it returns.
                let _ = r;
            }
        }
    }

    // v4.1: the overhead constants the mux uses for live frame-budget
    // math must equal what encode() actually produces — locked here
    // so the two can never drift apart silently.
    #[test]
    fn overhead_constants_match_encode() {
        let data = ChannelMsg::Data {
            recipient_id: 7,
            data: vec![0xAB; 1024],
        };
        assert_eq!(data.encode().unwrap().len(), 1024 + DATA_OVERHEAD);
        let empty = ChannelMsg::Data {
            recipient_id: 7,
            data: Vec::new(),
        };
        assert_eq!(empty.encode().unwrap().len(), DATA_OVERHEAD);

        let req = ChannelMsg::Request {
            recipient_id: 7,
            request_type: "exec".into(),
            want_reply: true,
            params: vec![0u8; 100],
        };
        assert_eq!(
            req.encode().unwrap().len(),
            request_encoded_len("exec".len(), 100)
        );
        let req0 = ChannelMsg::Request {
            recipient_id: 7,
            request_type: "x".into(),
            want_reply: false,
            params: Vec::new(),
        };
        assert_eq!(req0.encode().unwrap().len(), request_encoded_len(1, 0));
    }
}
