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
        let mut out = Vec::with_capacity(64);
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
        if self.pos + n > self.buf.len() {
            return Err(Error::Wire("short channel msg"));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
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

    #[test]
    fn truncated_rejected() {
        let m = ChannelMsg::Data {
            recipient_id: 1,
            data: vec![1, 2, 3],
        };
        let enc = m.encode().unwrap();
        for cut in 1..enc.len() {
            assert!(ChannelMsg::decode(&enc[..cut]).is_err(), "should fail at cut={cut}");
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
}
