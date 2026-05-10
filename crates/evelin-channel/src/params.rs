// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Typed parameter helpers for well-known channel types and
// channel requests.

use evelin_core::{Error, Result};

/// Params for a `direct-tcpip` channel open. Includes the
/// destination host the originator (the side opening the
/// channel) wants the recipient to connect to, and the
/// originator address (informational).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectTcpip {
    pub dst_host: String,
    pub dst_port: u16,
    pub orig_host: String,
    pub orig_port: u16,
}

impl DirectTcpip {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, &self.dst_host);
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        put_string(&mut out, &self.orig_host);
        out.extend_from_slice(&self.orig_port.to_be_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut p = Parser::new(input);
        let dst_host = p.string(255)?;
        let dst_port = p.u16()?;
        let orig_host = p.string(255)?;
        let orig_port = p.u16()?;
        if !p.is_empty() {
            return Err(Error::Wire("trailing bytes in DirectTcpip"));
        }
        Ok(DirectTcpip {
            dst_host,
            dst_port,
            orig_host,
            orig_port,
        })
    }
}

/// Params for `forwarded-tcpip` (remote forwarding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedTcpip {
    pub bound_host: String,
    pub bound_port: u16,
    pub orig_host: String,
    pub orig_port: u16,
}

impl ForwardedTcpip {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, &self.bound_host);
        out.extend_from_slice(&self.bound_port.to_be_bytes());
        put_string(&mut out, &self.orig_host);
        out.extend_from_slice(&self.orig_port.to_be_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut p = Parser::new(input);
        let bound_host = p.string(255)?;
        let bound_port = p.u16()?;
        let orig_host = p.string(255)?;
        let orig_port = p.u16()?;
        if !p.is_empty() {
            return Err(Error::Wire("trailing bytes in ForwardedTcpip"));
        }
        Ok(ForwardedTcpip {
            bound_host,
            bound_port,
            orig_host,
            orig_port,
        })
    }
}

/// Params for `exec` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    pub command: String,
}

impl ExecRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, &self.command);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut p = Parser::new(input);
        let command = p.string(64 * 1024)?;
        if !p.is_empty() {
            return Err(Error::Wire("trailing bytes in ExecRequest"));
        }
        Ok(ExecRequest { command })
    }
}

/// Params for `pty-req` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyRequest {
    pub term: String,
    pub cols: u16,
    pub rows: u16,
    pub pixel_w: u16,
    pub pixel_h: u16,
}

impl PtyRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, &self.term);
        out.extend_from_slice(&self.cols.to_be_bytes());
        out.extend_from_slice(&self.rows.to_be_bytes());
        out.extend_from_slice(&self.pixel_w.to_be_bytes());
        out.extend_from_slice(&self.pixel_h.to_be_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut p = Parser::new(input);
        let term = p.string(64)?;
        let cols = p.u16()?;
        let rows = p.u16()?;
        let pixel_w = p.u16()?;
        let pixel_h = p.u16()?;
        if !p.is_empty() {
            return Err(Error::Wire("trailing bytes in PtyRequest"));
        }
        Ok(PtyRequest {
            term,
            cols,
            rows,
            pixel_w,
            pixel_h,
        })
    }
}

/// Params for `window-change` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowChange {
    pub cols: u16,
    pub rows: u16,
    pub pixel_w: u16,
    pub pixel_h: u16,
}

impl WindowChange {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8);
        out.extend_from_slice(&self.cols.to_be_bytes());
        out.extend_from_slice(&self.rows.to_be_bytes());
        out.extend_from_slice(&self.pixel_w.to_be_bytes());
        out.extend_from_slice(&self.pixel_h.to_be_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() != 8 {
            return Err(Error::Wire("WindowChange must be 8 bytes"));
        }
        Ok(WindowChange {
            cols: u16::from_be_bytes([input[0], input[1]]),
            rows: u16::from_be_bytes([input[2], input[3]]),
            pixel_w: u16::from_be_bytes([input[4], input[5]]),
            pixel_h: u16::from_be_bytes([input[6], input[7]]),
        })
    }
}

/// Params for `exit-status` request (server -> client, after exec).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitStatus {
    pub code: i32,
}

impl ExitStatus {
    pub fn encode(&self) -> Vec<u8> {
        self.code.to_be_bytes().to_vec()
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() != 4 {
            return Err(Error::Wire("ExitStatus must be 4 bytes"));
        }
        Ok(ExitStatus {
            code: i32::from_be_bytes([input[0], input[1], input[2], input[3]]),
        })
    }
}

fn put_string(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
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
            return Err(Error::Wire("short param msg"));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string(&mut self, max: usize) -> Result<String> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Wire("oversize string in params"));
        }
        let bytes = self.take(n)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| Error::Wire("non-utf8 string in params"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_tcpip_roundtrip() {
        let v = DirectTcpip {
            dst_host: "internal-db.local".into(),
            dst_port: 5432,
            orig_host: "127.0.0.1".into(),
            orig_port: 49234,
        };
        assert_eq!(v, DirectTcpip::decode(&v.encode()).unwrap());
    }

    #[test]
    fn pty_request_roundtrip() {
        let v = PtyRequest {
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        };
        assert_eq!(v, PtyRequest::decode(&v.encode()).unwrap());
    }

    #[test]
    fn exec_request_roundtrip() {
        let v = ExecRequest {
            command: "/usr/bin/uptime".into(),
        };
        assert_eq!(v, ExecRequest::decode(&v.encode()).unwrap());
    }

    #[test]
    fn exit_status_roundtrip() {
        for code in [0, 1, 42, -1, i32::MIN, i32::MAX] {
            let v = ExitStatus { code };
            assert_eq!(v, ExitStatus::decode(&v.encode()).unwrap());
        }
    }

    #[test]
    fn window_change_roundtrip() {
        let v = WindowChange {
            cols: 132,
            rows: 50,
            pixel_w: 0,
            pixel_h: 0,
        };
        assert_eq!(v, WindowChange::decode(&v.encode()).unwrap());
    }

    #[test]
    fn forwarded_tcpip_roundtrip() {
        let v = ForwardedTcpip {
            bound_host: "0.0.0.0".into(),
            bound_port: 8080,
            orig_host: "203.0.113.5".into(),
            orig_port: 51123,
        };
        assert_eq!(v, ForwardedTcpip::decode(&v.encode()).unwrap());
    }

    #[test]
    fn truncated_param_rejected() {
        let v = DirectTcpip {
            dst_host: "x.example".into(),
            dst_port: 22,
            orig_host: "127.0.0.1".into(),
            orig_port: 1234,
        };
        let enc = v.encode();
        assert!(DirectTcpip::decode(&enc[..enc.len() - 1]).is_err());
    }

    #[test]
    fn trailing_bytes_rejected() {
        let v = ExitStatus { code: 0 };
        let mut enc = v.encode();
        enc.push(0xAA);
        assert!(ExitStatus::decode(&enc).is_err());
    }
}
