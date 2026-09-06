// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Async, length-aware handshake framing (feature `io`).
//!
//! v1 handshake messages are fixed-length; protocol v2 appends a
//! length-prefixed capability block, making HelloClient/HelloServer
//! variable-length. These helpers read a full message off an
//! `AsyncRead` stream into a buffer suitable for
//! `HelloClient::decode` / `HelloServer::decode`. The framing is
//! exactly what `tests/integration_tcp_v2.rs` exercises over a real
//! socket, so the binaries and the test share one implementation.

use evelin_core::{Error, PROTOCOL_V2, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::messages::{
    HEADER_LEN, HELLO_CLIENT_FIXED_BODY_LEN, HELLO_CLIENT_LEN, HELLO_SERVER_FIXED_BODY_LEN,
    HELLO_SERVER_LEN, HELLO_SERVER_SIG_LEN,
};

/// Read a HelloClient (v1 or v2) off `r` into a complete buffer.
///
/// `accept_v2` mirrors the server's capability: when `false`, a v2
/// header is still read as far as the fixed v1 length and then
/// handed to `decode` (which rejects the unexpected version),
/// matching strict v1 behaviour.
pub async fn read_hello_client<R: AsyncRead + Unpin>(
    r: &mut R,
    accept_v2: bool,
) -> Result<Vec<u8>> {
    let mut header = [0u8; HEADER_LEN];
    r.read_exact(&mut header)
        .await
        .map_err(|_| Error::Wire("hello-client header read"))?;
    let ver = u16::from_be_bytes([header[4], header[5]]);
    let mut buf = header.to_vec();
    if accept_v2 && ver == PROTOCOL_V2 {
        let mut fixed = vec![0u8; HELLO_CLIENT_FIXED_BODY_LEN];
        r.read_exact(&mut fixed)
            .await
            .map_err(|_| Error::Wire("hello-client fixed read"))?;
        buf.extend_from_slice(&fixed);
        read_caps_into(r, &mut buf).await?;
    } else {
        let mut rest = vec![0u8; HELLO_CLIENT_LEN - HEADER_LEN];
        r.read_exact(&mut rest)
            .await
            .map_err(|_| Error::Wire("hello-client body read"))?;
        buf.extend_from_slice(&rest);
    }
    Ok(buf)
}

/// Read a HelloServer (v1 or v2) off `r` into a complete buffer.
pub async fn read_hello_server<R: AsyncRead + Unpin>(
    r: &mut R,
    accept_v2: bool,
) -> Result<Vec<u8>> {
    let mut header = [0u8; HEADER_LEN];
    r.read_exact(&mut header)
        .await
        .map_err(|_| Error::Wire("hello-server header read"))?;
    let ver = u16::from_be_bytes([header[4], header[5]]);
    let mut buf = header.to_vec();
    if accept_v2 && ver == PROTOCOL_V2 {
        let mut fixed = vec![0u8; HELLO_SERVER_FIXED_BODY_LEN];
        r.read_exact(&mut fixed)
            .await
            .map_err(|_| Error::Wire("hello-server fixed read"))?;
        buf.extend_from_slice(&fixed);
        read_caps_into(r, &mut buf).await?;
        let mut sig = vec![0u8; HELLO_SERVER_SIG_LEN];
        r.read_exact(&mut sig)
            .await
            .map_err(|_| Error::Wire("hello-server sig read"))?;
        buf.extend_from_slice(&sig);
    } else {
        let mut rest = vec![0u8; HELLO_SERVER_LEN - HEADER_LEN];
        r.read_exact(&mut rest)
            .await
            .map_err(|_| Error::Wire("hello-server body read"))?;
        buf.extend_from_slice(&rest);
    }
    Ok(buf)
}

/// Read a length-prefixed v2 capability block (`u16 caps_len ||
/// caps_bytes`) and append the raw bytes (prefix included) to `buf`.
/// The `u16` prefix bounds the read; `Capabilities::decode` (invoked
/// later by the message decoder) enforces the inner structure.
async fn read_caps_into<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> Result<()> {
    let mut len_buf = [0u8; 2];
    r.read_exact(&mut len_buf)
        .await
        .map_err(|_| Error::Wire("caps length read"))?;
    let n = u16::from_be_bytes(len_buf) as usize;
    // v4.1 (F-5): a canonical capability block can never exceed
    // MAX_CAPS_BLOCK_LEN (16 642 bytes); reject a larger declared
    // length before allocating or reading it. Bounded-read hygiene —
    // the u16 already capped this at 64 KiB, so this tightens, not
    // fixes, the bound.
    if n > crate::messages::MAX_CAPS_BLOCK_LEN {
        return Err(Error::Wire("caps block exceeds canonical maximum"));
    }
    buf.extend_from_slice(&len_buf);
    let mut caps = vec![0u8; n];
    r.read_exact(&mut caps)
        .await
        .map_err(|_| Error::Wire("caps read"))?;
    buf.extend_from_slice(&caps);
    Ok(())
}
