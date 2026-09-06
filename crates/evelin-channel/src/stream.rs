// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
//! `ChannelStream`: adapt a `ChannelHandle` to `AsyncRead`/
//! `AsyncWrite`. This lets a layer above the mux (the
//! handshake + record layer, for example) run *over* a single
//! channel as if it were a fresh socket. It's the foundation
//! for SSH-style jump-host (`-J`) where a second Evelin
//! handshake runs inside a `direct-tcpip` channel of the first.
//!
//! ## Semantics
//!
//! - **Read**: drains the underlying `data_rx` mpsc. Partial
//!   reads are buffered into a `Vec<u8>` so the caller can
//!   `read(&mut [u8])` with any size. EOF on `data_rx` (peer
//!   sent EOF or the channel closed) becomes `Ok(0)`.
//! - **Write**: pushes bytes into the mux via `send_data`. We
//!   do not split the buffer — the mux's per-channel frame
//!   size cap (14 KiB) is the upper bound for what flows in
//!   one `send_data` call, so callers writing more than that
//!   in a single buffer will get partial writes. AsyncWrite
//!   contract allows that.
//! - **Shutdown**: sends EOF on the channel, leaving Close to
//!   the caller's drop or explicit `Mux::send_close`.

use std::pin::Pin;
use std::task::{Context, Poll};

use crate::{ChannelHandle, Mux};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// `AsyncRead`/`AsyncWrite` view of a single channel.
///
/// Construct via `ChannelStream::new(handle, mux)`. The stream
/// borrows the mux for sending and owns the channel handle's
/// receivers; it must outlive any task that holds the original
/// `ChannelHandle`.
pub struct ChannelStream {
    handle: ChannelHandle,
    mux: Mux,
    /// Bytes received but not yet copied out to the caller.
    read_buf: Vec<u8>,
    /// Pending write future. We use a state machine because
    /// `send_data` is async and `AsyncWrite::poll_write` is not.
    write_state: WriteState,
    /// Whether peer EOF has been observed.
    eof: bool,
}

enum WriteState {
    Idle,
    InFlight(Pin<Box<dyn std::future::Future<Output = Result<(), crate::MuxError>> + Send>>),
}

impl std::fmt::Debug for ChannelStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelStream")
            .field("local_id", &self.handle.local_id)
            .field("buffered", &self.read_buf.len())
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

impl ChannelStream {
    pub fn new(handle: ChannelHandle, mux: Mux) -> Self {
        Self {
            handle,
            mux,
            read_buf: Vec::new(),
            write_state: WriteState::Idle,
            eof: false,
        }
    }

    /// Channel id, useful for logging.
    pub fn local_id(&self) -> u32 {
        self.handle.local_id
    }
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Drain any buffered bytes first.
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            let drained: Vec<u8> = self.read_buf.drain(..n).collect();
            buf.put_slice(&drained);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(())); // Ok(0) = EOF
        }

        // No buffered bytes, no EOF yet — try the mpsc.
        match self.handle.data_rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    // Stash the remainder.
                    self.read_buf.extend_from_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(())) // EOF
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        // Cap the slice we send to the channel layer's max
        // per-frame size (14 KiB). Anything bigger gives a
        // partial write, which AsyncWrite allows.
        const MAX_PER_CALL: usize = 12 * 1024;
        let to_send_len = buf.len().min(MAX_PER_CALL);

        loop {
            match &mut self.write_state {
                WriteState::Idle => {
                    let mux = self.mux.clone();
                    let id = self.handle.local_id;
                    let chunk = buf[..to_send_len].to_vec();
                    let fut = Box::pin(async move { mux.send_data(id, &chunk).await });
                    self.write_state = WriteState::InFlight(fut);
                }
                WriteState::InFlight(fut) => match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => {
                        self.write_state = WriteState::Idle;
                        return Poll::Ready(Ok(to_send_len));
                    }
                    Poll::Ready(Err(e)) => {
                        self.write_state = WriteState::Idle;
                        return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                    }
                    Poll::Pending => return Poll::Pending,
                },
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        // The mux flushes records as it sends them; there's no
        // local buffer to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        // Send EOF, best-effort. We don't poll the future to
        // completion across multiple calls — shutdown is one-shot
        // and we'd rather report fast than block.
        let mux = self.mux.clone();
        let id = self.handle.local_id;
        let mut fut = Box::pin(async move { mux.send_eof(id).await });
        match fut.as_mut().poll(cx) {
            Poll::Ready(_) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mux;
    use crate::wire::ChannelMsg;
    use evelin_core::Direction;
    use evelin_crypto::{Aead, AeadKey};
    use evelin_record::{RecordReceiver, RecordSender};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    async fn paired_muxes() -> (Mux, Mux, tokio::sync::mpsc::Receiver<crate::InboundOpen>) {
        let (a, b) = duplex(64 * 1024);
        let key_c2s = AeadKey::from_bytes([0x42u8; 32]);
        let key_s2c = AeadKey::from_bytes([0x77u8; 32]);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let cs = RecordSender::new(aw, Aead::new(&key_c2s, Direction::ClientToServer));
        let cr = RecordReceiver::new(ar, Aead::new(&key_s2c, Direction::ServerToClient));
        let ss = RecordSender::new(bw, Aead::new(&key_s2c, Direction::ServerToClient));
        let sr = RecordReceiver::new(br, Aead::new(&key_c2s, Direction::ClientToServer));
        let (cm, _ci, _ct) = Mux::spawn(cs, cr);
        let (sm, si, _st) = Mux::spawn(ss, sr);
        (cm, sm, si)
    }

    #[tokio::test]
    async fn channel_stream_roundtrips_payload() {
        let (client_mux, server_mux, mut server_inbound) = paired_muxes().await;

        // Server: accept the channel and echo bytes.
        let server_task = tokio::spawn(async move {
            let open = server_inbound.recv().await.unwrap();
            let handle = server_mux
                .accept_inbound(open.peer_id, vec![])
                .await
                .unwrap();
            drop(open.reply);
            let mut stream = ChannelStream::new(handle, server_mux.clone());
            let mut buf = vec![0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        // Client: open, write a payload, read the echo.
        let handle = client_mux.open("echo", vec![]).await.unwrap();
        let mut stream = ChannelStream::new(handle, client_mux.clone());
        let payload = b"hello-channel-stream-XYZ";
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();

        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload);

        drop(stream);
        server_task.abort();
    }

    #[test]
    fn channel_msg_does_not_leak() {
        // Sanity: the wire module's symbol still resolves.
        let _ = ChannelMsg::Eof { recipient_id: 0 };
    }
}
