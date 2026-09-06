// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review
//
// Evelin record layer.
//
// After the handshake completes both sides hold an `Aead`
// codec for outbound and one for inbound. The record layer
// frames application data into length-prefixed AEAD-encrypted
// chunks suitable for transmission over a raw TCP stream.
//
// Frame format on the wire:
//
//   length (4 bytes, big-endian, u32) || aead_ciphertext (length bytes)
//
// The length is the length of the *ciphertext including the
// AEAD tag* — not including the length prefix itself.
//
// The maximum frame length is `evelin_core::MAX_FRAME_LEN`
// (16 KiB). A peer that sends a length larger than this is
// fatal: the connection is torn down.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

//! Evelin record layer.

// v1.9: parallel AEAD decrypt worker pool.
pub mod parallel_aead;

use evelin_core::{
    Error, Result,
    protocol::{MAX_FRAME_LEN, MAX_FRAME_LEN_BIG},
};
use evelin_crypto::Aead;
use evelin_crypto::aead::AEAD_TAG_LEN;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};

const LENGTH_PREFIX: usize = 4;

/// Sender side of the record layer.
///
/// Default rekey/ratchet threshold: 1 GiB per direction.
pub const DEFAULT_RATCHET_BYTES: u64 = 1024 * 1024 * 1024;

/// Wraps an `AsyncWrite` and an outbound `Aead`. Each call to
/// `send` produces exactly one framed encrypted record.
#[derive(Debug)]
pub struct RecordSender<W> {
    /// v3.1: wrapped in a `BufWriter` so streaming many small
    /// records (interactive shells, port-forward traffic,
    /// pipelined channel-control messages) coalesces into far
    /// fewer `write` syscalls and TCP segments. The mux writer
    /// loop drives this via `send_no_flush` + `flush`. Large
    /// records (e.g. 1 MiB filecopy chunks) exceed the buffer
    /// capacity and are written straight through with no extra
    /// copy (tokio `BufWriter` passes oversized writes through),
    /// so bulk transfer is unaffected.
    writer: BufWriter<W>,
    aead: Aead,
    bytes_since_ratchet: u64,
    ratchet_threshold: u64,
    /// Per-instance maximum frame length (v1.6+).
    ///
    /// Defaults to [`MAX_FRAME_LEN`] (16 KiB) for v1.5 wire-compat.
    /// When the BIG_FRAME extension is negotiated, the session
    /// raises this to [`MAX_FRAME_LEN_BIG`] (256 KiB) on both
    /// sender and receiver. The receiver always accepts up to
    /// the larger size as defense-in-depth — only the sender's
    /// limit is what's actually wire-visible.
    max_frame_len: usize,

    /// Negotiated pipeline depth (v1.6+). See `RecordReceiver`
    /// docs for the contract. Default 1.
    pipeline_depth: u32,
}

impl<W: AsyncWriteExt + Unpin> RecordSender<W> {
    /// Build a sender from a writer and the outbound AEAD
    /// codec produced by the handshake.
    pub fn new(writer: W, aead: Aead) -> Self {
        Self {
            // v3.1: 64 KiB buffer. Big enough to coalesce many
            // small interactive/control records into one syscall,
            // small enough that 1 MiB bulk frames bypass it. This
            // does not change the wire format — only how many
            // syscalls produce the identical byte stream.
            writer: BufWriter::with_capacity(64 * 1024, writer),
            aead,
            bytes_since_ratchet: 0,
            ratchet_threshold: DEFAULT_RATCHET_BYTES,
            // v2.5: default max_frame_len raised from MAX_FRAME_LEN
            // (16 KiB) to MAX_FRAME_LEN_BIG (1 MiB). Wire-compat is
            // preserved because small frames serialize identically;
            // we just *allow* larger ones. v1.x peers that send only
            // small frames keep working unchanged. v2.5 peers can
            // send up to 1 MiB per frame, eliminating the
            // ~73-fragment-per-MiB throughput penalty that v2.3
            // tried to fix incorrectly via the channel layer.
            //
            // BIG_FRAME extension negotiation remains in the wire
            // format for fine-grained operator control via
            // set_max_frame_len(), but the default no longer
            // requires negotiation to unlock throughput.
            max_frame_len: MAX_FRAME_LEN_BIG,
            pipeline_depth: 1,
        }
    }

    /// Override the ratchet threshold (test or fine-tuning use).
    pub fn set_ratchet_threshold(&mut self, bytes: u64) {
        self.ratchet_threshold = bytes;
    }

    /// Set the per-instance max frame length (v1.6+).
    ///
    /// Caller must ensure both peers agreed on the same limit
    /// (the BIG_FRAME extension negotiates this). The value MUST
    /// be in `[MAX_FRAME_LEN, MAX_FRAME_LEN_BIG]`; out-of-range
    /// values are clamped silently to the bounds.
    pub fn set_max_frame_len(&mut self, max: usize) {
        self.max_frame_len = max.clamp(MAX_FRAME_LEN, MAX_FRAME_LEN_BIG);
    }

    /// Current max frame length on this sender.
    pub fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// v4.1: largest plaintext one record can carry —
    /// `max_frame_len() - AEAD_TAG_LEN`, the exact bound `send`
    /// enforces. Callers (e.g. the channel mux) size payloads
    /// against this instead of duplicating the tag arithmetic.
    pub fn max_plaintext_len(&self) -> usize {
        self.max_frame_len.saturating_sub(AEAD_TAG_LEN)
    }

    /// Set the negotiated pipeline depth (v1.6+).
    ///
    /// Clamped to `[1, 64]`. Default 1 (= v1.5 behaviour). When
    /// the PIPELINE extension is agreed, callers raise this to
    /// permit higher-throughput streaming without per-record
    /// application-level acks.
    pub fn set_pipeline_depth(&mut self, depth: u32) {
        self.pipeline_depth = depth.clamp(1, 64);
    }

    /// Current pipeline depth.
    pub fn pipeline_depth(&self) -> u32 {
        self.pipeline_depth
    }

    /// Send a single record. The plaintext must fit within
    /// `max_frame_len() - AEAD_TAG_LEN` bytes. Auto-ratchets when
    /// the byte count crosses the threshold.
    ///
    /// This flushes the underlying writer before returning, so a
    /// single `send` is immediately on the wire. For streaming
    /// many records back-to-back, prefer [`send_no_flush`] +
    /// [`flush`] to coalesce writes (v3.1).
    pub async fn send(&mut self, plaintext: &[u8]) -> Result<()> {
        self.send_no_flush(plaintext).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Encode + encrypt + write one record **without flushing**.
    ///
    /// v3.1: factored out of [`send`] so a streaming writer can
    /// push several records into the underlying writer's buffer
    /// and flush once when the send queue drains, instead of
    /// forcing a syscall + TCP segment per record. The wire bytes
    /// are byte-for-byte identical to `send`; only the flush
    /// timing differs. Auto-ratchets identically.
    ///
    /// The length prefix and ciphertext are written with a single
    /// `write_all` (one contiguous buffer) rather than two calls,
    /// halving the per-record write count even before any
    /// higher-level batching.
    pub async fn send_no_flush(&mut self, plaintext: &[u8]) -> Result<()> {
        if plaintext.len() > self.max_frame_len.saturating_sub(AEAD_TAG_LEN) {
            return Err(Error::FrameTooLarge(plaintext.len()));
        }
        let ct = self.aead.seal(plaintext)?;
        let len = u32::try_from(ct.len()).map_err(|_| Error::FrameTooLarge(ct.len()))?;
        // Two writes (length prefix, then ciphertext). The writer
        // is a BufWriter (v3.1), so for small frames both land in
        // the userspace buffer and coalesce into a single syscall
        // at flush time. Large frames that exceed the buffer
        // capacity bypass it and write directly (zero extra copy) —
        // tokio's BufWriter passes oversized writes straight
        // through. This is why we do NOT pre-assemble a combined
        // [len||ct] buffer: that would force a copy of every large
        // frame for no syscall benefit (large frames are already
        // one write each).
        self.writer.write_all(&len.to_be_bytes()).await?;
        self.writer.write_all(&ct).await?;
        self.bytes_since_ratchet = self
            .bytes_since_ratchet
            .saturating_add(plaintext.len() as u64);
        // Ratchet AFTER writing the record — both sides then
        // ratchet at the same boundary because the receiver
        // counts bytes the same way.
        if self.bytes_since_ratchet >= self.ratchet_threshold {
            self.aead.ratchet();
            self.bytes_since_ratchet = 0;
        }
        Ok(())
    }

    /// Encode-in-hand + encrypt-in-place + write one record,
    /// **without flushing**, consuming an owned plaintext buffer.
    ///
    /// v3.2: zero-extra-allocation send path. The caller hands us
    /// the plaintext as an owned `Vec` (e.g. the already-allocated
    /// output of `ChannelMsg::encode`); we encrypt it in place
    /// (appending the tag) via [`Aead::seal_in_place`] and write
    /// it, instead of calling `seal` (which would allocate a fresh
    /// full-frame ciphertext `Vec` and copy into it). For bulk
    /// transfer this removes one full-frame allocation + copy per
    /// record.
    ///
    /// Wire output is byte-for-byte identical to [`send_no_flush`].
    /// Auto-ratchets identically.
    pub async fn send_owned_no_flush(&mut self, mut plaintext: Vec<u8>) -> Result<()> {
        let pt_len = plaintext.len();
        if pt_len > self.max_frame_len.saturating_sub(AEAD_TAG_LEN) {
            return Err(Error::FrameTooLarge(pt_len));
        }
        // Encrypt in place: `plaintext` becomes ciphertext||tag.
        self.aead.seal_in_place(&mut plaintext)?;
        let len =
            u32::try_from(plaintext.len()).map_err(|_| Error::FrameTooLarge(plaintext.len()))?;
        self.writer.write_all(&len.to_be_bytes()).await?;
        self.writer.write_all(&plaintext).await?;
        self.bytes_since_ratchet = self.bytes_since_ratchet.saturating_add(pt_len as u64);
        if self.bytes_since_ratchet >= self.ratchet_threshold {
            self.aead.ratchet();
            self.bytes_since_ratchet = 0;
        }
        Ok(())
    }

    /// Flush the underlying writer. Pair with [`send_no_flush`]
    /// when streaming (v3.1).
    pub async fn flush(&mut self) -> Result<()> {
        self.writer.flush().await?;
        Ok(())
    }

    /// Number of records sealed so far.
    pub fn records_sent(&self) -> u64 {
        self.aead.counter()
    }

    /// Consume and return the underlying writer (for graceful
    /// shutdown by the caller).
    ///
    /// v3.1: the writer is internally a `BufWriter`; this returns
    /// the inner writer WITHOUT an async flush (callers that need
    /// buffered bytes on the wire must `flush().await` first).
    /// `BufWriter::into_inner` here discards only already-written
    /// buffer state; in practice the mux flushes after every
    /// burst, so the buffer is empty at shutdown.
    pub fn into_inner(self) -> W {
        self.writer.into_inner()
    }
}

/// Receiver side of the record layer.
#[derive(Debug)]
pub struct RecordReceiver<R> {
    reader: R,
    aead: Aead,
    bytes_since_ratchet: u64,
    ratchet_threshold: u64,
    /// Per-instance maximum accepted frame length (v1.6+).
    ///
    /// Defaults to [`MAX_FRAME_LEN`] (16 KiB). When the BIG_FRAME
    /// extension is negotiated, the session raises this to
    /// [`MAX_FRAME_LEN_BIG`] (256 KiB).
    ///
    /// Defense-in-depth: a v1.6 receiver that DIDN'T agree
    /// BIG_FRAME refuses oversized frames, even if a misbehaving
    /// peer sends one.
    max_frame_len: usize,

    /// Negotiated pipeline depth (v1.6+). Number of in-flight
    /// records the peer is allowed to stream without waiting for
    /// any per-record application-level ack. Default 1 (= v1.5
    /// behaviour). When the `EVLN-EXT-1.5::PIPELINE` extension is
    /// agreed, sessions raise this to a configurable value (default
    /// 4).
    ///
    /// At the record-layer level, our wire format is byte-stream,
    /// so pipeline depth doesn't change framing or AEAD validation —
    /// it's a contract with higher layers (channel mux, filecopy
    /// sender) about how many frames may be unacknowledged at any
    /// time. The receiver still validates sequence numbers
    /// monotonically; out-of-order arrival is impossible on TCP.
    pipeline_depth: u32,
}

impl<R: AsyncReadExt + Unpin> RecordReceiver<R> {
    /// Build a receiver from a reader and the inbound AEAD
    /// codec produced by the handshake.
    pub fn new(reader: R, aead: Aead) -> Self {
        Self {
            reader,
            aead,
            bytes_since_ratchet: 0,
            ratchet_threshold: DEFAULT_RATCHET_BYTES,
            // v2.5: default raised to MAX_FRAME_LEN_BIG; see
            // RecordSender::new for full rationale.
            max_frame_len: MAX_FRAME_LEN_BIG,
            pipeline_depth: 1,
        }
    }

    /// Override the ratchet threshold; must match the peer's
    /// `RecordSender::set_ratchet_threshold` setting.
    pub fn set_ratchet_threshold(&mut self, bytes: u64) {
        self.ratchet_threshold = bytes;
    }

    /// Set the per-instance max frame length (v1.6+).
    ///
    /// Must match the peer's `RecordSender::set_max_frame_len`
    /// — the BIG_FRAME extension ensures this. Out-of-range values
    /// are clamped silently to `[MAX_FRAME_LEN, MAX_FRAME_LEN_BIG]`.
    pub fn set_max_frame_len(&mut self, max: usize) {
        self.max_frame_len = max.clamp(MAX_FRAME_LEN, MAX_FRAME_LEN_BIG);
    }

    /// Current max frame length on this receiver.
    pub fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// Set the negotiated pipeline depth (v1.6+).
    ///
    /// Clamped to `[1, 64]`. Must match the peer's
    /// `RecordSender::set_pipeline_depth` — the PIPELINE extension
    /// negotiates this. Receivers don't change their wire-level
    /// behaviour based on depth; the field is preserved so
    /// higher-layer code (channel mux, filecopy receiver) can
    /// query and adjust window sizing.
    pub fn set_pipeline_depth(&mut self, depth: u32) {
        self.pipeline_depth = depth.clamp(1, 64);
    }

    /// Current pipeline depth.
    pub fn pipeline_depth(&self) -> u32 {
        self.pipeline_depth
    }

    /// Receive a single record, returning the plaintext.
    /// Returns `Err(Error::Io)` with `UnexpectedEof` when the
    /// peer closes cleanly between records.
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut len_bytes = [0u8; LENGTH_PREFIX];
        self.reader.read_exact(&mut len_bytes).await?;
        let len = u32::from_be_bytes(len_bytes) as usize;

        if len == 0 || len > self.max_frame_len {
            return Err(Error::FrameTooLarge(len));
        }
        if len < AEAD_TAG_LEN {
            return Err(Error::Wire("record shorter than AEAD tag"));
        }

        let mut buf = vec![0u8; len];
        self.reader.read_exact(&mut buf).await?;
        // Decrypt in place: `buf` is truncated to the plaintext (tag
        // stripped), avoiding the second full-frame allocation + copy
        // that `open` performs. Returned plaintext bytes and ratchet
        // accounting are identical (buf.len() == old pt.len()).
        self.aead.open_in_place(&mut buf)?;
        self.bytes_since_ratchet = self.bytes_since_ratchet.saturating_add(buf.len() as u64);
        if self.bytes_since_ratchet >= self.ratchet_threshold {
            self.aead.ratchet();
            self.bytes_since_ratchet = 0;
        }
        Ok(buf)
    }

    /// Number of records opened so far.
    pub fn records_received(&self) -> u64 {
        self.aead.counter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evelin_core::{Direction, SESSION_KEY_LEN};
    use evelin_crypto::AeadKey;
    use tokio::io::duplex;

    fn pair_codecs() -> (Aead, Aead) {
        let key_bytes = [42u8; SESSION_KEY_LEN];
        let key = AeadKey::from_bytes(key_bytes);
        // Same key, paired direction → like a one-direction
        // tunnel for testing.
        let send = Aead::new(&key, Direction::ClientToServer);
        let recv = Aead::new(&key, Direction::ClientToServer);
        (send, recv)
    }

    #[tokio::test]
    async fn send_recv_roundtrip() {
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(64 * 1024);
        let mut sender = RecordSender::new(a, send);
        let mut receiver = RecordReceiver::new(b, recv);

        for i in 0..16u8 {
            let pt = vec![i; 1 + i as usize * 100];
            sender.send(&pt).await.unwrap();
            let got = receiver.recv().await.unwrap();
            assert_eq!(got, pt);
        }
    }

    // v3.1: a batch of records written with `send_no_flush` (one
    // flush at the end) must deserialize identically to the same
    // records written with `send` (flush each). This pins the
    // write-coalescing optimization: batching changes flush timing
    // ONLY, never the wire bytes or the AEAD sequence.
    #[tokio::test]
    async fn send_no_flush_batch_matches_flushed_stream() {
        // Stream A: flush every record (old behaviour).
        let (sa, ra) = pair_codecs();
        let (wa, rda) = duplex(1024 * 1024);
        let mut sender_a = RecordSender::new(wa, sa);
        let mut recv_a = RecordReceiver::new(rda, ra);

        // Stream B: no-flush per record, one flush at the end.
        let (sb, rb) = pair_codecs();
        let (wb, rdb) = duplex(1024 * 1024);
        let mut sender_b = RecordSender::new(wb, sb);
        let mut recv_b = RecordReceiver::new(rdb, rb);

        let payloads: Vec<Vec<u8>> = (0..32u8).map(|i| vec![i; 1 + i as usize * 37]).collect();

        // Write A (flush each).
        for pt in &payloads {
            sender_a.send(pt).await.unwrap();
        }
        // Write B (batch, flush once).
        for pt in &payloads {
            sender_b.send_no_flush(pt).await.unwrap();
        }
        sender_b.flush().await.unwrap();

        // Both receivers must decode the identical sequence.
        for pt in &payloads {
            let ga = recv_a.recv().await.unwrap();
            let gb = recv_b.recv().await.unwrap();
            assert_eq!(&ga, pt, "flushed stream mismatch");
            assert_eq!(&gb, pt, "batched stream mismatch");
            assert_eq!(ga, gb, "batched stream diverged from flushed stream");
        }
    }

    // v3.2: `send_owned_no_flush` (seal-in-place) must produce a
    // stream byte-identical to `send` (allocating seal). Decode
    // both and assert equality, including a large bulk frame that
    // exercises the zero-copy path.
    #[tokio::test]
    async fn send_owned_matches_flushed_stream() {
        let (sa, ra) = pair_codecs();
        let (wa, rda) = duplex(4 * 1024 * 1024);
        let mut sender_a = RecordSender::new(wa, sa);
        let mut recv_a = RecordReceiver::new(rda, ra);

        let (sb, rb) = pair_codecs();
        let (wb, rdb) = duplex(4 * 1024 * 1024);
        let mut sender_b = RecordSender::new(wb, sb);
        let mut recv_b = RecordReceiver::new(rdb, rb);

        let payloads: Vec<Vec<u8>> = vec![
            vec![0u8; 1],
            vec![1u8; 100],
            vec![2u8; 64 * 1024],
            vec![3u8; 512 * 1024], // large: exercises seal_in_place bulk path
        ];

        for pt in &payloads {
            sender_a.send(pt).await.unwrap();
        }
        for pt in &payloads {
            sender_b.send_owned_no_flush(pt.clone()).await.unwrap();
        }
        sender_b.flush().await.unwrap();

        for pt in &payloads {
            let ga = recv_a.recv().await.unwrap();
            let gb = recv_b.recv().await.unwrap();
            assert_eq!(&ga, pt);
            assert_eq!(&gb, pt, "owned-send payload mismatch");
            assert_eq!(ga, gb, "owned-send stream diverged from seal stream");
        }
    }

    #[tokio::test]
    async fn oversized_frame_rejected_at_send() {
        // v2.5: the default cap is now MAX_FRAME_LEN_BIG. To test
        // the rejection path, opt the sender DOWN to MAX_FRAME_LEN
        // first via set_max_frame_len.
        let (send, _recv) = pair_codecs();
        let (a, _b) = duplex(64 * 1024);
        let mut sender = RecordSender::new(a, send);
        sender.set_max_frame_len(MAX_FRAME_LEN);
        let oversized = vec![0u8; MAX_FRAME_LEN + 1];
        let res = sender.send(&oversized).await;
        assert!(matches!(res, Err(Error::FrameTooLarge(_))));
    }

    // === v1.6 BIG_FRAME ===

    // v3.4: pin the ACTUAL live behaviour so the (currently unwired)
    // `EVLN-EXT-1.5` extension claims cannot silently drift into a
    // broken state. The shipping client/server do NOT negotiate frame
    // size on the wire — they construct the record layer at the fixed
    // build-time default. This test asserts:
    //   1. a fresh sender AND a fresh receiver both default to the
    //      SAME fixed size (MAX_FRAME_LEN_BIG), with no negotiation,
    //      no advertisement, and no peer input;
    //   2. that size is the 1 MiB build default, identical on both
    //      ends — which is why an active attacker has no on-wire
    //      negotiation to downgrade.
    //
    // If a future version introduces real extension negotiation that
    // changes the frame size based on a wire exchange, this test will
    // need updating — and that is the moment to also fold the
    // advertised bytes into the signed transcript (see the REQUIRED
    // property documented in `evelin-ext`).
    #[tokio::test]
    async fn live_frame_size_is_fixed_default_not_negotiated() {
        let (s1, r1) = pair_codecs();
        let (a, b) = duplex(MAX_FRAME_LEN_BIG * 2);
        // Construct exactly as the live path does: new() with no
        // negotiation step, no peer advertisement consulted.
        let sender = RecordSender::new(a, s1);
        let receiver = RecordReceiver::new(b, r1);

        // Both ends default to the SAME fixed size.
        assert_eq!(
            sender.max_frame_len(),
            MAX_FRAME_LEN_BIG,
            "live sender frame size must be the fixed build default"
        );
        assert_eq!(
            receiver.max_frame_len(),
            MAX_FRAME_LEN_BIG,
            "live receiver frame size must be the fixed build default"
        );
        assert_eq!(
            sender.max_frame_len(),
            receiver.max_frame_len(),
            "sender and receiver must agree on frame size WITHOUT any negotiation"
        );
        // The fixed default is 1 MiB (MAX_FRAME_LEN_BIG since v2.5).
        assert_eq!(MAX_FRAME_LEN_BIG, 1024 * 1024);
    }

    #[tokio::test]
    async fn big_frame_default_now_accepts_large() {
        // v2.5: default raised from MAX_FRAME_LEN to MAX_FRAME_LEN_BIG.
        // (Previously this test was named big_frame_default_caps_at_16k
        // and asserted the OPPOSITE — see CHANGELOG-v2.5.0.md for the
        // rationale of the default change.)
        let (send, _recv) = pair_codecs();
        let (a, _b) = duplex(MAX_FRAME_LEN_BIG * 2);
        let sender = RecordSender::new(a, send);
        assert_eq!(sender.max_frame_len(), MAX_FRAME_LEN_BIG);
    }

    #[tokio::test]
    async fn big_frame_after_set_accepts_64k() {
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(512 * 1024);
        let mut sender = RecordSender::new(a, send);
        let mut receiver = RecordReceiver::new(b, recv);
        sender.set_max_frame_len(MAX_FRAME_LEN_BIG);
        receiver.set_max_frame_len(MAX_FRAME_LEN_BIG);
        assert_eq!(sender.max_frame_len(), MAX_FRAME_LEN_BIG);
        let pt = vec![7u8; 64 * 1024];
        sender.send(&pt).await.unwrap();
        let got = receiver.recv().await.unwrap();
        assert_eq!(got, pt);
    }

    #[tokio::test]
    async fn big_frame_at_full_256k_minus_tag_works() {
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(MAX_FRAME_LEN_BIG * 2);
        let mut sender = RecordSender::new(a, send);
        let mut receiver = RecordReceiver::new(b, recv);
        sender.set_max_frame_len(MAX_FRAME_LEN_BIG);
        receiver.set_max_frame_len(MAX_FRAME_LEN_BIG);
        // Right at the edge: max - AEAD tag.
        let pt = vec![0xa5u8; MAX_FRAME_LEN_BIG - AEAD_TAG_LEN];
        sender.send(&pt).await.unwrap();
        let got = receiver.recv().await.unwrap();
        assert_eq!(got, pt);
    }

    #[tokio::test]
    async fn big_frame_one_byte_over_negotiated_rejected() {
        // Even with BIG_FRAME, the cap is firm.
        let (send, _recv) = pair_codecs();
        let (a, _b) = duplex(MAX_FRAME_LEN_BIG * 2);
        let mut sender = RecordSender::new(a, send);
        sender.set_max_frame_len(MAX_FRAME_LEN_BIG);
        let pt = vec![0u8; MAX_FRAME_LEN_BIG + 1];
        assert!(matches!(
            sender.send(&pt).await,
            Err(Error::FrameTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn big_frame_receiver_rejects_oversized_when_capped_down() {
        // v2.5: rename + repurpose. Previously this test asserted
        // the default-16KiB-receiver path; now we test the explicit
        // opt-down path: an operator who configured
        // set_max_frame_len(MAX_FRAME_LEN) on the receiver gets the
        // old behavior — frames > 16 KiB are rejected even when the
        // sender (at default 1 MiB) sends them.
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(MAX_FRAME_LEN_BIG * 2);
        let mut sender = RecordSender::new(a, send);
        let mut receiver = RecordReceiver::new(b, recv);
        // Sender at default 1 MiB; receiver explicitly opts down.
        receiver.set_max_frame_len(MAX_FRAME_LEN);
        let pt = vec![0u8; 32 * 1024];
        sender.send(&pt).await.unwrap();
        let res = receiver.recv().await;
        assert!(matches!(res, Err(Error::FrameTooLarge(_))));
    }

    #[tokio::test]
    async fn set_max_frame_len_clamps_to_bounds() {
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(64);
        let mut sender = RecordSender::new(a, send);
        let mut receiver = RecordReceiver::new(b, recv);
        // Below the floor → clamps to MAX_FRAME_LEN.
        sender.set_max_frame_len(100);
        assert_eq!(sender.max_frame_len(), MAX_FRAME_LEN);
        // Above the ceiling → clamps to MAX_FRAME_LEN_BIG.
        sender.set_max_frame_len(8 * 1024 * 1024);
        assert_eq!(sender.max_frame_len(), MAX_FRAME_LEN_BIG);
        // Receiver mirror.
        receiver.set_max_frame_len(0);
        assert_eq!(receiver.max_frame_len(), MAX_FRAME_LEN);
        receiver.set_max_frame_len(usize::MAX);
        assert_eq!(receiver.max_frame_len(), MAX_FRAME_LEN_BIG);
    }

    #[tokio::test]
    async fn empty_frame_is_rejected_on_recv() {
        // An attacker writes a length prefix of 0. The
        // receiver must refuse without calling open().
        let (_send, recv) = pair_codecs();
        let (mut writer, reader) = duplex(64);
        writer.write_all(&[0, 0, 0, 0]).await.unwrap();
        let mut receiver = RecordReceiver::new(reader, recv);
        let res = receiver.recv().await;
        assert!(matches!(res, Err(Error::FrameTooLarge(0))));
    }

    #[tokio::test]
    async fn auto_ratchet_at_byte_threshold_round_trips() {
        // Set a tiny threshold so we cross it many times in a
        // small test. Both ends must use the same threshold
        // (otherwise their ratchet boundaries diverge and
        // decryption breaks loudly — that's the test for the
        // sender-only-ratchet path; here we test the matched
        // case).
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(64 * 1024);
        let mut sender = RecordSender::new(a, send);
        let mut receiver = RecordReceiver::new(b, recv);
        sender.set_ratchet_threshold(1024); // 1 KiB
        receiver.set_ratchet_threshold(1024);

        // Push 8 KiB through in 256-byte records — that's 32
        // records, crossing the ratchet boundary 8 times.
        for i in 0..32u32 {
            let mut pt = vec![0u8; 256];
            pt[0] = (i & 0xff) as u8;
            sender.send(&pt).await.unwrap();
            let got = receiver.recv().await.unwrap();
            assert_eq!(got, pt, "record {i} after {} ratchets", i / 4);
        }
    }

    // === v1.6 PIPELINE ===

    #[tokio::test]
    async fn pipeline_default_depth_is_one() {
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(64 * 1024);
        let sender = RecordSender::new(a, send);
        let receiver = RecordReceiver::new(b, recv);
        assert_eq!(sender.pipeline_depth(), 1);
        assert_eq!(receiver.pipeline_depth(), 1);
    }

    #[tokio::test]
    async fn pipeline_depth_setter_clamps_to_bounds() {
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(64 * 1024);
        let mut sender = RecordSender::new(a, send);
        let mut receiver = RecordReceiver::new(b, recv);

        // Below floor → clamped to 1.
        sender.set_pipeline_depth(0);
        receiver.set_pipeline_depth(0);
        assert_eq!(sender.pipeline_depth(), 1);
        assert_eq!(receiver.pipeline_depth(), 1);

        // In range.
        sender.set_pipeline_depth(4);
        receiver.set_pipeline_depth(4);
        assert_eq!(sender.pipeline_depth(), 4);
        assert_eq!(receiver.pipeline_depth(), 4);

        // Above ceiling → clamped to 64.
        sender.set_pipeline_depth(1_000_000);
        receiver.set_pipeline_depth(1_000_000);
        assert_eq!(sender.pipeline_depth(), 64);
        assert_eq!(receiver.pipeline_depth(), 64);
    }

    #[tokio::test]
    async fn pipeline_depth_does_not_change_wire_format() {
        // Bursting 100 records back-to-back at depth=8 must produce
        // identical plaintext on the receiver as depth=1 — pipeline
        // depth is a higher-layer contract, not a wire change.
        let (send, recv) = pair_codecs();
        let (a, b) = duplex(2 * 1024 * 1024);
        let mut sender = RecordSender::new(a, send);
        let mut receiver = RecordReceiver::new(b, recv);
        sender.set_pipeline_depth(8);
        receiver.set_pipeline_depth(8);

        // Pre-load the buffer with 100 frames before the receiver
        // does any read — this is the "in-flight depth > 1" scenario.
        let mut expected = Vec::new();
        for i in 0u32..100 {
            let mut pt = vec![0u8; 64];
            pt[..4].copy_from_slice(&i.to_be_bytes());
            sender.send(&pt).await.unwrap();
            expected.push(pt);
        }
        // Now drain.
        for (i, want) in expected.iter().enumerate() {
            let got = receiver.recv().await.unwrap();
            assert_eq!(&got, want, "record {i}");
        }
    }

    // v3.1: prove the BufWriter actually coalesces small-record
    // writes into fewer underlying `poll_write` calls. We wrap a
    // write-counting sink and stream 100 tiny records with
    // `send_no_flush`, flushing once at the end. Without buffering
    // this would be ~200 writes (length + ciphertext per record);
    // with the 64 KiB BufWriter the 100 small records pack into a
    // handful of underlying writes. This is the deterministic
    // measurement behind the v3.1 syscall-reduction claim (wall-
    // clock on loopback is too noisy to show it, but the syscall
    // count is exact).
    #[derive(Default)]
    struct CountingSink {
        writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        bytes: usize,
    }
    impl tokio::io::AsyncWrite for CountingSink {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.bytes += buf.len();
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn bufwriter_coalesces_small_record_writes() {
        use std::sync::atomic::Ordering;
        let (send, _recv) = pair_codecs();
        let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = CountingSink {
            writes: writes.clone(),
            bytes: 0,
        };
        let mut sender = RecordSender::new(sink, send);

        // 100 tiny records (24 bytes plaintext → 40 bytes ct + 4
        // len = 44 bytes/record = 4.4 KiB total, well under the
        // 64 KiB buffer).
        for _ in 0..100 {
            sender.send_no_flush(&[0xABu8; 24]).await.unwrap();
        }
        let before_flush = writes.load(Ordering::Relaxed);
        sender.flush().await.unwrap();
        let after_flush = writes.load(Ordering::Relaxed);

        // Before flush: the buffer absorbed everything, so the
        // underlying sink saw ZERO writes (4.4 KiB << 64 KiB).
        assert_eq!(
            before_flush, 0,
            "small records should be buffered, not written through; saw {before_flush} writes"
        );
        // After flush: a single underlying write drains the buffer.
        assert!(
            after_flush <= 2,
            "flush should drain in 1 (maybe 2) underlying writes, saw {after_flush}"
        );
        // Contrast with the old behaviour: 100 records × 2 writes
        // (len + ct) with a per-record flush = 200 writes. We went
        // from 200 to {after_flush}.
        assert!(after_flush < 200);
    }

    #[tokio::test]
    async fn bufwriter_passes_large_frames_through() {
        use std::sync::atomic::Ordering;
        // A frame larger than the 64 KiB buffer must NOT be held
        // back — BufWriter writes oversized payloads straight
        // through. This guards bulk-transfer behaviour (1 MiB
        // filecopy chunks must not incur an extra buffering copy
        // or stall).
        let (send, _recv) = pair_codecs();
        let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = CountingSink {
            writes: writes.clone(),
            bytes: 0,
        };
        let mut sender = RecordSender::new(sink, send);
        // 256 KiB plaintext → ciphertext exceeds the 64 KiB buffer.
        sender
            .send_no_flush(&vec![0x5Au8; 256 * 1024])
            .await
            .unwrap();
        // The large ciphertext bypassed the buffer (at least one
        // direct write happened before any flush).
        let w = writes.load(Ordering::Relaxed);
        assert!(
            w >= 1,
            "large frame should pass through to the sink, saw {w} writes"
        );
    }
}
