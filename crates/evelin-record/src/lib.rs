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

use evelin_core::{Error, Result, protocol::{MAX_FRAME_LEN, MAX_FRAME_LEN_BIG}};
use evelin_crypto::Aead;
use evelin_crypto::aead::AEAD_TAG_LEN;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LENGTH_PREFIX: usize = 4;

/// Sender side of the record layer.
///
/// Default rekey/ratchet threshold: 1 GiB per direction.
pub const DEFAULT_RATCHET_BYTES: u64 = 1024 * 1024 * 1024;

/// Wraps an `AsyncWrite` and an outbound `Aead`. Each call to
/// `send` produces exactly one framed encrypted record.
#[derive(Debug)]
pub struct RecordSender<W> {
    writer: W,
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
            writer,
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
    pub async fn send(&mut self, plaintext: &[u8]) -> Result<()> {
        if plaintext.len() > self.max_frame_len.saturating_sub(AEAD_TAG_LEN) {
            return Err(Error::FrameTooLarge(plaintext.len()));
        }
        let ct = self.aead.seal(plaintext)?;
        let len = u32::try_from(ct.len()).map_err(|_| Error::FrameTooLarge(ct.len()))?;
        self.writer.write_all(&len.to_be_bytes()).await?;
        self.writer.write_all(&ct).await?;
        self.writer.flush().await?;
        self.bytes_since_ratchet =
            self.bytes_since_ratchet.saturating_add(plaintext.len() as u64);
        // Ratchet AFTER sending the record — both sides then
        // ratchet at the same boundary because the receiver
        // counts bytes the same way.
        if self.bytes_since_ratchet >= self.ratchet_threshold {
            self.aead.ratchet();
            self.bytes_since_ratchet = 0;
        }
        Ok(())
    }

    /// Number of records sealed so far.
    pub fn records_sent(&self) -> u64 {
        self.aead.counter()
    }

    /// Consume and return the underlying writer (for graceful
    /// shutdown by the caller).
    pub fn into_inner(self) -> W {
        self.writer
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
        let pt = self.aead.open(&buf)?;
        self.bytes_since_ratchet =
            self.bytes_since_ratchet.saturating_add(pt.len() as u64);
        if self.bytes_since_ratchet >= self.ratchet_threshold {
            self.aead.ratchet();
            self.bytes_since_ratchet = 0;
        }
        Ok(pt)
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
        assert!(matches!(sender.send(&pt).await, Err(Error::FrameTooLarge(_))));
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
}
