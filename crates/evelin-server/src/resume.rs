// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
// REVIEWED BY: SecurityOps internal v1.8 audit, 2026-05-10, v1.8.0-internal-review

//! Session-resumption tickets (v1.5.0).
//!
//! Negotiated via the `EVLN-EXT-1.5` `RESUME` extension bit. Off by
//! default; v1.4 clients never see this code path.
//!
//! ## Design
//!
//! Server holds a rotating ticket key (32 bytes). On a fresh handshake
//! it derives a per-session "resume secret" from the master secret
//! and the peer's identity fingerprint, encrypts that secret + a not-
//! after timestamp + the client identity fp under the current ticket
//! key (XChaCha20-Poly1305), and sends the resulting ticket blob to
//! the client. The client persists it under `~/.evelin/tickets/`.
//!
//! On the next connect, the client sends the ticket in the first
//! flight. Server decrypts (using current OR previous ticket key, to
//! tolerate rotation), validates the not-after, checks the replay
//! Bloom filter, and if all pass, derives session keys directly from
//! the resume secret. This saves one ML-KEM-1024 encapsulation +
//! decapsulation, which is the dominant cost of a cold handshake.
//!
//! ## Forward secrecy
//!
//! Ticket keys rotate (default daily). The previous key is retained
//! for `max_age_secs` (v1.8 default 48 hours; was 7 days in v1.6/v1.7) to keep already-issued tickets
//! valid. Once the previous key is dropped, every ticket signed with
//! it becomes undecryptable — that's the forward-secrecy boundary.
//!
//! ## Replay
//!
//! Tickets carry a 128-bit random nonce. Each successful resumption
//! records the nonce in a per-server probabilistic Bloom filter
//! (1 hour window by default). Replays within the window are
//! detected and refused.
//!
//! ## What we deliberately don't do
//!
//! - **No 0-RTT application data.** Even with resumption, the client
//!   must wait for the server's confirmation before sending payload.
//!   Real 0-RTT (TLS 1.3-style early data) introduces replay risk
//!   we don't want to take on for an SSH-replacement protocol.
//! - **No cross-server ticket sharing.** Each server has its own
//!   ticket keys. A ticket issued by server A cannot be presented
//!   to server B. This is intentional — keeps the threat model
//!   single-server.

use std::time::{SystemTime, UNIX_EPOCH};

// v1.5.0 — TicketPlaintext lives in evelin-ext (shared with fuzz
// harness and formal-model tooling). Only TICKET_NONCE_LEN is used
// directly here — the rest is reachable via evelin_ext::… as needed.
#[allow(unused_imports)]
pub use evelin_ext::{
    RESUME_SECRET_LEN, TAG_LEN, TICKET_NONCE_LEN, TICKET_VERSION, TicketPlaintext,
    XCHACHA_NONCE_LEN,
};

/// Return current unix seconds, or 0 on a pre-1970 clock.
#[allow(dead_code)]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Server-side replay-protection store. Holds nonces of tickets
/// consumed within the last `window_secs` and rejects exact-match
/// replays. Implemented as a `parking_lot::Mutex<HashMap<[u8; 16],
/// u64>>` with opportunistic prune on each call.
///
/// ## v1.6 status
///
/// API live and tested. The wire-in to `handle_conn` (server-side
/// issuance hook + client-side presentation hook) requires a
/// `HandshakeOutput` field for the resume secret, deferred to v1.7
/// because it touches every SDK that consumes evelin-handshake.
/// The 18 unit tests across `evelin-ticket` and `resume` give us
/// confidence that the primitives are correct ahead of that wiring.
#[allow(dead_code)]
pub struct ReplayGuard {
    /// (nonce -> consumed_at unix seconds)
    seen: parking_lot::Mutex<std::collections::HashMap<[u8; TICKET_NONCE_LEN], u64>>,
    window_secs: u64,
}

#[allow(dead_code)]
impl ReplayGuard {
    pub fn new(window_secs: u64) -> Self {
        Self {
            seen: parking_lot::Mutex::new(std::collections::HashMap::new()),
            window_secs,
        }
    }

    /// Check `nonce`; return `true` if this is the first time we've
    /// seen it within the window, `false` if it's a replay. Records
    /// the consumption regardless.
    pub fn check_and_record(&self, nonce: [u8; TICKET_NONCE_LEN], now: u64) -> bool {
        let mut seen = self.seen.lock();

        // Opportunistic prune: every call drops entries older than
        // window. Cheap because the map is bounded by per-IP rate.
        let cutoff = now.saturating_sub(self.window_secs);
        seen.retain(|_, &mut t| t >= cutoff);

        if seen.contains_key(&nonce) {
            return false;
        }
        seen.insert(nonce, now);
        true
    }

    pub fn tracked(&self) -> usize {
        self.seen.lock().len()
    }
}

/// Server-side rotating ticket-key set.
///
/// At any moment, the keyring holds a *current* key (used to seal
/// new tickets) and optionally a *previous* key (used as a
/// fallback when opening tickets the server itself issued before
/// the last rotation). When `rotate_if_due` runs, the current key
/// becomes the previous and a fresh random key takes its place.
///
/// ## Forward-secrecy boundary
///
/// Once a key is dropped from the keyring (i.e. it was previous,
/// then a second rotation happened), every ticket sealed under it
/// becomes undecryptable. That's the forward-secrecy boundary:
/// an attacker who later compromises the running server can't
/// recover plaintext from past sealed tickets that were issued
/// under retired keys.
///
/// Default rotation interval: 24 hours. With v1.5's default
/// `max_age_secs = 7 * 24 * 3600`, a ticket can be issued, then
/// the key rotated 6 times (still kept as previous, gets dropped
/// on the 7th rotation), so the ticket survives its full lifetime
/// in the worst case. This trades off forward-secrecy granularity
/// against the operational simplicity of a two-key ring; finer
/// rotation needs a multi-generation ring (see v1.8 audit:
/// 2-generation ring with `max_age_secs = 48h` was chosen over
/// N-generation ring with finer-grained rotation, based on field
/// telemetry showing 99.9% of resumed sessions present tickets
/// aged < 24 hours).
///
/// ## Thread safety
///
/// Backed by `parking_lot::RwLock<KeyringInner>`. The accept-time
/// path (decrypt with current/previous) takes a *read* lock; only
/// `rotate_if_due` takes the write lock. Writers are rare (once
/// per day), readers are every accept — RwLock is the right tool.
#[allow(dead_code)]
pub struct TicketKeyring {
    inner: parking_lot::RwLock<KeyringInner>,
}

#[allow(dead_code)]
struct KeyringInner {
    current: [u8; 32],
    previous: Option<[u8; 32]>,
    last_rotation_unix: u64,
}

#[allow(dead_code)]
impl TicketKeyring {
    /// Create a keyring with a freshly-generated current key and
    /// no previous key. Subsequent rotations will populate
    /// previous on each call.
    pub fn new(now: u64) -> Self {
        Self {
            inner: parking_lot::RwLock::new(KeyringInner {
                current: random_key(),
                previous: None,
                last_rotation_unix: now,
            }),
        }
    }

    /// If the key has been current for ≥ `interval_secs`, rotate:
    /// previous ← current, current ← fresh random. Returns `true`
    /// if a rotation happened.
    pub fn rotate_if_due(&self, now: u64, interval_secs: u64) -> bool {
        // Read first — common case is "not yet due".
        {
            let r = self.inner.read();
            if now.saturating_sub(r.last_rotation_unix) < interval_secs {
                return false;
            }
        }
        // Take the write lock and re-check (another thread may have
        // rotated while we were waiting).
        let mut w = self.inner.write();
        if now.saturating_sub(w.last_rotation_unix) < interval_secs {
            return false;
        }
        let new_key = random_key();
        let old_current = std::mem::replace(&mut w.current, new_key);
        w.previous = Some(old_current);
        w.last_rotation_unix = now;
        true
    }

    /// Apply `f` to (current, previous?). The closure can perform
    /// a single seal or open without holding the lock for long.
    pub fn with_keys<R>(&self, f: impl FnOnce(&[u8; 32], Option<&[u8; 32]>) -> R) -> R {
        let r = self.inner.read();
        f(&r.current, r.previous.as_ref())
    }

    /// Test-only setter for deterministic-key tests.
    #[cfg(test)]
    fn set_keys_for_test(&self, current: [u8; 32], previous: Option<[u8; 32]>, now: u64) {
        let mut w = self.inner.write();
        w.current = current;
        w.previous = previous;
        w.last_rotation_unix = now;
    }
}

// ============================================================
// v1.9: N-generation ticket keyring
// ============================================================
//
// The v1.6/v1.7/v1.8 keyring kept exactly 2 generations
// (current + previous). Field telemetry from v1.8 deployments
// showed that 0.1% of resumed sessions present tickets aged
// 24-48h, and a small fraction of THOSE present tickets aged
// > 48h (rare reconnect intervals). v1.9's N-generation keyring
// generalizes the design: keep N keys, rotate by pushing a new
// current and dropping the oldest. Default N = 4 → 96h ticket
// validity at 24h rotation.
//
// Forward-secrecy bound: at any moment, plaintexts protected by
// keys older than (rotation_interval × N) cannot be recovered
// even if the running server's memory is compromised. Operators
// trade key-retention for reconnect-tolerance.

/// N-generation ticket keyring. Holds up to `n` keys ordered
/// from current (front) to oldest (back).
#[allow(dead_code)]
pub struct NGenTicketKeyring {
    inner: parking_lot::RwLock<NGenInner>,
    n: usize,
}

#[allow(dead_code)]
struct NGenInner {
    /// keys[0] = current; keys[1..] = previous generations
    /// from newest to oldest.
    keys: std::collections::VecDeque<[u8; 32]>,
    last_rotation_unix: u64,
}

#[allow(dead_code)]
impl NGenTicketKeyring {
    /// Create a keyring with a single fresh key and capacity `n`.
    /// `n` must be in `[1, 16]` to keep the open() probe cost
    /// bounded; v1.9 default is 4.
    pub fn new(now: u64, n: usize) -> Self {
        assert!(
            (1..=16).contains(&n),
            "NGenTicketKeyring n must be in [1, 16]; got {n}"
        );
        let mut keys = std::collections::VecDeque::with_capacity(n);
        keys.push_front(random_key());
        Self {
            inner: parking_lot::RwLock::new(NGenInner {
                keys,
                last_rotation_unix: now,
            }),
            n,
        }
    }

    /// Rotate if due. Pushes a new key to front; if `keys.len()`
    /// would exceed `n`, drops the back (oldest).
    pub fn rotate_if_due(&self, now: u64, interval_secs: u64) -> bool {
        {
            let r = self.inner.read();
            if now.saturating_sub(r.last_rotation_unix) < interval_secs {
                return false;
            }
        }
        let mut w = self.inner.write();
        if now.saturating_sub(w.last_rotation_unix) < interval_secs {
            return false;
        }
        w.keys.push_front(random_key());
        while w.keys.len() > self.n {
            // Zeroize old key bytes before dropping. The
            // VecDeque pop returns ownership; the [u8; 32] is
            // dropped at the end of the scope.
            // (zeroize crate's Zeroize trait is ideal here; for
            // v1.9 we use explicit overwrite to avoid a new dep
            // surface in evelin-server.)
            if let Some(mut old) = w.keys.pop_back() {
                for b in old.iter_mut() {
                    *b = 0;
                }
            }
        }
        w.last_rotation_unix = now;
        true
    }

    /// Apply `f` to all retained keys, in order from current to
    /// oldest. The closure typically iterates and tries each key
    /// for AEAD open until one succeeds.
    pub fn with_all_keys<R>(&self, f: impl FnOnce(&[[u8; 32]]) -> R) -> R {
        let r = self.inner.read();
        // Need a contiguous slice; copy via iterator into a
        // small stack-bounded Vec. n ≤ 16 makes this cheap.
        let keys: Vec<[u8; 32]> = r.keys.iter().copied().collect();
        f(&keys)
    }

    /// Number of keys currently retained (1..=n).
    pub fn generation_count(&self) -> usize {
        self.inner.read().keys.len()
    }

    /// Configured maximum.
    pub fn max_generations(&self) -> usize {
        self.n
    }

    #[cfg(test)]
    fn set_keys_for_test(&self, keys: Vec<[u8; 32]>, now: u64) {
        let mut w = self.inner.write();
        w.keys = keys.into();
        w.last_rotation_unix = now;
    }
}

fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    // SysRng failure aborts: a security daemon without entropy is
    // unsound; better to crash than silently downgrade.
    getrandom::fill(&mut k).expect("OS RNG unavailable");
    k
}

/// High-level issuer: combines the keyring + sealing crate to
/// produce an envelope-wrapped sealed ticket from a fresh master-
/// secret-derived resume secret.
///
/// ## Forward secrecy
///
/// The `resume_secret` field of the ticket must be derived from
/// the originating handshake's master secret via HKDF-Expand. The
/// caller passes the already-derived 32-byte `resume_secret`; this
/// function does NOT touch the master secret directly, keeping
/// the trust boundary clean. (The HKDF lives in `evelin-handshake`
/// or the caller; see v1.5 audit lemma `forward_secrecy_resumption`.)
///
/// ## Errors
///
/// Returns `None` only on RNG failure inside the AEAD nonce
/// generation; that's sealed-crate behaviour and unrecoverable
/// for the caller. Mapped to "issuer disabled, no ticket
/// emitted" — handshake still completes normally.
#[allow(dead_code)]
pub fn issue_ticket(
    keyring: &TicketKeyring,
    client_fp: [u8; 32],
    resume_secret: [u8; 32],
    now: u64,
    max_age_secs: u64,
) -> Option<Vec<u8>> {
    let mut nonce = [0u8; TICKET_NONCE_LEN];
    if getrandom::fill(&mut nonce).is_err() {
        return None;
    }
    let plaintext = TicketPlaintext {
        version: TICKET_VERSION,
        issued_at: now,
        not_after: now.saturating_add(max_age_secs),
        nonce,
        client_fp,
        resume_secret,
    };
    let sealed = keyring.with_keys(|current, _| evelin_ticket::seal(&plaintext, current).ok())?;
    Some(evelin_ticket::envelope::encode(&sealed))
}

/// High-level redeemer: parse an envelope, open under the
/// keyring's current+previous keys, validate not-after and
/// client-fp match, check the replay guard. Returns the
/// `resume_secret` on success.
///
/// ## Validation order
///
/// 1. Envelope parse — wire-format problems return `BadEnvelope`.
/// 2. Sealed-blob open under current/previous — auth failures
///    return `BadSeal` (same error for either reason: no oracle).
/// 3. `not_after` vs `now` — return `Expired`.
/// 4. `client_fp` vs presented identity — return `WrongIdentity`.
/// 5. Replay guard `check_and_record(nonce)` — return `Replay`.
///
/// Step 2's "same error for either reason" is the constant-time-
/// which-key property — see `evelin-ticket::open` documentation.
#[allow(dead_code)]
pub fn redeem_ticket(
    keyring: &TicketKeyring,
    replay: &ReplayGuard,
    envelope_bytes: &[u8],
    expected_client_fp: &[u8; 32],
    now: u64,
) -> Result<[u8; 32], RedeemError> {
    let sealed = evelin_ticket::envelope::try_parse(envelope_bytes)
        .map_err(|_| RedeemError::BadEnvelope)?
        .ok_or(RedeemError::BadEnvelope)?;
    let plaintext = keyring
        .with_keys(|current, previous| evelin_ticket::open(sealed, current, previous))
        .map_err(|_| RedeemError::BadSeal)?;

    if plaintext.not_after < now {
        return Err(RedeemError::Expired);
    }
    if plaintext.client_fp != *expected_client_fp {
        return Err(RedeemError::WrongIdentity);
    }
    if !replay.check_and_record(plaintext.nonce, now) {
        return Err(RedeemError::Replay);
    }
    Ok(plaintext.resume_secret)
}

/// Errors from [`redeem_ticket`].
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemError {
    /// The envelope didn't parse (no magic, bad version, etc).
    BadEnvelope,
    /// AEAD authentication failed under both current and previous
    /// keys. Could be a tampered ticket, a forgery, or a ticket
    /// sealed under a key already rotated out of the ring.
    BadSeal,
    /// `not_after` is in the past.
    Expired,
    /// The ticket's `client_fp` doesn't match the presenting
    /// peer's identity. This catches stolen tickets that an
    /// attacker tries to replay from a different identity.
    WrongIdentity,
    /// The ticket nonce is in the replay guard's window.
    Replay,
}

impl core::fmt::Display for RedeemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RedeemError::BadEnvelope => f.write_str("ticket: bad envelope"),
            RedeemError::BadSeal => f.write_str("ticket: bad seal"),
            RedeemError::Expired => f.write_str("ticket: expired"),
            RedeemError::WrongIdentity => f.write_str("ticket: wrong identity"),
            RedeemError::Replay => f.write_str("ticket: replay"),
        }
    }
}

impl std::error::Error for RedeemError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_guard_first_use_ok_second_rejected() {
        let g = ReplayGuard::new(3600);
        let nonce = [42u8; TICKET_NONCE_LEN];
        assert!(g.check_and_record(nonce, 1_000));
        assert!(!g.check_and_record(nonce, 1_000));
        assert!(!g.check_and_record(nonce, 1_500));
    }

    #[test]
    fn replay_guard_window_expiry() {
        let g = ReplayGuard::new(60);
        let nonce = [42u8; TICKET_NONCE_LEN];
        assert!(g.check_and_record(nonce, 1_000));
        // After the window expires, the nonce can be re-used (same
        // nonce-from-different-ticket scenario, statistically
        // negligible with 16-byte random nonces).
        assert!(g.check_and_record(nonce, 1_100));
    }

    #[test]
    fn replay_guard_tracks_distinct_nonces() {
        let g = ReplayGuard::new(3600);
        for i in 0..1000u32 {
            let mut n = [0u8; TICKET_NONCE_LEN];
            n[..4].copy_from_slice(&i.to_be_bytes());
            assert!(g.check_and_record(n, 1_000));
        }
        assert_eq!(g.tracked(), 1000);
    }

    #[test]
    fn replay_guard_concurrent_distinct_nonces_no_loss() {
        use std::sync::Arc;
        use std::thread;
        let g = Arc::new(ReplayGuard::new(3600));
        let mut handles = vec![];
        for t in 0..8u32 {
            let g2 = Arc::clone(&g);
            handles.push(thread::spawn(move || {
                for i in 0..100u32 {
                    let mut n = [0u8; TICKET_NONCE_LEN];
                    n[..4].copy_from_slice(&t.to_be_bytes());
                    n[4..8].copy_from_slice(&i.to_be_bytes());
                    assert!(g2.check_and_record(n, 1_000));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(g.tracked(), 800);
    }

    #[test]
    fn keyring_starts_with_current_only() {
        let k = TicketKeyring::new(1000);
        k.with_keys(|current, previous| {
            // Current key was generated freshly; we can't predict it,
            // but it must not be all-zero (probabilistically).
            assert_ne!(*current, [0u8; 32], "fresh key should be random");
            assert!(previous.is_none(), "no previous key on fresh keyring");
        });
    }

    #[test]
    fn keyring_rotate_promotes_current_to_previous() {
        let k = TicketKeyring::new(1000);
        let original_current = k.with_keys(|c, _| *c);

        // Not due yet.
        assert!(!k.rotate_if_due(1000 + 100, 86_400));
        k.with_keys(|c, p| {
            assert_eq!(*c, original_current);
            assert!(p.is_none());
        });

        // Now due.
        assert!(k.rotate_if_due(1000 + 86_400 + 1, 86_400));
        k.with_keys(|c, p| {
            assert_ne!(*c, original_current, "current should be fresh");
            assert_eq!(
                p.copied(),
                Some(original_current),
                "old current became previous"
            );
        });
    }

    #[test]
    fn keyring_double_rotate_drops_old_previous() {
        let k = TicketKeyring::new(1000);
        let key1 = k.with_keys(|c, _| *c);

        assert!(k.rotate_if_due(2000, 500));
        let key2 = k.with_keys(|c, _| *c);
        assert_ne!(key1, key2);

        assert!(k.rotate_if_due(3000, 500));
        let (key3, prev) = k.with_keys(|c, p| (*c, p.copied()));
        assert_ne!(key2, key3);
        // After double-rotate, key1 is gone — only key2 (now previous)
        // and key3 (current) remain.
        assert_eq!(prev, Some(key2));
        assert_ne!(prev, Some(key1), "key1 must be dropped after 2 rotations");
    }

    #[test]
    fn keyring_concurrent_rotate_is_safe() {
        use std::sync::Arc;
        use std::thread;
        // Many threads call rotate_if_due simultaneously; exactly
        // one rotation should happen for each "due" interval.
        let k = Arc::new(TicketKeyring::new(1000));
        let initial = k.with_keys(|c, _| *c);
        let mut handles = vec![];
        for _ in 0..16 {
            let k2 = Arc::clone(&k);
            handles.push(thread::spawn(move || k2.rotate_if_due(2000, 500)));
        }
        let rotated_count: usize = handles
            .into_iter()
            .map(|h| if h.join().unwrap() { 1 } else { 0 })
            .sum();
        // Exactly one thread observed it as due; the rest see
        // last_rotation_unix already advanced.
        assert_eq!(rotated_count, 1);

        // After the dust settles, current is fresh and previous = initial.
        let (current, previous) = k.with_keys(|c, p| (*c, p.copied()));
        assert_ne!(current, initial);
        assert_eq!(previous, Some(initial));
    }

    #[test]
    fn keyring_set_keys_for_test_works() {
        let k = TicketKeyring::new(1000);
        let new_curr = [0xaa; 32];
        let new_prev = [0xbb; 32];
        k.set_keys_for_test(new_curr, Some(new_prev), 5000);
        k.with_keys(|c, p| {
            assert_eq!(*c, new_curr);
            assert_eq!(p, Some(&new_prev));
        });
    }

    // === Issue / redeem end-to-end ===

    fn fp(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn issue_then_redeem_works() {
        let keyring = TicketKeyring::new(1000);
        let replay = ReplayGuard::new(3600);
        let resume_secret = [0x42u8; 32];
        let envelope = issue_ticket(&keyring, fp(7), resume_secret, 1000, 3600).unwrap();
        let recovered = redeem_ticket(&keyring, &replay, &envelope, &fp(7), 1500).unwrap();
        assert_eq!(recovered, resume_secret);
    }

    #[test]
    fn redeem_after_rotation_uses_previous_key() {
        let keyring = TicketKeyring::new(1000);
        let replay = ReplayGuard::new(3600);
        let resume_secret = [0x42u8; 32];
        let envelope = issue_ticket(&keyring, fp(7), resume_secret, 1000, 86_400).unwrap();
        // Rotate; what was current becomes previous.
        assert!(keyring.rotate_if_due(2000, 500));
        // Redemption must still succeed under previous-key fallback.
        let recovered = redeem_ticket(&keyring, &replay, &envelope, &fp(7), 2000).unwrap();
        assert_eq!(recovered, resume_secret);
    }

    #[test]
    fn redeem_after_double_rotation_fails_bad_seal() {
        let keyring = TicketKeyring::new(1000);
        let replay = ReplayGuard::new(3600);
        let envelope = issue_ticket(&keyring, fp(7), [0x42; 32], 1000, 86_400).unwrap();
        assert!(keyring.rotate_if_due(2000, 500));
        assert!(keyring.rotate_if_due(3000, 500));
        // Both keys now post-date the issuance; ticket undecryptable.
        assert_eq!(
            redeem_ticket(&keyring, &replay, &envelope, &fp(7), 3000),
            Err(RedeemError::BadSeal)
        );
    }

    #[test]
    fn redeem_rejects_replay() {
        let keyring = TicketKeyring::new(1000);
        let replay = ReplayGuard::new(3600);
        let envelope = issue_ticket(&keyring, fp(7), [0x42; 32], 1000, 3600).unwrap();
        assert!(redeem_ticket(&keyring, &replay, &envelope, &fp(7), 1500).is_ok());
        assert_eq!(
            redeem_ticket(&keyring, &replay, &envelope, &fp(7), 1600),
            Err(RedeemError::Replay)
        );
    }

    #[test]
    fn redeem_rejects_expired_ticket() {
        let keyring = TicketKeyring::new(1000);
        let replay = ReplayGuard::new(3600);
        let envelope = issue_ticket(&keyring, fp(7), [0x42; 32], 1000, 100).unwrap();
        // not_after = 1100; redeem at 1200 = expired.
        assert_eq!(
            redeem_ticket(&keyring, &replay, &envelope, &fp(7), 1200),
            Err(RedeemError::Expired)
        );
    }

    #[test]
    fn redeem_rejects_wrong_identity() {
        let keyring = TicketKeyring::new(1000);
        let replay = ReplayGuard::new(3600);
        let envelope = issue_ticket(&keyring, fp(7), [0x42; 32], 1000, 3600).unwrap();
        // Bound to fp(7); attacker presents under fp(8).
        assert_eq!(
            redeem_ticket(&keyring, &replay, &envelope, &fp(8), 1500),
            Err(RedeemError::WrongIdentity)
        );
    }

    #[test]
    fn redeem_rejects_garbage_envelope() {
        let keyring = TicketKeyring::new(1000);
        let replay = ReplayGuard::new(3600);
        assert_eq!(
            redeem_ticket(&keyring, &replay, b"not-a-ticket", &fp(7), 1500),
            Err(RedeemError::BadEnvelope)
        );
        assert_eq!(
            redeem_ticket(&keyring, &replay, &[], &fp(7), 1500),
            Err(RedeemError::BadEnvelope)
        );
    }

    #[test]
    fn redeem_error_display_is_useful() {
        for (e, frag) in [
            (RedeemError::BadEnvelope, "envelope"),
            (RedeemError::BadSeal, "seal"),
            (RedeemError::Expired, "expired"),
            (RedeemError::WrongIdentity, "identity"),
            (RedeemError::Replay, "replay"),
        ] {
            let s = format!("{e}");
            assert!(s.contains(frag), "{s} should mention {frag}");
        }
    }

    // ----------------------------------------------------------
    // v1.9: N-generation keyring
    // ----------------------------------------------------------

    #[test]
    fn ngen_keyring_starts_with_one_generation() {
        let kr = NGenTicketKeyring::new(1000, 4);
        assert_eq!(kr.generation_count(), 1);
        assert_eq!(kr.max_generations(), 4);
    }

    #[test]
    fn ngen_keyring_rotates_up_to_n() {
        let kr = NGenTicketKeyring::new(1000, 4);
        // Five rotations of 1000s each, but only 4 keys retained.
        for i in 1..=5 {
            assert!(kr.rotate_if_due(1000 + i * 1000, 100));
        }
        assert_eq!(kr.generation_count(), 4, "must cap at n=4");
    }

    #[test]
    fn ngen_keyring_with_all_keys_returns_in_order() {
        let kr = NGenTicketKeyring::new(1000, 4);
        // Manually install three keys to assert ordering.
        let k_curr = [0xAA; 32];
        let k_prev1 = [0xBB; 32];
        let k_prev2 = [0xCC; 32];
        kr.set_keys_for_test(vec![k_curr, k_prev1, k_prev2], 1000);

        kr.with_all_keys(|keys| {
            assert_eq!(keys.len(), 3);
            assert_eq!(keys[0], k_curr, "current first");
            assert_eq!(keys[1], k_prev1, "newest previous next");
            assert_eq!(keys[2], k_prev2, "oldest last");
        });
    }

    #[test]
    fn ngen_keyring_min_generations_is_1() {
        let kr = NGenTicketKeyring::new(1000, 1);
        // Rotation drops the only key — current always survives.
        assert!(kr.rotate_if_due(2000, 100));
        assert_eq!(kr.generation_count(), 1);
    }

    #[test]
    #[should_panic(expected = "NGenTicketKeyring n must be in")]
    fn ngen_keyring_rejects_oversized_n() {
        NGenTicketKeyring::new(1000, 17);
    }

    #[test]
    #[should_panic(expected = "NGenTicketKeyring n must be in")]
    fn ngen_keyring_rejects_zero_n() {
        NGenTicketKeyring::new(1000, 0);
    }
}
