// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Pure-data wire primitives shared by the v1.5+ codebase.
//!
//! ## Why a separate crate?
//!
//! These types are referenced by `evelin-server` (production code),
//! `evelin-handshake` (formal-model verification surface), and the
//! `evelin-fuzz` harness. Splitting them out keeps the dependency
//! graph clean: fuzz targets and Tamarin-export tooling don't need
//! to pull in tokio / parking_lot / dashmap.
//!
//! ## Quick reference
//!
//! ### `EVLN-EXT-1.5` extension negotiation
//!
//! ```
//! use evelin_ext::{Extensions, EXT_RESUME, EXT_BIG_FRAME, EXT_PIPELINE};
//!
//! // Each peer advertises a bitfield; the agreed set is the
//! // intersection, masked to known bits. Neither peer can
//! // unilaterally enable a feature.
//! let local = Extensions::from_bits(EXT_RESUME | EXT_BIG_FRAME);
//! let peer  = Extensions::from_bits(EXT_RESUME | EXT_PIPELINE);
//!
//! let agreed = local.agree(peer);
//!
//! assert!(agreed.has(EXT_RESUME));      // both offered
//! assert!(!agreed.has(EXT_BIG_FRAME));  // peer didn't offer
//! assert!(!agreed.has(EXT_PIPELINE));   // local didn't offer
//! ```
//!
//! Forward-compat: a v1.6+ peer offering bits we don't recognize
//! has those bits silently masked to zero — we never enable a
//! feature we haven't implemented.
//!
//! ```
//! use evelin_ext::{Extensions, EXT_KNOWN_BITS};
//!
//! // A future peer offers every possible bit (bits 0..=15).
//! let future_peer = Extensions::from_bits(0xFFFF);
//! let local = Extensions::all_v1_5();
//!
//! // Agreement is bounded by what we know about.
//! let agreed = local.agree(future_peer);
//! assert_eq!(agreed.0, EXT_KNOWN_BITS);
//! ```
//!
//! ### Resumption ticket plaintext
//!
//! The plaintext is fixed-size (97 bytes). The encrypted form
//! sealed under a server's ticket key lives in the `evelin-ticket`
//! crate.
//!
//! ```
//! use evelin_ext::{TicketPlaintext, TICKET_VERSION, TICKET_NONCE_LEN, RESUME_SECRET_LEN};
//!
//! let pt = TicketPlaintext {
//!     version: TICKET_VERSION,
//!     issued_at: 1_700_000_000,
//!     not_after: 1_700_172_800,    // ~48h later (v1.8 default)
//!     nonce: [0xab; TICKET_NONCE_LEN],
//!     client_fp: [0x07; 32],
//!     resume_secret: [0xcd; RESUME_SECRET_LEN],
//! };
//!
//! let encoded = pt.encode();
//! assert_eq!(encoded.len(), TicketPlaintext::ENCODED_LEN);
//!
//! let decoded = TicketPlaintext::decode(&encoded).unwrap();
//! assert_eq!(decoded, pt);
//! ```

#![forbid(unsafe_code)]

pub mod extensions;
pub mod ticket;

pub use extensions::{EXT_BIG_FRAME, EXT_KNOWN_BITS, EXT_PIPELINE, EXT_RESUME, Extensions};
pub use ticket::{
    RESUME_SECRET_LEN, TAG_LEN, TICKET_NONCE_LEN, TICKET_VERSION, TicketPlaintext,
    XCHACHA_NONCE_LEN,
};
