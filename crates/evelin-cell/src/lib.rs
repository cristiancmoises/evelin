// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Separately versioned, post-handshake cell authentication for Evelin.
//!
//! This crate deliberately does not alter Evelin protocol-v1 or protocol-v2
//! handshake bytes. After an ordinary mutually authenticated Evelin handshake,
//! both peers sign a canonical [`CellSessionContext`] together with the final
//! handshake transcript hash and the exact ML-DSA public keys seen by each
//! endpoint. That additional exchange fails closed when either endpoint has a
//! different policy, backend, transport, identity, generation, or purpose.
//!
//! The transcript hash is public channel-binding material. This crate never
//! treats it as a secret, derives no traffic key from it, and intentionally
//! provides no exporter API. A future data-plane exporter must be derived from
//! secret handshake key material inside the handshake/KDF boundary.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

mod binding;
mod codec;
mod context;
mod error;
mod identity;

pub use binding::{BINDING_FRAME_LEN, BindingRole, ContextBindingFrame};
pub use context::{
    Backend, CELL_CONTEXT_MAX_LEN, CELL_EXTENSION_VERSION, CellSessionContext, CellType,
    ContextDigest, EvelinProtocolVersion, MAX_CAPABILITIES, MAX_CAPABILITY_LEN, Transport,
};
pub use error::{CellError, ContextField, ManifestField, Result};
pub use identity::{
    DELEGATED_MANIFEST_MAX_LEN, DelegatedIdentityClaims, DelegatedIdentityManifest,
    DelegatedIdentityPolicy,
};
