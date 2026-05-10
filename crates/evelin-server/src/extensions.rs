// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// v1.5.0 — `EVLN-EXT-1.5` extension primitives live in the
// `evelin-ext` crate so the fuzz harness and formal-model tooling
// can depend on them without pulling in evelin-server's deps. This
// module re-exports them for existing import paths inside the
// server crate.

#[allow(unused_imports)]
pub use evelin_ext::{
    Extensions, EXT_BIG_FRAME, EXT_KNOWN_BITS, EXT_PIPELINE, EXT_RESUME,
};
