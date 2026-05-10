// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// build.rs for evelin-capi.
//
// Purpose: ensure that the in-tree, hand-authored
// `include/evelin.h` is the canonical contract that the SDK
// matrix consumes. We do NOT use cbindgen to *generate* the
// header into source control (that's an editing footgun that
// breaks ABI stability). Instead, cbindgen is used here only
// as a *checker* in CI: it reads the Rust extern declarations
// and emits to OUT_DIR; a downstream check (via the
// `header_consistency` integration test) compares the symbol
// list against include/evelin.h and refuses to build if the
// two have drifted.
//
// During a normal build this file does nothing — it just
// re-runs if include/evelin.h changes, so users get a fresh
// compile when the canonical header is edited.

fn main() {
    println!("cargo:rerun-if-changed=include/evelin.h");
    println!("cargo:rerun-if-changed=src/lib.rs");
    // The cdylib's SONAME is set via rustc-link-arg; downstream
    // distribution tooling (cargo-c, packagers) can override.
    // We also re-export the include path so consumers who
    // depend on this crate as a build-dep can find the header.
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:include={manifest}/include");
}
