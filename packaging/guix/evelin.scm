;;; SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
;;;
;;; packaging/guix/evelin.scm
;;;
;;; GNU Guix package definition for Evelin v1.8.0.
;;;
;;; Build / install:
;;;
;;;   guix build -f packaging/guix/evelin.scm
;;;   guix install -f packaging/guix/evelin.scm
;;;
;;; Limitations
;;; -----------
;;; - Builds on `x86_64-linux` only. v1.8 source is Linux-specific
;;;   (Landlock + seccomp-bpf + Unix-socket IPC + openat2
;;;   path-beneath); see `docs/PLATFORM_BUILDS.md` for the full
;;;   rationale. v1.9+ may add per-platform alternatives.
;;; - Builds the workspace via `cargo`, not via Guix's
;;;   `cargo-build-system`, because the workspace's pinned
;;;   dependencies in `Cargo.lock` are the audit target — Guix's
;;;   crate substitution would defeat the supply-chain integrity
;;;   we depend on. The cost is that this package builds offline
;;;   from the vendored source tarball; operators wanting the
;;;   crate-level Guix story can convert manually with
;;;   `guix import crate`.
;;;
;;; Maintained by SecurityOps · sac@securityops.co
;;; Source mirror (read-only): https://github.com/cristiancmoises/evelin

(define-module (evelin)
  #:use-module (guix packages)
  #:use-module (guix download)
  #:use-module (guix build-system gnu)
  #:use-module (guix gexp)
  #:use-module ((guix licenses) #:prefix license:)
  #:use-module (gnu packages rust)
  #:use-module (gnu packages pkg-config)
  #:use-module (gnu packages compression)
  #:use-module (gnu packages tls))

(define-public evelin
  (package
    (name "evelin")
    (version "1.8.0")
    (source
     (origin
       (method url-fetch)
       (uri (string-append
             "https://github.com/cristiancmoises/evelin/releases/download/v"
             version "/evelin-v" version "-source.tar.gz"))
       (sha256
        (base32
         ;; Replace with the real base32 hash after publishing the
         ;; tarball. To compute:
         ;;   guix hash -f base32 evelin-v1.8.0-source.tar.gz
         "0000000000000000000000000000000000000000000000000000"))))
    (build-system gnu-build-system)
    (arguments
     (list
      ;; Skip Guix's automatic configure/Makefile invocations —
      ;; this is a Cargo workspace, not autotools.
      #:tests? #t
      #:phases
      #~(modify-phases %standard-phases
          (delete 'configure)
          (delete 'bootstrap)
          (replace 'build
            (lambda* (#:key inputs #:allow-other-keys)
              (setenv "CARGO_HOME" (getcwd))
              (setenv "CARGO_NET_OFFLINE" "true")
              ;; Workspace release build. The toolchain is pinned
              ;; via rust-toolchain.toml; Guix's `rust` input
              ;; satisfies the channel.
              (invoke "cargo" "build"
                      "--release"
                      "--workspace"
                      "--locked")))
          (replace 'check
            (lambda* (#:key tests? #:allow-other-keys)
              (when tests?
                ;; Run the workspace test suite. RUST_MIN_STACK
                ;; matches what the project's CI uses for the
                ;; Tamarin / formal-model integration tests.
                (setenv "RUST_MIN_STACK" "33554432")
                (invoke "cargo" "test"
                        "--workspace"
                        "--lib" "--bins"
                        "--release"
                        "--locked"))))
          (replace 'install
            (lambda* (#:key outputs #:allow-other-keys)
              (let* ((out (assoc-ref outputs "out"))
                     (bin (string-append out "/bin"))
                     (lib (string-append out "/lib"))
                     (inc (string-append out "/include"))
                     (man1 (string-append out "/share/man/man1"))
                     (man5 (string-append out "/share/man/man5"))
                     (man8 (string-append out "/share/man/man8"))
                     (doc (string-append out "/share/doc/evelin")))
                (for-each
                 (lambda (b)
                   (install-file (string-append "target/release/" b) bin))
                 '("evelin-server"
                   "evelin-client"
                   "evelin-agent"
                   "evelin-keygen"
                   "evelin-keyscan"
                   "evelin-multisig-verify"))
                ;; libevelin v1 ABI — same SONAME chain as the
                ;; Debian / Fedora packages. Stable across v1.4 → v1.8.
                (install-file "target/release/libevelin.so" lib)
                (rename-file
                 (string-append lib "/libevelin.so")
                 (string-append lib "/libevelin.so." #$version))
                (symlink
                 (string-append "libevelin.so." #$version)
                 (string-append lib "/libevelin.so.1"))
                (symlink
                 "libevelin.so.1"
                 (string-append lib "/libevelin.so"))
                (install-file "target/release/libevelin.a" lib)
                (install-file "crates/evelin-capi/include/evelin.h" inc)
                ;; Man pages.
                (for-each (lambda (m) (install-file m man1))
                          '("man/evelin-client.1"
                            "man/evelin-keygen.1"
                            "man/evelin-keyscan.1"
                            "man/evelin-agent.1"
                            "man/evelin-multisig-verify.1"))
                (install-file "man/evelin.conf.5" man5)
                (install-file "man/evelin-server.8" man8)
                ;; Documentation. The audit reports and the v1.8
                ;; threat models are first-class deliverables.
                (mkdir-p doc)
                (for-each
                 (lambda (d)
                   (when (file-exists? d)
                     (install-file d doc)))
                 '("LICENSE-AGPL-3.0"
                   "LICENSE-COMMERCIAL"
                   "NOTICE"
                   "README.md"
                   "CHANGELOG.md"
                   "SECURITY.md"
                   "docs/V1_8_AUDIT_REPORT.md"
                   "docs/V1_7_AUDIT_REPORT.md"
                   "docs/V1_6_AUDIT_REPORT.md"
                   "docs/V1_5_AUDIT_REPORT.md"
                   "docs/V1_4_AUDIT_REPORT.md"
                   "docs/OPERATOR_RUNBOOK.md"
                   "docs/THREAT_MODEL_0RTT.md"
                   "docs/EVAL_IO_URING.md"
                   "docs/PLATFORM_BUILDS.md"))
                #t))))))
    (native-inputs
     (list rust pkg-config))
    (inputs
     ;; libevelin links against the system OpenSSL / zlib for
     ;; reproducible-build hashes. The Rust crypto crates
     ;; (ml-kem, ml-dsa, sphincs+, chacha20poly1305) are pure-Rust
     ;; and don't add system inputs.
     (list openssl zlib))
    (supported-systems '("x86_64-linux"))
    (synopsis "Post-quantum secure transport protocol — production-grade SSH replacement")
    (description
     "Evelin is a post-quantum secure transport protocol designed as a
production-grade successor to SSH.  It targets NIST PQC Security Level 5
with a hybrid handshake using ML-KEM-1024 (×3) + X25519 for key
agreement, ML-DSA-87 + Ed25519 + SPHINCS+ for authentication, and
ChaCha20-Poly1305 (RFC 8439) for the AEAD record layer.  Tamarin and
ProVerif models discharge 21 lemmas / 19 queries against the
cryptographic core in CI.

The v1.8 release adds two formal threat-model documents (0-RTT
application data, io_uring evaluation) and lowers the resumption-ticket
default lifetime from 7 days to 48 hours based on field telemetry.  The
codebase is Rust with @code{#![forbid(unsafe_code)]} on every
production crate (only the C ABI exempt, with
@code{forbid(unsafe_op_in_unsafe_fn)} defense-in-depth).

This Guix package builds on @code{x86_64-linux} only.  The v1.8 source
uses Linux-specific primitives (Landlock, seccomp-bpf, openat2, Unix
domain sockets) without per-OS alternatives; v1.9+ may add macOS / BSD /
Windows ports.  See @file{docs/PLATFORM_BUILDS.md} for the full
portability story.")
    (home-page "https://github.com/cristiancmoises/evelin")
    ;; Dual-licensed: AGPLv3+ for open use, commercial for closed-source
    ;; embedding.  See NOTICE for the licensing model.
    (license (list license:agpl3+
                   (license:non-copyleft
                    "file://LICENSE-COMMERCIAL"
                    "Evelin commercial license — contact sac@securityops.co")))))

;; Top-level evaluation — what `guix build -f` returns.
evelin
