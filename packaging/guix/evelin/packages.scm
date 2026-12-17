;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Local source package preparation.  No binary release is downloaded.

(define-module (evelin packages)
  #:use-module (guix packages)
  #:use-module (guix gexp)
  #:use-module (guix git-download)
  #:use-module (guix build-system cargo)
  #:use-module ((guix licenses)
                #:prefix license:)
  #:use-module (gnu packages bash)
  #:use-module (gnu packages pkg-config)
  #:use-module (gnu packages python)
  #:use-module (gnu packages rust)
  #:use-module (ice-9 ftw)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:export (evelin make-evelin-package))

(define %checkout
  (canonicalize-path (string-append (dirname (search-path %load-path
                                              "evelin/packages.scm"))
                                    "/../../..")))

(define (evelin-source)
  "Use an explicit frozen source when available, otherwise tracked checkout files."
  (let ((snapshot (getenv "EVELIN_GUIX_SOURCE")))
    (if snapshot
        (let ((directory? (eq? 'directory
                               (stat:type (stat snapshot)))))
          (local-file snapshot
                      (if directory? "evelin-source"
                          (basename snapshot))
                      #:recursive? directory?))
        (local-file %checkout
                    "evelin-source"
                    #:recursive? #t
                    #:select? (git-predicate %checkout)))))

(define (runtime-notice-inputs)
  "Use an explicit reviewed native runtime notice source directory."
  (let ((directory (getenv "EVELIN_GUIX_RUNTIME_DIR")))
    (if directory
        (list (list "runtime-notices"
                    (local-file directory "evelin-runtime-notices"
                                #:recursive? #t)))
        '())))

(define (linux-crate-source source)
  "Remove unused foreign-platform binaries from selected crate SOURCE archives."
  (if (any (lambda (prefix)
             (string-prefix? prefix
                             (origin-file-name source)))
           '("rust-windows-" "rust-winapi-" "rust-wit-bindgen-"
             "rust-libloading-"))
      (origin
        (inherit source)
        (modules '((guix build utils)))
        (snippet
         #~(begin
             ;; The dependency source audit identified Windows import
             ;; libraries/DLL fixtures and WASI objects.  This package only
             ;; supports Linux, where these artifacts are not used.
             (for-each delete-file
                       (find-files "."
                                   "\\.(a|lib|dll|exe|so|dylib|o|obj|wasm)$"))
             #t))) source))

(define* (make-evelin-package #:key (source (evelin-source))
                              (version "4.5.0"))
  "Build VERSION from SOURCE with the recorded Cargo source dependency closure."
  (package
    (name "evelin")
    (version version)
    (source
     source)
    (build-system cargo-build-system)
    (arguments
     (list
      ;; Use Guix's complete public toolchain, including rustdoc for doctests.
      ;; The intermediate rust-1.93 package is a bootstrap compiler only.
      #:rust rust
      #:install-source? #f
      #:cargo-build-flags ''("--release" "--workspace" "--locked")
      #:cargo-test-flags ''("--release" "--workspace" "--locked")
      #:phases
      #~(modify-phases %standard-phases
          (replace 'configure
            (lambda args
              ;; Standard configure sets up the compiler and vendored source,
              ;; then deletes Cargo.lock. Keep the original bytes even on error.
              (let ((saved "Cargo.lock.evelin-source"))
                (when (false-if-exception (lstat saved))
                  (error "unexpected saved source lockfile" saved))
                (rename-file "Cargo.lock" saved)
                (dynamic-wind
                  (lambda () #t)
                  (lambda ()
                    (apply (assoc-ref %standard-phases 'configure) args))
                  (lambda () (rename-file saved "Cargo.lock"))))))
          (add-after 'patch-cargo-checksums 'bind-locked-vendor-checksums
            (lambda* (#:key (vendor-dir "guix-vendor") #:allow-other-keys)
              (invoke "python3" "scripts/guix-lock-checksums.py"
                      "--vendor-dir" vendor-dir "--lockfile" "Cargo.lock")))
          (add-after 'unpack 'verify-native-runtime-notices
            (lambda* (#:key inputs (native-inputs '()) #:allow-other-keys)
              (use-modules (ice-9 popen) (ice-9 textual-ports))
              (let* ((all-inputs (append inputs native-inputs))
                     (notices (assoc-ref all-inputs "runtime-notices")))
                (unless notices
                  (error
                   "EVELIN_GUIX_RUNTIME_DIR must name reviewed runtime-notices"))
                (invoke "cmp" (string-append notices "/manifest.json")
                        "packaging/runtime-profiles/native-guix193-x86_64.json")
                (let* ((port (open-pipe* OPEN_READ "rustc" "-vV"))
                       (details (get-string-all port)))
                  (unless (zero? (close-pipe port))
                    (error "cannot inspect native Rust compiler"))
                  (for-each
                   (lambda (line)
                     (unless (member line (string-split details #\newline))
                       (error "native compiler differs from runtime profile"
                              line)))
                   '("release: 1.93.0"
                     "host: x86_64-unknown-linux-gnu"
                     "commit-hash: 254b59607d4417e9dffbc307138ae5c86280fe4c")))
                (invoke "python3" "scripts/runtime-notices.py"
                        "--runtime-manifest" (string-append notices "/manifest.json")
                        "--runtime-dir" (string-append notices "/files")
                        "--target" "x86_64-unknown-linux-gnu"
                        "--rust-version" "1.93.0"
                        "--rust-commit" "254b59607d4417e9dffbc307138ae5c86280fe4c"
                        "--output" "runtime-notice-output"))))
          (add-after 'unpack 'use-store-programs
            (lambda* (#:key inputs #:allow-other-keys)
              ;; Guix has no /bin/sh. Implementation, tests and the installed
              ;; configuration example must use the same declared store shell.
              (substitute* (append (find-files "crates" "\\.rs$")
                                   '("packaging/server.example.toml"))
                (("/bin/sh")
                 (search-input-file inputs "/bin/sh")))
              (setenv "CARGO_NET_OFFLINE" "true")
              ;; Guix writes .cargo/config, which takes precedence over the
              ;; upstream config.toml.  Preserve its debug-test stack setting.
              (setenv "RUST_MIN_STACK" "16777216")))
          (replace 'install
            (lambda* (#:key outputs #:allow-other-keys)
              ;; Stage exactly the release workspace artifacts; per-crate
              ;; cargo install would resolve feature graphs again.
              (let ((bin (string-append (assoc-ref outputs "out") "/bin")))
                (for-each
                 (lambda (name)
                   (install-file (string-append "target/release/" name) bin))
                 '("evelin-client" "evelin-server" "evelin-agent"
                   "evelin-keygen" "evelin-keyscan" "evelin-multisig-verify"
                   "evelin-sandbox-probe" "evelin-seccomp-probe"
                   "evelin-fixed-export-pg-dump"
                   "evelin-fixed-export-forgejo-tar"
                   "evelin-fixed-export-forgejo-tar-validator"
                   "evelin-linux")))))
          (add-after 'install 'install-library-and-documentation
            (lambda* (#:key outputs #:allow-other-keys)
              (use-modules (srfi srfi-1)
                           (srfi srfi-13))
              (let* ((out (assoc-ref outputs "out"))
                     (doc (string-append out "/share/doc/evelin")))
                (symlink "evelin-client"
                         (string-append out "/bin/ev"))
                (for-each (lambda (file)
                            (install-file file
                                          (string-append out "/lib")))
                          '("target/release/libevelin.so"
                            "target/release/libevelin.a"))
                (install-file "crates/evelin-capi/include/evelin.h"
                              (string-append out "/include"))
                (for-each (lambda (file)
                            (let ((section (substring file
                                                      (- (string-length file)
                                                         1))))
                              (install-file file
                                            (string-append out
                                                           "/share/man/man"
                                                           section))))
                          (find-files "man" "\\.[158]$"))
                (for-each (lambda (file)
                            (install-file file doc))
                          '("README.md" "README.pt-BR.md" "CHANGELOG.md"
                            "INSTALL.md" "INSTALL.pt-BR.md"
                            "Cargo.lock" "LICENSE-AGPL-3.0" "NOTICE"))
                (copy-recursively "docs"
                                  (string-append doc "/docs"))
                (copy-recursively "runtime-notice-output"
                                  (string-append doc "/third-party-runtime"))
                ;; Preserve notices and manifest authors/license metadata for
                ;; the whole source closure, including test/foreign targets.
                (for-each (lambda (file)
                            (let* ((offset (string-length "guix-vendor/"))
                                   (destination
                                    (string-append doc "/third-party/"
                                                   (substring file offset))))
                              (mkdir-p (dirname destination))
                              (copy-file file destination)))
                          (find-files "guix-vendor"
                                      (lambda (file stat)
                                        (let ((name (string-downcase (basename
                                                                      file))))
                                          (or (string=? name "cargo.toml")
                                              (any (lambda (prefix)
                                                     (string-prefix? prefix
                                                                     name))
                                                   '("license" "licence"
                                                     "copying" "copyright"
                                                     "notice" "unlicense")))))))
                (install-file "packaging/server.example.toml"
                              (string-append doc "/examples"))
                (for-each (lambda (file)
                            (install-file file
                                          (string-append out
                                           "/share/fish/vendor_completions.d")))
                          (find-files "packaging/completions" "\\.fish$"))
                (let ((completion-directory (string-append out
                                             "/share/bash-completion/completions")))
                  (mkdir-p completion-directory)
                  (copy-file "packaging/completions/evelin.bash"
                             (string-append completion-directory
                                            "/evelin-client"))
                  (symlink "evelin-client"
                           (string-append completion-directory "/ev"))
                  (symlink "evelin-client"
                           (string-append completion-directory
                                          "/evelin-server")))))))))
    (native-inputs `(("pkg-config" ,pkg-config)
                     ("python" ,python)
                     ,@(runtime-notice-inputs)))
    (inputs (append (list bash-minimal)
                    (map linux-crate-source
                         (cargo-inputs 'evelin
                                       #:module '(evelin cargo-inputs)))))
    ;; A different compiler/architecture needs its own collected runtime input.
    (supported-systems '("x86_64-linux"))
    (synopsis "Post-quantum remote access transport")
    (description
     "Evelin provides authenticated encrypted remote shells, file transfers and
forwarding, with ML-KEM-1024 key exchange and ML-DSA-87 identities.  This package
builds the client, server, agent, diagnostic and key tools, and the C interface
from source.  It includes English and Brazilian Portuguese documentation.
Its optional Shepherd service uses a separate account and creates its private
identity only when first started.  Fixed-export executable pinning may reject
store paths with group-writable ancestors; dedicated provisioning is required
before claiming that optional feature works on a particular Guix installation.")
    (home-page "https://evelin.securityops.co")
    (license license:agpl3+)))

(define-public evelin
  (make-evelin-package))
