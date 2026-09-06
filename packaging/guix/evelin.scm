;;; SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
;;; Install the checksummed static release into a rollback-capable Guix profile:
;;;   guix package -f packaging/guix/evelin.scm
;;; For an already downloaded and verified archive:
;;;   EVELIN_RELEASE_ARCHIVE=/absolute/path/evelin-v4.4.0-linux-x86_64-musl.tar.gz \
;;;     guix package -f packaging/guix/evelin.scm

(use-modules (guix packages)
             (guix gexp)
             (guix download)
             (guix build-system copy)
             ((guix licenses) #:prefix license:))

(package
  (name "evelin-bin")
  (version "4.4.0")
  (source
   (if (getenv "EVELIN_RELEASE_ARCHIVE")
       (local-file (getenv "EVELIN_RELEASE_ARCHIVE"))
       (origin
         (method url-fetch)
         (uri (string-append
               "https://git.securityops.co/cristiancmoises/evelin/releases/download/v"
               version "/evelin-v" version "-linux-x86_64-musl.tar.gz"))
         (sha256
          (base32 "1pl9lsr00cpnvlklsp9335ayamv2mrkwl6yaxih4svcfx82caphb")))))
  (build-system copy-build-system)
  (arguments
   (list
    #:install-plan
    #~'(("bin/" "bin/")
        ("lib/" "lib/")
        ("include/" "include/")
        ("share/" "share/")
        ("examples/" "share/doc/evelin/examples/")
        ("BUILD-INFO.json" "share/doc/evelin/BUILD-INFO.json"))
    #:phases
    #~(modify-phases %standard-phases
        (delete 'strip)
        (delete 'validate-runpath))))
  (supported-systems '("x86_64-linux"))
  (synopsis "Post-quantum transport client, server and export tools")
  (description
   "Evelin provides ML-KEM-1024 key exchange, ML-DSA-87 authentication,
ChaCha20-Poly1305 records, remote shells, file copies, tunnels and opt-in fixed
exports.  This package installs the static musl release binaries, the ev alias,
C static library and header, manual pages, and English and Brazilian Portuguese
guides.  It does not configure or start a server.  Fixed exports require Linux
with fully enforced Landlock ABI v3 and dedicated operator configuration.")
  (home-page "https://evelin.securityops.co")
  (license license:agpl3+))
