;;; SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
;;; Install the checksummed static release into a rollback-capable Guix profile:
;;;   guix package -f packaging/guix/evelin.scm
;;; For an already downloaded and verified archive:
;;;   EVELIN_RELEASE_ARCHIVE=/absolute/path/evelin-v4.4.0-linux-x86_64-musl.tar.gz \
;;;     guix package -f packaging/guix/evelin.scm

(use-modules (guix packages)
             (guix base16)
             (guix gexp)
             (guix download)
             (guix build-system copy)
             ((guix licenses) #:prefix license:))

(define %archive-sha256
  (base32 "1pl9lsr00cpnvlklsp9335ayamv2mrkwl6yaxih4svcfx82caphb"))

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
         (sha256 %archive-sha256))))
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
        (add-before 'unpack 'verify-release-archive
          (lambda* (#:key source #:allow-other-keys)
            (call-with-output-file "archive.sha256"
              (lambda (port)
                (format port "~a  ~a~%"
                        #$(bytevector->base16-string %archive-sha256) source)))
            (unless (zero? (system* "sha256sum" "--check" "--status" "archive.sha256"))
              (error "release archive SHA-256 verification failed" source))
            (delete-file "archive.sha256")))
        (delete 'strip)
        (delete 'validate-runpath))))
  (supported-systems '("x86_64-linux"))
  (synopsis "Post-quantum transport client, server and export tools")
  (description
   "Evelin provides authenticated remote shells, file transfers, tunnels and
opt-in fixed exports.  Peers establish session keys with ML-KEM-1024,
authenticate with ML-DSA-87 and protect records with ChaCha20-Poly1305.  This package installs the static musl release binaries, the ev alias,
C static library and header, manual pages, and English and Brazilian Portuguese
guides.  It does not configure or start a server.  Fixed exports require Linux
with fully enforced Landlock ABI v3 and dedicated operator configuration.")
  (home-page "https://evelin.securityops.co")
  (license license:agpl3+))
