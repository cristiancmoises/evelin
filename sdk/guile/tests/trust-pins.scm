;;; SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
;;; Run in a writable scratch directory against a separately built libevelin:
;;; EVELIN_LIB=/absolute/path/libevelin.so guile -L /absolute/tree/sdk/guile /absolute/tree/sdk/guile/tests/trust-pins.scm

(use-modules (evelin sdk)
             (system foreign)
             (rnrs bytevectors)
             (ice-9 ftw)
             (ice-9 format)
             (srfi srfi-64))

(define root
  (mkdtemp (string-append (or (getenv "TMPDIR") "/tmp") "/trust-pins-XXXXXX")))
(define pin (make-string 64 #\a))

(define (pin-file name contents)
  (let ((path (string-append root "/" name)))
    (call-with-output-file path
      (lambda (port) (display contents port)))
    path))

;; Allocate a real C client without loading any private identity. Trust-file
;; configuration requires neither a key nor a network connection.
((@@ (evelin sdk) ensure-init!))
(define client
  (let ((out (make-bytevector (sizeof '*) 0)))
    (unless (zero? ((@@ (evelin sdk) %client-new) (bytevector->pointer out)))
      (error "Unable to allocate test client"))
    (make-pointer (bytevector-uint-ref out 0 (native-endianness) (sizeof '*)))))

(define (load-error-status path)
  (catch #t
    (lambda () (evelin-client-known-hosts! client path) #f)
    (lambda (key . args)
      (string-contains (format #f "~s" args) "status=8"))))

(test-begin "trust-pins")
(define runner (test-runner-current))
(dynamic-wind
  (lambda () #t)
  (lambda ()
    (test-assert "public setter accepts standalone hex pins with comments"
      (begin
        (evelin-client-known-hosts!
          client (pin-file "valid" (string-append "# peer\n\n" pin " # verified\n")))
        #t))
    (test-assert "empty list is a verification error"
      (load-error-status (pin-file "empty" "# no pins\n")))
    (test-assert "a malformed line invalidates otherwise valid pins"
      (load-error-status (pin-file "mixed" (string-append pin "\ninvalid\n"))))
    (test-assert "CLI address/fingerprint entries are not SDK pin lists"
      (load-error-status (pin-file "cli" (string-append "example.invalid:22000 " pin "\n"))))
    (test-error "embedded NUL in a path is rejected" #t
      (evelin-client-known-hosts!
        client (string-append root "/valid" (string (integer->char 0)) "ignored")))
    (test-assert "valid pins can still be configured after rejected updates"
      (begin
        (evelin-client-known-hosts! client (string-append root "/valid"))
        #t)))
  (lambda ()
    (evelin-client-close client)
    (for-each (lambda (name) (delete-file (string-append root "/" name)))
              '("valid" "empty" "mixed" "cli"))
    (rmdir root)))
(test-end "trust-pins")
(exit (if (zero? (test-runner-fail-count runner)) 0 1))
