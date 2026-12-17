#!/usr/bin/env guile
!#
;;; SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
;;;
;;; hello.scm — Guile Scheme hello-evelin example.
;;;
;;;   guile -L .. examples/hello.scm /absolute/path/client.key /absolute/path/server-pins 127.0.0.1 22000

(use-modules (evelin sdk)
             (rnrs bytevectors)
             (ice-9 format))

(define (arg i default)
  (if (> (length (program-arguments)) i)
      (list-ref (program-arguments) i)
      default))

(when (< (length (program-arguments)) 3)
  (format (current-error-port) "usage: hello.scm <identity_path> <pin_list_path> [host] [port]~%")
  (exit 2))
(define identity (arg 1 #f))
(define known-hosts (arg 2 #f))
(define host     (arg 3 "127.0.0.1"))
(define port     (string->number (arg 4 "22000")))

(let ((abi (evelin-abi-version)))
  (format #t "hello-evelin (Guile SDK), libevelin ~a ABI v~a.~a~%"
          (evelin-libevelin-version) (car abi) (cdr abi)))

(define client (evelin-client-new identity))

(dynamic-wind
  (const #t)
  (lambda ()
    ;; Verified fingerprint list; the CLI address/fingerprint file is different.
    (evelin-client-known-hosts! client known-hosts)
    (let ((session (evelin-connect client host port)))
      (dynamic-wind
        (const #t)
        (lambda ()
          (let ((fp (evelin-peer-fingerprint session)))
            (format (current-error-port) "peer fingerprint: ")
            (let loop ((i 0))
              (when (< i (bytevector-length fp))
                (format (current-error-port) "~2,'0x" (bytevector-u8-ref fp i))
                (loop (+ i 1))))
            (newline (current-error-port)))
          (call-with-values
              (lambda () (evelin-run session "echo Quantum-secured!"))
            (lambda (stdout-bv exit-code)
              (let ((s (utf8->string stdout-bv)))
                (display s)
                (format #t "[exit=~a, ~a bytes]~%" exit-code (bytevector-length stdout-bv))
                (display "Protect the world!\n")
                (exit (if (zero? exit-code) 0 exit-code))))))
        (lambda () (evelin-session-close session)))))
  (lambda () (evelin-client-close client)))
