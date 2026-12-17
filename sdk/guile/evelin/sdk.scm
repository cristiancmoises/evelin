;;; SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
;;;
;;; (evelin sdk) — Guile Scheme SDK for the evelin post-quantum
;;; secure communication protocol.
;;;
;;; Uses Guile's built-in dynamic-FFI (no C extension to compile).
;;; Library lookup: EVELIN_LIB env var, then libevelin.so / .dylib /
;;; .dll on the standard ld search path.
;;;
;;; Quick start:
;;;
;;;   (use-modules (evelin sdk))
;;;   (define c (evelin-client-new "/home/me/.evelin/id"))
;;;   (evelin-client-known-hosts! c "/home/me/.evelin/server-pins")
;;;   (define s (evelin-connect c "localhost" 22000))
;;;   (define-values (stdout exit-code) (evelin-run s "echo Quantum-secured!"))
;;;   (display stdout)
;;;   (evelin-session-close s)
;;;   (evelin-client-close c)

(define-module (evelin sdk)
  #:use-module (system foreign)
  #:use-module (rnrs bytevectors)
  #:use-module (ice-9 format)
  #:use-module (ice-9 threads)
  #:export (evelin-version
            evelin-libevelin-version
            evelin-abi-version
            evelin-client-new
            evelin-client-close
            evelin-client-known-hosts!
            evelin-connect
            evelin-session-close
            evelin-cancel
            evelin-peer-fingerprint
            evelin-run))

(define evelin-version "1.4.0")

;; --- Library loading ---------------------------------------------------

(define %evelin-lib
  (or (let ((p (getenv "EVELIN_LIB"))) (and p (dynamic-link p)))
      (false-if-exception (dynamic-link "libevelin"))
      (false-if-exception (dynamic-link "libevelin.so"))
      (false-if-exception (dynamic-link "libevelin.so.1"))
      (false-if-exception (dynamic-link "libevelin.dylib"))
      (error "libevelin not found; set EVELIN_LIB")))

(define (%fn name return-type . arg-types)
  (pointer->procedure return-type
                      (dynamic-func name %evelin-lib)
                      arg-types))

;; --- FFI bindings ------------------------------------------------------

(define %abi-version  (%fn "evln_abi_version" uint32))
(define %ver-string   (%fn "evln_version_string" '*))
(define %strerror     (%fn "evln_strerror" '* int))
(define %init         (%fn "evln_init" int))
(define %shutdown     (%fn "evln_shutdown" void))

(define %client-new   (%fn "evln_client_new" int '*))
(define %client-free  (%fn "evln_client_free" void '*))
(define %client-load-identity (%fn "evln_client_load_identity" int '* '*))
(define %client-known-hosts   (%fn "evln_client_known_hosts" int '* '*))

(define %connect      (%fn "evln_connect" int '* '* uint16 uint32 '*))
(define %session-free (%fn "evln_session_free" void '*))
(define %cancel       (%fn "evln_cancel" void '*))
(define %peer-fp      (%fn "evln_session_peer_fingerprint" int '* '* size_t '*))
(define %run          (%fn "evln_session_run" int '* '* '* size_t '* '*))

;; --- ABI guard + lazy init --------------------------------------------

(let* ((abi (%abi-version))
       (major (logand (ash abi -16) #xFFFF)))
  (unless (= major 1)
    (error (format #f "libevelin ABI mismatch: SDK v1.x, library v~a.~a"
                   major (logand abi #xFFFF)))))

(define %init-done? #f)
(define %init-mutex (make-mutex))

(define (ensure-init!)
  (unless %init-done?
    (with-mutex %init-mutex
      (unless %init-done?
        (let ((rc (%init)))
          (unless (= rc 0)
            (error (format #f "evln_init: ~a" (errstr rc)))))
        (set! %init-done? #t)))))

(define (errstr rc)
  (pointer->string (%strerror rc)))

(define (check rc ctx)
  (unless (= rc 0)
    (error (format #f "~a: ~a (status=~a)" ctx (errstr rc) rc))))

(define (evelin-libevelin-version)
  (pointer->string (%ver-string)))

(define (evelin-abi-version)
  (let ((abi (%abi-version)))
    (cons (logand (ash abi -16) #xFFFF) (logand abi #xFFFF))))

;; --- Public API -------------------------------------------------------

(define (evelin-client-new identity-path)
  "Construct a client and load identity from PATH. Returns an opaque handle."
  (ensure-init!)
  (let* ((out (make-bytevector (sizeof '*) 0))
         (out-ptr (bytevector->pointer out))
         (rc (%client-new out-ptr)))
    (check rc "client_new")
    (let* ((handle-bytes (bytevector->pointer out))
           (handle (make-pointer
                    (bytevector-uint-ref out 0 (native-endianness) (sizeof '*)))))
      (check (%client-load-identity handle (string->pointer identity-path))
             (format #f "load_identity(~s)" identity-path))
      handle)))

(define (evelin-client-close client)
  "Free a client handle. Do not use or free it again afterward."
  (when client (%client-free client)))

(define (evelin-client-known-hosts! client path)
  "Load the required server fingerprint list from PATH.
Each non-comment UTF-8 line is one independently verified 64-hex fingerprint;
blank lines and # comments are allowed. This is not the CLI address/pin file.
An empty or malformed list raises an error and preserves previous valid pins."
  (when (string-index path (integer->char 0))
    (error "known_hosts: path contains a NUL character"))
  (check (%client-known-hosts client (string->pointer path "UTF-8"))
         (format #f "known_hosts(~s)" path)))

(define (evelin-connect client host port . rest)
  "Connect to HOST:PORT with configured server pins.
The optional fourth positional argument is a deadline in milliseconds
(default 10000), covering name resolution, dialing and the entire handshake.
Zero disables this deadline; it does not impose a command execution timeout."
  (let ((timeout-ms (if (pair? rest) (car rest) 10000))
        (out (make-bytevector (sizeof '*) 0)))
    (check (%connect client (string->pointer host) port timeout-ms
                     (bytevector->pointer out))
           (format #f "connect(~a:~a)" host port))
    (make-pointer
     (bytevector-uint-ref out 0 (native-endianness) (sizeof '*)))))

(define (evelin-session-close session)
  "Free a session handle. Do not use or free it again afterward."
  (when session (%session-free session)))

(define (evelin-cancel session)
  "Cancel any in-flight op on the session. Thread-safe."
  (when session (%cancel session)))

(define (evelin-peer-fingerprint session)
  "Return the 32-byte ML-DSA-87 peer identity fingerprint as a bytevector."
  (let* ((buf (make-bytevector 32 0))
         (written (make-bytevector (sizeof size_t) 0)))
    (check (%peer-fp session (bytevector->pointer buf) 32
                     (bytevector->pointer written))
           "peer_fingerprint")
    buf))

(define* (evelin-run session cmd #:optional (capacity (* 1024 1024)))
  "Execute CMD; return (values STDOUT-BYTES EXIT-CODE).
Drain all output but retain only CAPACITY bytes (default 1 MiB).
Excess output is discarded; the ABI does not report truncation."
  (let* ((buf (make-bytevector capacity 0))
         (written (make-bytevector (sizeof size_t) 0))
         (exit-bv (make-bytevector 4 0)))
    (check (%run session (string->pointer cmd)
                 (bytevector->pointer buf) capacity
                 (bytevector->pointer written) (bytevector->pointer exit-bv))
           (format #f "run(~s)" cmd))
    (let* ((n (bytevector-uint-ref written 0 (native-endianness) (sizeof size_t)))
           (out (make-bytevector n 0))
           (exit (bytevector-s32-ref exit-bv 0 (native-endianness))))
      (bytevector-copy! buf 0 out 0 n)
      (values out exit))))
