;;; SPDX-License-Identifier: AGPL-3.0-or-later

(define-module (evelin services)
  #:use-module (gnu services)
  #:use-module (gnu services base)
  #:use-module (gnu services shepherd)
  #:use-module (gnu system shadow)
  #:use-module (gnu packages admin)
  #:use-module (guix gexp)
  #:use-module (guix records)
  #:use-module (evelin packages)
  #:export (evelin-configuration evelin-configuration? evelin-service-type))

(define-record-type* <evelin-configuration> evelin-configuration
                     make-evelin-configuration
  evelin-configuration?
  (package
    evelin-configuration-package
    (default evelin))
  ;; Operator-managed host file.  It is never copied into the store.
  (config-file evelin-configuration-config-file
               (default "/etc/evelin/server.toml"))
  (state-directory evelin-configuration-state-directory
                   (default "/var/lib/evelin"))
  ;; Disable for a dedicated fixed-export instance, whose identity must be
  ;; provisioned and verified independently before the service is enabled.
  (initialize-identity? evelin-configuration-initialize-identity?
                        (default #t))
  (auto-start? evelin-configuration-auto-start?
               (default #f))
  (log-file evelin-configuration-log-file
            (default "/var/log/evelin.log")))

(define (evelin-accounts config)
  "Create a dedicated unprivileged service account for CONFIG."
  (list (user-group
          (name "evelin")
          (system? #t))
        (user-account
          (name "evelin")
          (group "evelin")
          (system? #t)
          (comment "Evelin server")
          (home-directory (evelin-configuration-state-directory config))
          (shell (file-append shadow "/sbin/nologin")))))

(define (evelin-activation config)
  "Create CONFIG's state directory without creating identities or editing config."
  (let ((directory (evelin-configuration-state-directory config)))
    (with-imported-modules '((guix build utils))
                           #~(begin
                               (use-modules (guix build utils))
                               (when (and (file-exists? #$directory)
                                          (not (eq? 'directory
                                                    (stat:type (lstat #$directory)))))
                                 (error "Evelin state path is not a directory"
                                  #$directory))
                               (mkdir-p #$directory)
                               (chown #$directory
                                      (passwd:uid (getpw "evelin"))
                                      (group:gid (getgr "evelin")))
                               (chmod #$directory #o700)))))

(define (evelin-start-program config)
  "Return CONFIG's runtime launcher; no secret is generated during a build."
  (let* ((package
           (evelin-configuration-package config))
         (config-file (evelin-configuration-config-file config))
         (initialize? (evelin-configuration-initialize-identity? config)))
    (program-file "evelin-start"
                  #~(begin
                      (umask #o77)
                      ;; The server validates its configuration before --init creates a
                      ;; missing key, and refuses --init for a fixed-export instance.
                      (unless (file-exists? #$config-file)
                        (error
                         "Provision the Evelin server configuration first"
                         #$config-file))
                      (apply execl
                             #$(file-append package "/bin/evelin-server")
                             "evelin-server"
                             "--config"
                             #$config-file
                             (if #$initialize?
                                 '("--init")
                                 '()))))))

(define (evelin-shepherd-service config)
  "Return the optional unprivileged Shepherd service for CONFIG."
  (list (shepherd-service (provision '(evelin))
                          (requirement '(networking user-processes))
                          (documentation
                           "Run the Evelin remote access server.")
                          (auto-start? (evelin-configuration-auto-start?
                                        config))
                          (start #~(make-forkexec-constructor (list #$(evelin-start-program
                                                                       config))
                                                              #:user "evelin"
                                                              #:group "evelin"
                                                              #:directory #$(evelin-configuration-state-directory
                                                                             config)
                                                              #:log-file #$(evelin-configuration-log-file
                                                                            config)))
                          (stop #~(make-kill-destructor)))))

(define evelin-service-type
  (service-type (name 'evelin)
                (extensions (list (service-extension
                                   shepherd-root-service-type
                                   evelin-shepherd-service)
                                  (service-extension account-service-type
                                                     evelin-accounts)
                                  (service-extension activation-service-type
                                                     evelin-activation)))
                (default-value (evelin-configuration))
                (description
                 "Provide an optional Evelin server running as its own unprivileged account.
An operator-managed configuration and authorized keys must be provisioned first.
The service is not automatically started by default.  Its first manual start
can create a private per-machine identity in its mode-0700 state directory.")))
