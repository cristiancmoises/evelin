;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Build without changing a profile:
;;;   EVELIN_GUIX_SOURCE=/absolute/frozen/source.tar.gz \
;;;     guix build -L packaging/guix -f packaging/guix/source.scm
(use-modules (evelin packages))
evelin
