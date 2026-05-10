# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# Makefile for evelin Python SDK Sphinx docs.
#
# Targets:
#   html       Render to _build/html/
#   strict     Same as html with EVELIN_DOCS_STRICT=1 (warnings = errors)
#   clean      Remove _build/
#   serve      Build then serve _build/html/ on http://localhost:8001/

SPHINXBUILD ?= sphinx-build
SOURCEDIR   = .
BUILDDIR    = _build
PYTHON      ?= python3

.PHONY: help html strict clean serve

help:
	@echo "make html    — render HTML docs to $(BUILDDIR)/html/"
	@echo "make strict  — same, with warnings treated as errors"
	@echo "make clean   — remove $(BUILDDIR)/"
	@echo "make serve   — build then serve on :8001"

html:
	@$(SPHINXBUILD) -b html "$(SOURCEDIR)" "$(BUILDDIR)/html"

strict:
	@EVELIN_DOCS_STRICT=1 $(SPHINXBUILD) -W -b html "$(SOURCEDIR)" "$(BUILDDIR)/html"

clean:
	@rm -rf "$(BUILDDIR)"

serve: html
	@cd "$(BUILDDIR)/html" && $(PYTHON) -m http.server 8001
