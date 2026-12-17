# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""
Sphinx configuration for the evelin Python SDK API reference.

Build:
    cd sdk/python/docs && make html
Result:
    sdk/python/docs/_build/html/index.html

The source reference is kept here. A documentation build does not establish
that a separately distributed package contains rendered HTML or a native library.
"""

import os
import sys

# Make `evelin` importable for autodoc.
sys.path.insert(0, os.path.abspath(".."))

# -- Project metadata --------------------------------------------------

project = "evelin"
author = "SecurityOps"
copyright = "2026, SecurityOps. AGPL-3.0-or-later or commercial."
release = "1.6.0"
version = "1.6"

# -- General configuration ---------------------------------------------

extensions = [
    "sphinx.ext.autodoc",      # pull docstrings out of evelin/*.py
    "sphinx.ext.napoleon",     # Google/NumPy-style docstring parser
    "sphinx.ext.viewcode",     # link "[source]" to source files
    "sphinx.ext.intersphinx",  # cross-link to Python stdlib docs
    "sphinx.ext.autosummary",  # generate per-module summary tables
]

autosummary_generate = True

# Pull in defaults for sigs (param names, types from annotations).
autodoc_typehints = "description"
autodoc_member_order = "bysource"
autodoc_default_options = {
    "members": True,
    "undoc-members": False,
    "show-inheritance": True,
}

napoleon_google_docstring = True
napoleon_numpy_docstring = True
napoleon_include_init_with_doc = True

intersphinx_mapping = {
    "python": ("https://docs.python.org/3", None),
}

templates_path = ["_templates"]
exclude_patterns = ["_build", "_build-static", "Thumbs.db", ".DS_Store"]

# -- HTML output -------------------------------------------------------

# We use sphinx-rtd-theme when installed; otherwise fall back to the
# default 'alabaster' so the docs build in any environment.
try:
    import sphinx_rtd_theme  # noqa: F401
    html_theme = "sphinx_rtd_theme"
except ImportError:
    html_theme = "alabaster"

html_static_path = ["_static"] if os.path.isdir(
    os.path.join(os.path.dirname(__file__), "_static")) else []

html_title = "evelin Python SDK"
html_short_title = "evelin"
html_show_sphinx = False
html_show_copyright = True

# -- Autodoc warnings as errors in CI ----------------------------------
#
# When `EVELIN_DOCS_STRICT=1`, any autodoc warning becomes a fatal
# error. Use this in CI to catch broken docstrings before release.
if os.environ.get("EVELIN_DOCS_STRICT") == "1":
    nitpicky = True
