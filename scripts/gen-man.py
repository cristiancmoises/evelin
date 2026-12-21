#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Generate Unix man pages for all evelin binaries.

Strategy: invoke each binary with `--help`, parse the clap-formatted
output, and emit mdoc(7) man pages. This is a pragmatic alternative
to compile-time clap_mangen integration (which requires extracting
the clap::Command definition into a separate crate); it produces
high-quality man pages without touching binary source code.

Output: man/<bin>.<section> for each binary listed below, plus
the hand-written evelin.conf.5 (kept under man/ already).

Usage:
    python3 scripts/gen-man.py [target/release]
"""
import os, re, selectors, signal, subprocess, sys, tempfile, time, tomllib
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "target" / "release"
MAN_DIR = ROOT / "man"

# (binary, section, short description)
BINS = [
    ("evelin-server",          "8", "evelin post-quantum SSH-replacement daemon"),
    ("evelin-client",          "1", "evelin post-quantum client"),
    ("evelin-keygen",          "1", "generate evelin identity keys"),
    ("evelin-keyscan",         "1", "display a server public-key fingerprint"),
    ("evelin-agent",           "1", "evelin authentication agent"),
    ("evelin-multisig-verify", "1", "verify a multi-signed evelin release artifact"),
]

DATE = datetime.now(timezone.utc).strftime("%B %Y")
PRODUCER_TIMEOUT = 10.0
VERSION_OUTPUT_LIMIT = 4096
HELP_OUTPUT_LIMIT = 1024 * 1024

# Strip ANSI escapes that clap may emit when run on a TTY-like wrapper.
ANSI = re.compile(r"\x1b\[[0-9;]*m")

def run_producer(bin_path: Path, argument: str, output_limit: int) -> str:
    """Bound combined stdout/stderr, pipe lifetime and producer exit on Unix."""
    command = [str(bin_path), argument]
    deadline = time.monotonic() + PRODUCER_TIMEOUT
    process = subprocess.Popen(command, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True,
                               env={**os.environ, "NO_COLOR": "1"})
    output = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"{bin_path} {argument}: producer deadline exceeded")
                for key, _ in selector.select(remaining):
                    # One sentinel byte detects excess without an unbounded read.
                    block = os.read(key.fileobj.fileno(), min(65536, output_limit + 1 - len(output)))
                    if not block:
                        selector.unregister(key.fileobj)
                        continue
                    output.extend(block)
                    if len(output) > output_limit:
                        raise ValueError(f"{bin_path} {argument}: output limit exceeded")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"{bin_path} {argument}: producer deadline exceeded")
        try:
            code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as error:
            raise TimeoutError(f"{bin_path} {argument}: producer deadline exceeded") from error
        if code:
            raise subprocess.CalledProcessError(code, command, output=bytes(output))
    finally:
        # Descendants can retain the pipe after the producer exits. Terminate
        # only this private process group, including on timeout or excess output.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.stdout.close()
        process.wait(timeout=1)
    return ANSI.sub("", output.decode("utf-8", "replace"))

def run_help(bin_path: Path) -> str:
    return run_producer(bin_path, "--help", HELP_OUTPUT_LIMIT)

def parse(help_text: str):
    """Crudely parse clap --help into sections we can mdoc-render."""
    lines = help_text.splitlines()
    head_desc = ""
    usage = ""
    options = []
    args = []
    cur_section = None
    cur_arg = None

    for line in lines:
        stripped = line.strip()
        if not stripped:
            cur_arg = None
            continue
        if stripped.startswith("Usage:"):
            usage = stripped.removeprefix("Usage:").strip()
            cur_section = None
            continue
        if stripped == "Options:" or stripped == "OPTIONS":
            cur_section = "options"; continue
        if stripped == "Arguments:" or stripped == "ARGUMENTS":
            cur_section = "args"; continue
        if stripped == "Commands:" or stripped == "Subcommands:" or stripped == "SUBCOMMANDS":
            cur_section = "subs"; continue

        if cur_section is None and not head_desc:
            # First non-Usage block before Options: short description.
            head_desc += stripped + " "
        elif cur_section == "options":
            # Detect new option line: starts with "  -" or "      --".
            if line.startswith("  -") or line.startswith("      --"):
                # parse the flag spec (everything before two spaces, then desc)
                m = re.match(r"\s+(.+?)\s{2,}(.*)$", line)
                if m:
                    flag, desc = m.group(1), m.group(2)
                    options.append([flag, desc.strip()])
                    cur_arg = options[-1]
            elif cur_arg and line.startswith("          "):
                cur_arg[1] += " " + stripped
        elif cur_section == "args":
            if line.startswith("  ") and not line.startswith("    "):
                m = re.match(r"\s+(\S+)\s+(.*)$", line)
                if m:
                    args.append([m.group(1), m.group(2).strip()])
                    cur_arg = args[-1]
            elif cur_arg and line.startswith("    "):
                cur_arg[1] += " " + stripped

    return {
        "desc": head_desc.strip(),
        "usage": usage,
        "options": options,
        "args": args,
    }

def escape(s: str) -> str:
    """Escape a string for inclusion in mdoc body text."""
    s = s.replace("\\", "\\\\")
    # Hyphens at start of line become em-dashes in roff; escape them.
    return s

def render_mdoc(name: str, section: str, short_desc: str, parsed, version: str) -> str:
    out = []
    out.append(f".Dd {DATE}")
    out.append(f".Dt {name.upper()} {section}")
    out.append(".Os")
    out.append(".Sh NAME")
    out.append(f".Nm {name}")
    out.append(f".Nd {escape(short_desc)}")
    out.append(".Sh SYNOPSIS")
    if parsed["usage"]:
        out.append(f".Nm")
        # convert e.g. "evelin-client [OPTIONS] <COMMAND>" → arg form
        u = parsed["usage"].split(maxsplit=1)
        if len(u) > 1:
            out.append(f".Op {escape(u[1])}")
    else:
        out.append(f".Nm")
        out.append(".Op options")
    out.append(".Sh DESCRIPTION")
    desc = parsed["desc"] or short_desc
    out.append(escape(desc))
    out.append(".Pp")
    out.append(f"{name} is part of the evelin v{version} post-quantum secure communication suite.")
    out.append("It uses ML-KEM-1024 for key encapsulation and ML-DSA-87 for")
    out.append("digital signatures, both at NIST security level 5.")

    if parsed["args"]:
        out.append(".Sh ARGUMENTS")
        out.append(".Bl -tag -width Ds")
        for arg, desc in parsed["args"]:
            out.append(f".It {escape(arg)}")
            out.append(escape(desc))
        out.append(".El")

    if parsed["options"]:
        out.append(".Sh OPTIONS")
        out.append(".Bl -tag -width Ds")
        for flag, desc in parsed["options"]:
            out.append(f".It {escape(flag)}")
            out.append(escape(desc))
        out.append(".El")

    out.append(".Sh EXIT STATUS")
    out.append(".Ex -std")

    out.append(".Sh ENVIRONMENT")
    out.append(".Bl -tag -width Ds")
    out.append(".It Ev EVELIN_LIB")
    out.append("Override library path for SDK consumers.")
    out.append(".It Ev RUST_LOG")
    out.append("Standard tracing-subscriber filter.")
    out.append(".El")

    out.append(".Sh SECURITY")
    out.append("evelin uses post-quantum cryptography (ML-KEM-1024 + ML-DSA-87).")
    out.append("Identity files are read-only by owner; the daemon refuses to")
    out.append("start if mode is broader than 0600. See evelin.conf(5) for")
    out.append("the operator security model.")

    out.append(".Sh SEE ALSO")
    others = [f"{b}({s})" for b, s, _ in BINS if b != name]
    others.append("evelin.conf(5)")
    out.append(".Xr " + " ,\n.Xr ".join(o.split("(")[0] + " " + o.split("(")[1].rstrip(")") for o in sorted(others)))

    out.append(".Sh STANDARDS")
    out.append("FIPS 203 (ML-KEM); FIPS 204 (ML-DSA); RFC 9106 (Argon2).")

    out.append(".Sh HISTORY")
    out.append("Protocol v1 first appeared in evelin 1.0.0.")

    out.append(".Sh AUTHORS")
    out.append(".An SecurityOps Aq Mt sac@securityops.co")

    out.append(".Sh BUGS")
    out.append("Report at mailto:sac@securityops.co .")
    return "\n".join(out) + "\n"

def main():
    bin_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else BIN_DIR
    version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    pages = []
    for binary, section, desc in BINS:
        bp = bin_dir / binary
        reported = run_producer(bp, "--version", VERSION_OUTPUT_LIMIT).strip()
        if reported != f"{binary} {version}":
            raise ValueError(f"{bp}: version mismatch: expected {binary} {version}, got {reported!r}")
        help_text = run_help(bp)
        parsed = parse(help_text)
        if not parsed["usage"]:
            raise ValueError(f"{bp}: --help did not contain a Usage line")
        page = render_mdoc(binary, section, desc, parsed, version)
        pages.append((f"{binary}.{section}", page))

    MAN_DIR.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".gen-man-", dir=MAN_DIR) as temporary:
        staged = Path(temporary)
        for filename, page in pages:
            (staged / filename).write_text(page, encoding="utf-8")
        # Each replacement is atomic; the six-page set is not one transaction.
        for filename, _ in pages:
            out_path = MAN_DIR / filename
            (staged / filename).replace(out_path)
            print(f"  wrote {out_path}")
    print(f"generated {len(pages)} man pages")

if __name__ == "__main__":
    main()
