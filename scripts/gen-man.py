#!/usr/bin/env python3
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
import os, re, subprocess, sys, time
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target" / "release")
MAN_DIR = ROOT / "man"
MAN_DIR.mkdir(exist_ok=True)

# (binary, section, short description)
BINS = [
    ("evelin-server",          "8", "evelin post-quantum SSH-replacement daemon"),
    ("evelin-client",          "1", "evelin post-quantum client"),
    ("evelin-keygen",          "1", "generate evelin identity keys"),
    ("evelin-keyscan",         "1", "scan and pin a peer's host key"),
    ("evelin-agent",           "1", "evelin authentication agent"),
    ("evelin-multisig-verify", "1", "verify a multi-signed evelin release artifact"),
]

DATE = datetime.utcnow().strftime("%B %Y")

# Strip ANSI escapes that clap may emit when run on a TTY-like wrapper.
ANSI = re.compile(r"\x1b\[[0-9;]*m")

def run_help(bin_path: Path) -> str:
    try:
        out = subprocess.check_output([str(bin_path), "--help"],
                                      stderr=subprocess.STDOUT,
                                      env={**os.environ, "NO_COLOR": "1"})
        return ANSI.sub("", out.decode("utf-8", "replace"))
    except FileNotFoundError:
        return ""
    except subprocess.CalledProcessError as e:
        return ANSI.sub("", e.output.decode("utf-8", "replace"))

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

def render_mdoc(name: str, section: str, short_desc: str, parsed) -> str:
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
    out.append(f"{name} is part of the evelin v1.4.0 post-quantum secure communication suite.")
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
    written = 0
    for binary, section, desc in BINS:
        bp = BIN_DIR / binary
        help_text = run_help(bp)
        parsed = parse(help_text)
        page = render_mdoc(binary, section, desc, parsed)
        out_path = MAN_DIR / f"{binary}.{section}"
        out_path.write_text(page)
        print(f"  wrote {out_path}")
        written += 1
    print(f"generated {written} man pages")

if __name__ == "__main__":
    main()
