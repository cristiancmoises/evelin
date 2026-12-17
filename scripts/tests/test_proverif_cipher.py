# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Check the v2 payload cipher, signed hello and session confirmation."""

import re
import subprocess
import tempfile
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[2]
    source = (root / "verification/proverif/evelin-v2-negotiation.pv").read_text()
    declarations, process = source.split("\nprocess\n")
    if not process.strip():
        raise ValueError("missing main process")
    # Use the same constructor as the client's payload output. Do not give the
    # test a separate decryption rule: removing the model rule must fail here.
    (cipher,) = re.findall(r"out\(c, (\w+)\(secretMsg, sk\)\);", declarations)
    with tempfile.TemporaryDirectory() as directory:
        fixture = Path(directory) / "cipher.pv"
        for disclosed, expected in [("k", "false"), ("other", "true")]:
            fixture.write_text(
                f"{declarations}\nprocess\n"
                "    new k: bitstring; new other: bitstring;\n"
                f"    out(c, ({cipher}(secretMsg, k), {disclosed}))\n"
            )
            run = subprocess.run(
                ["proverif", str(fixture)],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if run.returncode:
                raise SystemExit(
                    f"ProVerif rejected the cipher fixture (exit {run.returncode})"
                )
            verdicts = re.findall(
                r"^RESULT not attacker\(secretMsg\[\]\) is (true|false)\.$",
                run.stdout,
                re.MULTILINE,
            )
            if verdicts != [expected]:
                raise SystemExit(
                    f"cipher control ({disclosed}): expected {expected}, got {verdicts}"
                )
        reply = "out(c, senc(payload, serverKey))."
        finish = "out(c, (L_FIN, sigC));"
        if declarations.count(reply) != 1:
            raise ValueError("expected exactly one first record output from the server")
        if declarations.count(finish) != 1:
            raise ValueError("expected exactly one Finish output from the client")
        # Check each observation is reachable at the intended stage. Dropping
        # Finish keeps the signed hello, while a silent server can verify Finish.
        queries = (
            "\nquery cc: caps, cs: caps; "
            "event(FinishPrepared(cc, cs)) ==> event(ServerAccepted(cc, cs)).\n"
            "query cc: caps, cs: caps; event(FinishPrepared(cc, cs)).\n"
            "query s: pkey, t: bitstring, cc: caps, cs: caps; "
            "event(AuthenticatedHello(s, t, cc, cs)).\n"
            "query binding: bitstring, cc: caps, cs: caps; "
            "event(VerifiedFinish(binding, cc, cs)).\n"
            "query binding: bitstring, cc: caps, cs: caps; "
            "event(FirstServerRecord(binding, cc, cs)).\n"
        )
        for case, model, finish_unreachable, record_unreachable in [
            ("reply", declarations, "false", "false"),
            ("silent", declarations.replace(reply, "0."), "false", "true"),
            ("undelivered Finish", declarations.replace(finish, ""), "true", "true"),
        ]:
            fixture.write_text(model + queries + "process\n" + process)
            run = subprocess.run(
                ["proverif", "-set", "traceDisplay", "none", str(fixture)],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            results = re.findall(
                r"^RESULT not event\((AuthenticatedHello|FinishPrepared|VerifiedFinish|FirstServerRecord)\(.*\)\) "
                r"is (true|false)\.$",
                run.stdout,
                re.MULTILINE,
            )
            expected = [
                ("AuthenticatedHello", "false"),
                ("FinishPrepared", "false"),
                ("VerifiedFinish", finish_unreachable),
                ("FirstServerRecord", record_unreachable),
            ]
            if sorted(results) != sorted(expected):
                raise SystemExit(
                    f"{case} server reachability: expected {expected}, got {results}"
                )
            agreements = re.findall(
                r"^RESULT event\(AuthenticatedHello\(([^()]+)\)\) ==> "
                r"event\(SignedHello\(\1\)\) is (true|false)\.$",
                run.stdout,
                re.MULTILINE,
            )
            if [verdict for _, verdict in agreements] != ["true"]:
                raise SystemExit(f"{case}: signed hello correspondence failed")
            # The original early-acceptance claim must still fail, even with
            # a responsive server. Merely preparing Finish cannot confirm it.
            early = re.findall(
                r"^RESULT event\(FinishPrepared\(([^()]+)\)\) ==> "
                r"event\(ServerAccepted\(\1\)\) is (true|false)\.$",
                run.stdout,
                re.MULTILINE,
            )
            if [verdict for _, verdict in early] != ["false"]:
                raise SystemExit(
                    f"{case}: failed to distinguish Finish from acceptance"
                )
    print("v2 cipher: matching key opens the payload; an unrelated key does not")
    print("v2 session: the first authenticated server record is reachable")
    print("v2 silent server: Finish is verified and the client stays unconfirmed")
    print(
        "v2 early acceptance: preparing Finish does not imply prior server acceptance"
    )
    print(
        "v2 undelivered Finish: the signed hello is authenticated before server acceptance"
    )


if __name__ == "__main__":
    main()
