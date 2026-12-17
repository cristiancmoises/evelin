<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Verification

This directory holds Evelin's protocol models, verification status, and
instructions for checking the symbolic models.

Português brasileiro: [`README.pt-BR.md`](README.pt-BR.md).

```
verification/
├── README.md                 (this file)
├── VERIFICATION_STATUS.md    (single source of truth: per-lemma/query status)
├── tamarin/
│   ├── evelin.spthy          (primary handshake and selected operations, 15 lemmas)
│   └── evelin-v2-negotiation.spthy (v2 negotiation — 6 lemmas)
├── proverif/
│   ├── evelin.pv             (primary handshake model — 10 queries)
│   └── evelin-v2-negotiation.pv (v2 negotiation — 4 queries)
└── reproducibility/
    └── verify.sh             (deterministic-build verifier)
```

> **Read `VERIFICATION_STATUS.md` first.** It records the model inventory,
> historical proof status, and the latest candidate-run result. The
> `formal_status` test checks model counts and selected status labels; it does
> not run a prover or validate proof receipts. The model files and actual
> solver output determine what was checked.

## Tamarin — primary handshake model (`tamarin/evelin.spthy`)

The 4.5.0 development model retains eleven protocol properties and one auxiliary lemma. Two
diagnostic claims and a server-side reachability control cover peers that
complete the same handshake. Eight of the eleven original properties come from the
original handshake and extension models. Three ask whether the key update,
agent channel and upload can each complete in the model. The v0.1 proof
record covers the first five lemmas on the historical theory.
[Inventory, model scope and candidate results](VERIFICATION_STATUS.md).

Run:

```bash
bash scripts/run-formal-models.sh tamarin
```

On 2026-11-24 UTC, Tamarin 1.10.0 with Maude 3.2 and 3.1 loaded both candidate theories.
The primary theory verified nine original protocol properties, the auxiliary
lemma, and the three additional lemmas for a matched handshake. It falsified the ratchet forward-secrecy and file-copy content-integrity
properties. Both runs
verified all six v2 lemmas, including agreement on the server traffic key,
identities and capability offers when the client receives the first
authenticated record. The reachability lemmas also verified that Finish
can remain undelivered and that an accepting server can remain silent.

[Per-model results and input hashes](tamarin/results-4.5.0-development.tsv).

Earlier individual runs, before the auxiliary lemma was added, verified five properties.
[Results, limits and model hash](tamarin/primary-lemmas-4.5.0-development.tsv).

Tamarin Prover ≥ 1.10 required. `--prove` attempts all lemmas
non-interactively. Turning a STATED lemma into PROVEN is done in
the `.forgejo/workflows/formal-models.yaml` CI job; update
`VERIFICATION_STATUS.md` with the run-log reference when you do.

## ProVerif — primary handshake model (`proverif/evelin.pv`)

The source declares **10 queries**. The labels and properties below follow
the query declarations and comments in the model. In a candidate run on
2026-11-24 UTC with ProVerif 2.05, all 10 primary-model queries returned
`true`. This is a symbolic result for this model and candidate input; it does
not prove the Rust implementation or the entire protocol implementation.

For reachability queries, `true` means the queried bad state was not
reachable in the model; for event correspondences, it means the stated
implication held. The labels below follow the source comments.

| Model label | Property checked by the declaration | Result history |
|---|---|---|
| Q1a | Client-finish event together with attacker knowledge of the c2s key | Returned `true` in the v4.5.0 candidate run |
| Q1b | Client-finish event together with attacker knowledge of the s2c key | Returned `true` in the v4.5.0 candidate run |
| Q2 | Client finish implies a matching server-sent event | Returned `true` in the v4.5.0 candidate run |
| Q3 | Server acceptance implies a matching client-start event | Returned `true` in the v4.5.0 candidate run |
| Q4 | Injective client-finish/server-sent correspondence | Returned `true` in the v4.5.0 candidate run |
| Q5 | Injective server-accept/client-start correspondence | Returned `true` in the v4.5.0 candidate run |
| Q6 | Server-accept event together with attacker knowledge of the c2s key | Returned `true` in the v4.5.0 candidate run |
| Q7 | Server-accept event together with attacker knowledge of the s2c key | Returned `true` in the v4.5.0 candidate run |
| Q8a | Detects disagreement on the c2s key when both endpoint events occur | Returned `true` in the v4.5.0 candidate run |
| Q8b | Detects disagreement on the s2c key when both endpoint events occur | Returned `true` in the v4.5.0 candidate run |

The first eight queries were checked in the historical v0.1 ceremony. Q8a
and Q8b are the two key-agreement queries present in the current file; the
file does **not** declare ProVerif queries for ratchet forward secrecy,
agent binding, or file-copy integrity. Those properties appear only in a
trailing comment describing intended future modeling. Do not count them as
queries or describe them as checked by this model.

Run the canonical harness for both ProVerif models:

```bash
bash scripts/run-formal-models.sh proverif
```

To run the primary model directly:

```bash
proverif verification/proverif/evelin.pv
```

ProVerif 2.05 returned `true` for all 14 queries. In v2 the signed hello
binds both offers to the authorized signer and the same partial transcript.
Each first authenticated server record corresponds to a distinct verification
of Finish with the same session binding. Capability offers may vary or
repeat across connections. [Query results](proverif/results-4.5.0-development.tsv).

The control in `scripts/tests/test_proverif_cipher.py` also checks the
earlier claim that preparing Finish already implied server acceptance. It
requires the verifier to return `false`. When the server verifies Finish
but sends no record, the client has authenticated the hello and still
awaits confirmation. In the Rust client, `-v` exposes both observations.

The v2 model now lets anyone holding the matching key decrypt the payload.
Q3 still returned `true`: the symbolic network observer could not recover
`secretMsg` under the modeled session key. In a separate cipher test, the
message was recoverable with the matching key and remained secret with an
unrelated key. This tests ideal encryption, not record nonces, associated
data, rekeying or the Rust cipher implementation.
Run the control with `python3 scripts/tests/test_proverif_cipher.py`.
See [the current status and limitations](VERIFICATION_STATUS.md).

## Historical status at the v0.1.0 release

At v0.1.0, the models shipped without verifier output bundled in the
repository for two historical reasons:

1. The build environment used for v0.1.0 did not have Tamarin or
   ProVerif installed; we shipped the models rather than block on
   tooling.
2. We want operators with their own copies of the verifiers to
   produce their own outputs, rather than trusting a precomputed
   "verified" stamp from us.

A `false` reachability result may indicate a bad state reachable in the
abstraction; `cannot be proved` is inconclusive and is not by itself a
counterexample. Review the complete solver output and model assumptions before
drawing conclusions. Report security-relevant findings through `SECURITY.md`.

## Reproducible builds

```bash
bash verification/reproducibility/verify.sh
```

Performs two clean release builds of the workspace and compares
SHA-256 of the resulting binaries. Identical hashes are required;
the script exits non-zero on mismatch. See the script for the
deterministic flags used.

## Modeling assumptions (read before treating these as proofs)

Every protocol model abstracts. The Evelin models abstract the
following primitives as ideal:

- **ML-KEM-1024.** The models use an abstract KEM and a perfect
  decapsulation equation. They do not model the lattice construction or
  decryption-failure behavior, and do not independently establish ML-KEM's
  computational security.

- **ML-DSA-87.** The models use symbolic signature operations. They do not
  verify the concrete ML-DSA implementation or establish its computational
  unforgeability.

- **HKDF-SHA-512.** The models treat key derivation as an uninterpreted
  function (with no equational theory in Tamarin and a one-way function in
  the ProVerif model). They do not prove the concrete HKDF implementation's
  properties.

- **Network adversary.** Modeled as Dolev-Yao: full control of the
  network, no control of compromised long-term keys (modeled
  separately via explicit reveal events).

What the models do *not* prove:

- Side-channel resistance (timing, cache, power) — these are
  outside symbolic verification; addressed by the implementation's
  use of constant-time primitives from RustCrypto.
- Implementation correctness — bugs in the Rust code are not
  caught by these models. That's what fuzzing, MIRI, and test
  suites are for.
- Behavior under quantum adversaries — the models use a classical
  Dolev-Yao attacker and do not analyze quantum algorithms. The selection
  of post-quantum primitives is a separate cryptographic design choice; the
  symbolic result does not independently establish their quantum security.

These caveats are stated explicitly because a model that is
silently abstract is worse than no model at all — the value of the
proof is exactly equal to the honesty of its assumptions.
