<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Verification

This directory holds the artifacts for verifying claims made about
Evelin v0.1's protocol design.

```
verification/
├── README.md                 (this file)
├── VERIFICATION_STATUS.md    (single source of truth: per-lemma/query status)
├── tamarin/
│   └── evelin.spthy          (primary handshake model — 8 lemmas)
├── proverif/
│   └── evelin.pv             (primary handshake model — 10 queries)
└── reproducibility/
    └── verify.sh             (deterministic-build verifier)
```

> **Read `VERIFICATION_STATUS.md` first.** It is the authoritative,
> machine-checked (by `evelin-core`'s `formal_status` test)
> inventory of which lemmas/queries are PROVEN vs merely STATED.
> This file is a human overview; where they disagree, the manifest
> and the model files win.

## Tamarin — primary handshake model (`tamarin/evelin.spthy`)

The primary model has **8 lemmas**. The **5 v0.1 lemmas were
machine-checked** in the v0.1 proof ceremony; the **3 v0.2 lemmas
are stated but not yet machine-checked** (see
`runs/v0.2.1-formal-status.md` and `VERIFICATION_STATUS.md`).

| Lemma (actual name in the model) | Status | What it proves |
|---|---|---|
| `exec`                       | PROVEN | protocol can complete (sanity) |
| `secret_session_key`         | PROVEN | session key secret from the network adversary |
| `agreement_server`           | PROVEN | server agreement ⇒ client started |
| `agreement_client`           | PROVEN | client agreement ⇒ server started |
| `perfect_forward_secrecy`    | PROVEN | past keys survive long-term-key compromise |
| `v02_ratchet_forward_secrecy`| STATED | pre-ratchet key secret after post-ratchet compromise |
| `v02_agent_binding`          | STATED | agent socket bound to channel id |
| `v02_filecopy_content_integrity` | STATED | receiver SHA == sender SHA given no AEAD-verify failure |

> Earlier versions of this file listed lemma names
> (`session_key_secrecy`, `mutual_authentication`, …) that do **not
> exist** in the model. Those were corrected in v3.5 to the real
> names above.

Run:

```bash
tamarin-prover --prove verification/tamarin/evelin.spthy
```

Tamarin Prover ≥ 1.10 required. `--prove` attempts all lemmas
non-interactively. Turning a STATED lemma into PROVEN is done in
the `.forgejo/workflows/formal-models.yaml` CI job; update
`VERIFICATION_STATUS.md` with the run-log reference when you do.

## ProVerif — primary handshake model (`proverif/evelin.pv`)

The primary model has **10 queries**. The **8 v0.1 queries were
machine-checked**; the **2 v0.2 queries are stated** (new-channel
modeling was deferred — see `VERIFICATION_STATUS.md`).

| Query | Status | What it proves |
|---|---|---|
| Q1 | PROVEN | session-key secrecy (client view) |
| Q2 | PROVEN | server→client authentication (non-injective) |
| Q3 | PROVEN | client→server authentication (non-injective) |
| Q4 | PROVEN | injective server authentication (no replay) |
| Q5 | PROVEN | injective client authentication |
| Q6 | PROVEN | c2s key secrecy (server view) |
| Q7 | PROVEN | s2c key secrecy (server view) |
| Q8 | PROVEN | both sides derive the same session keys |
| Q9 | STATED | v0.2 ratchet pre-key secrecy |
| Q10 | STATED | v0.2 agent-binding |

Run:

```bash
proverif verification/proverif/evelin.pv
```

ProVerif ≥ 2.05 required. Expected output: `RESULT ... is true.` for
every query.

## Status of model verification at v0.1.0 release

The model files are complete and self-consistent. This release does
**not** include verifier output bundled in the repository for two
reasons:

1. The build environment used for v0.1.0 did not have Tamarin or
   ProVerif installed; we shipped the models rather than block on
   tooling.
2. We want operators with their own copies of the verifiers to
   produce their own outputs, rather than trusting a precomputed
   "verified" stamp from us.

If you run the tools and find any lemma fails or any query returns
`false` or `cannot be proved`, that is a security finding — please
report it via `SECURITY.md`.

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

- **ML-KEM-1024.** Modeled as a generic CCA-secure KEM. The lattice
  structure and concrete decryption-failure rate are not modeled.
  This is standard practice for symbolic verification; the assumption
  the models lean on is that ML-KEM-1024 satisfies IND-CCA2 in the
  computational model, which is supported by NIST's FIPS 203
  analysis.

- **ML-DSA-87.** Modeled as a UF-CMA-secure signature scheme.
  Strong unforgeability (SUF-CMA) is not modeled separately; if you
  care about strong unforgeability the models would need updating
  to test for signature-malleability attacks (which v0.1's protocol
  composition does not require to be secure).

- **HKDF-SHA-512.** Modeled as a random oracle (in Tamarin: a
  function with no equational theory; in ProVerif: a one-way
  function). Real HKDF is closer to a PRF; the random-oracle
  abstraction is conservative for secrecy claims.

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
- Behavior under quantum adversaries — the models treat the
  attacker as classical Dolev-Yao because Tamarin and ProVerif do
  not natively model quantum adversaries. The choice of
  post-quantum primitives (ML-KEM, ML-DSA) is what gives Evelin
  its quantum-attacker resistance; the symbolic models verify the
  *protocol composition* on top of those primitives.

These caveats are stated explicitly because a model that is
silently abstract is worse than no model at all — the value of the
proof is exactly equal to the honesty of its assumptions.
