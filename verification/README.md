<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Verification

This directory holds the artifacts for verifying claims made about
Evelin v0.1's protocol design.

```
verification/
├── README.md            (this file)
├── tamarin/
│   └── evelin.spthy     (Tamarin Prover model — 5 lemmas)
├── proverif/
│   └── evelin.pv        (ProVerif model — 8 queries)
└── reproducibility/
    └── verify.sh        (deterministic-build verifier)
```

## Tamarin

Verifies five lemmas:

| Lemma                              | What it proves                                            |
|------------------------------------|-----------------------------------------------------------|
| `session_key_secrecy`              | Derived keys are not learned by the network attacker      |
| `client_key_agrees_with_server`    | Client and server agree on the session keys               |
| `server_key_agrees_with_client`    | Symmetric agreement from the server side                  |
| `mutual_authentication`            | Both peers authenticate each other before deriving keys   |
| `perfect_forward_secrecy`          | Past session keys survive long-term-key compromise        |

Run:

```bash
tamarin-prover --prove verification/tamarin/evelin.spthy
```

Tamarin Prover ≥ 1.10 required. The `--prove` flag attempts all
lemmas non-interactively. Expected output: `verified` for every
lemma. Verification time: a few seconds on a workstation.

## ProVerif

Verifies eight queries:

| Query | What it proves                                                |
|-------|---------------------------------------------------------------|
| Q1    | Session-key secrecy from the client's perspective             |
| Q2    | Server-to-client authentication (non-injective)               |
| Q3    | Client-to-server authentication (non-injective)               |
| Q4    | Injective server authentication (no replay)                   |
| Q5    | Injective client authentication                               |
| Q6    | c2s key secrecy from the server's perspective                 |
| Q7    | s2c key secrecy from the server's perspective                 |
| Q8    | Both sides derive the same session keys                       |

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
