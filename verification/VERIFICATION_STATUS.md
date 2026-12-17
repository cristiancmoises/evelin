<!-- SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial -->

# Formal Verification Status

[Português brasileiro](VERIFICATION_STATUS.pt-BR.md)

This file is the **single source of truth** for the state of
Evelin's formal models. Its model inventory is reconciled against the
actual files in `verification/tamarin/` and `verification/proverif/`;
counts are checked by `formal_status_manifest_matches_model_files`
(in `evelin-core`). That test does not run a prover or validate result
records summarized here.

**Honesty note (v3.5):** prior to v3.5 the top-level `README.md`
claimed "Tamarin formal model: 5/5 lemmas verified" and "ProVerif
formal model: 10/10 queries proved", and `verification/README.md`
listed lemma/query names and counts that did not match the model
files. Those claims were inaccurate on three axes: the **counts**
were wrong (the primary Tamarin model then had 8 lemmas, not 5), the
**names** were wrong (e.g. `mutual_authentication` /
`session_key_secrecy` are not lemmas in the model; the actual
names are `secret_session_key`, `agreement_server`,
`agreement_client`, …), and the **proof status** was overstated
(per `verification/runs/v0.2.1-formal-status.md`, only the 5 v0.1
lemmas were machine-checked; the 3 v0.2 lemmas and the extension
models were added but not yet proven). This file states the real
status. No protocol or code behaviour changed in v3.5.

## What "status" means here

- **PROVEN** — `tamarin-prover --prove` / `proverif` was run to
  completion on this lemma/query in a release CI ceremony and
  reported success. The run log is referenced.
- **STATED** — the lemma/query is present in a model, but no complete
  successful solver result is recorded for it. This label alone does not
  establish that a current tool run parses or proves the model. A STATED
  claim is about intended design, **not** a verified property of the code.
- **ASPIRATIONAL-MODEL** — additionally, the lemma lives in a
  model that abstracts a protocol Evelin does **not** currently
  implement (e.g. a hybrid X25519 KEX, or on-wire extension
  negotiation). Even if proven, it would describe a different
  protocol than the shipping code. See the v3.3 and v3.4
  corrections.

## Primary handshake model — `verification/tamarin/evelin.spthy`

Models the shipping three-message AKE with ML-KEM-1024 as a
generic IND-CCA KEM (`aenc`/`adec`) and ML-DSA-87 as a generic
UF-CMA signature (`builtins: signing`). **No diffie-hellman / no
X25519** — this model matches the shipped construction (single
ML-KEM-1024 + single ML-DSA-87).

**Primary Tamarin: 15 lemmas.** All 15 lemmas in `verification/tamarin/evelin.spthy`
are verified by Tamarin 1.10.0 (Maude 3.2, `scripts/run-formal-models.sh tamarin`
exit 0) in 4.5.1 development, along with all 6 v2 lemmas in
`verification/tamarin/evelin-v2-negotiation.spthy`.

| Lemma | What the model asks |
|---|---|
| `exec` | Can distinct peers finish the same session without an identity compromise? |
| `secret_session_key` | Does the derived session root stay secret under the stated identity-compromise assumptions? |
| `agreement_server`, `agreement_client` | Does completion imply the peer started under the corresponding compromise assumptions? |
| `perfect_forward_secrecy` | Does the root remain secret after later identity compromise under the lemma's assumptions? |
| `v02_ratchet_forward_secrecy` | Without direct prior-key disclosure or pre-handshake identity compromise, does the previous sending key remain unknown even if the next key or long-term identities are disclosed afterward? |
| `v02_agent_binding` | Did the client previously finish the session to which the accepted agent channel is bound? |
| `v02_filecopy_content_integrity` | Without pre-handshake identity compromise or prior disclosure of the active `c2s` traffic key, do the sender and receiver digests for a transfer match? |
| `v02_ratchet_exec`, `v02_agent_exec`, `v02_filecopy_exec` | Can each operation reach the events required by its security claim? |

The model distinguishes sending Finish, verifying it and receiving the
first authenticated server record. The directional keys use a transcript
that includes the client signature. The secrecy lemmas about the root cover
the modeled extraction step. The ratchet covers one sending-key update per
direction. Timing, receiver synchronization and physical erasure are outside
its scope. The agent rules model opening and accepting one reverse channel.
The upload rules cover one successful digest check. Neither operation models
OS I/O.

In the 4.5.0 development run (2026-11-24 UTC,
[4.5.0 historical record](tamarin/results-4.5.0-development.tsv)), Tamarin
returned `falsified` for `v02_ratchet_forward_secrecy` and
`v02_filecopy_content_integrity`. Inspection of the generated counterexample
traces against the Rust implementation (`crates/evelin-crypto/src/aead.rs`
and `crates/evelin-session/src/filecopy.rs`) showed both falsifications were
missing compromise hypotheses in the two v0.2 lemma statements rather than
protocol or implementation defects:

1. `v02_ratchet_forward_secrecy` omitted pre-handshake long-term identity
   compromise (`Reveal_Ltk`), allowing an active impersonator holding the
   peer's identity key before handshake completion to choose the KEM secret.
2. `v02_filecopy_content_integrity` omitted pre-handshake identity compromise
   and prior disclosure of the active `c2s` traffic key
   (`Reveal_Current_Epoch`), allowing an adversary holding the active AEAD key
   to forge both payload and digest records.

In 4.5.1 development (2026-12-17 UTC), those two lemmas were updated to match
the model's standard pre-handshake identity-compromise and pre-verification
active-key-disclosure boundaries without altering any protocol rule. Post-handshake
identity compromise and post-ratchet key disclosure remain permitted. Negative
controls (leaking `old` inside `next`, and sending filecopy messages in
plaintext) were independently falsified by Tamarin. With Tamarin 1.10.0 and
Maude 3.2 (which emits a tool version warning), `scripts/run-formal-models.sh tamarin`
verified all 15 primary lemmas and all 6 v2 lemmas (exit 0). This is a symbolic
model result and does not verify the Rust binaries or physical key erasure.
[4.5.1 Tamarin results and input hashes](tamarin/results-4.5.1-development.tsv).

The two diagnostic claims require distinct peers that both finish with the
same session root. In `matched_ratchet_previous_key`, the previous sending
key stays unknown if it was never directly disclosed. The checks cover both
directions and permit disclosure of the next sending key.
`matched_upload_digest` verifies agreement on the digest of the modeled
upload when its initial client-to-server key was undisclosed up to receipt.
`matched_server_ratchet_exec` shows the server-side key update is reachable
under the same conditions as the existing client-side control. Filesystem
writes and physical key erasure are outside the model.

Earlier full runs ended before a summary. The auxiliary lemma
`current_epoch_origin` establishes that disclosure of the current key is
preceded by its creation for the same party, session root and direction.
Tamarin also checked the auxiliary lemma independently. The annotations
leave the eleven prior formulas and all protocol transitions intact.
[Earlier individual measurements](tamarin/primary-lemmas-4.5.0-development.tsv).

With Maude 3.1 and 3.2, Tamarin 1.10.0 verified all six v2 lemmas and
reported successful wellformedness checks. Maude 3.2 produced a tool
version warning. The first authenticated server record requires an earlier
verification of Finish with the same client, server, offers and server
traffic key, subject to the stated prior identity-compromise exceptions.
Honest executions also cover an undelivered Finish and a silent server.
[Results and input hashes](tamarin/results-4.5.0-development.tsv).

## Primary handshake model — `verification/proverif/evelin.pv`

This model declares 10 queries: Q1a, Q1b, Q2, Q3, Q4, Q5, Q6, Q7, Q8a and
Q8b. Q1a/Q1b query attacker knowledge of the c2s/s2c key at client completion;
Q2/Q3 check non-injective event correspondences; Q4/Q5 check their injective
forms; Q6/Q7 query attacker knowledge of the two keys at server acceptance;
Q8a/Q8b check for a c2s/s2c key mismatch when both endpoint events occur.

The trailing comment in the source describes ratchet secrecy, agent binding
and file-copy integrity as future ProVerif modeling targets. The current file
contains no corresponding `query` declarations. They are not part of its
10-query inventory or the results below.

Historical evidence: the first eight queries were machine-checked in the
v0.1 ceremony. Candidate evidence: on 2026-11-24 UTC, ProVerif 2.05 returned
`true` for all 10 queries in the v4.5.0 candidate primary model. This is a
machine-checked result for that symbolic model and candidate input; it does
not verify the Rust implementation or amount to an independent audit.

| Query | Historical / candidate status |
|---|---|
| Q1a, Q1b, Q2–Q7 | **PROVEN (v0.1 ceremony)**; also returned `true` in the v4.5.0 candidate run |
| Q8a–Q8b | Returned `true` in the v4.5.0 candidate run on 2026-11-24 UTC with ProVerif 2.05 |

**Primary ProVerif: 10 queries.**

ProVerif 2.05 returned `true` for all ten primary queries and all four v2
queries. The ProVerif runner exited 0. The result table records its hash,
both model hashes and the verdicts in declaration order.
[ProVerif results](proverif/results-4.5.0-development.tsv).

## v2 negotiation model — ProVerif result

Q1 checks what the client knows after verifying the server's signed hello.
The signer, both capability offers and the partial transcript match a prior
server signature. Q2 checks the client's offer at server acceptance. Q3
checks secrecy of the application message under ideal encryption. Q4
requires a distinct server verification of Finish for each client's first
authenticated server record, with the same transcript binding and offers.

In earlier runs Q1 asked whether preparing Finish implied that the server
had already accepted. ProVerif returned `false`. The control in
`scripts/tests/test_proverif_cipher.py` still requires that claim to fail.
It also checks progress when Finish is undelivered, the server is silent,
or a reply arrives. Offers can vary or repeat between sessions.

## Extension models — REMOVED in v3.8

Earlier revisions carried four additional model files for features
that are **not wired into the live connection path** (see the v3.4
correction: the shipping client/server do not negotiate extensions
on the wire) and/or that assumed a **hybrid X25519 KEX** the
transport does not implement and the project's design explicitly
rules out (pure post-quantum KEX; see the v3.3 correction):

- `verification/tamarin/evelin-v1.5-extensions.spthy` (10 lemmas)
- `verification/tamarin/evelin-v1.8-extensions.spthy` (3 lemmas)
- `verification/proverif/evelin-v1.5-extensions.pv` (10 queries)
- `verification/proverif/evelin-v1.8-extensions.pv` (3 queries)

These were **deleted in v3.8**. They modeled a protocol Evelin does
not ship, so keeping them in-tree was a standing source of
confusion (a reader who ran them and saw "verified" might wrongly
believe those properties hold of the shipping code). The v3.3–v3.5
corrections had already removed the false *claims* about them; v3.8
removes the *artifacts*. If transcript-bound extension negotiation
is implemented in a future protocol version, new models that match
that code should be added then — not carried ahead of it. The
`formal_status` test asserts these files stay absent.

## v2 capability-negotiation models — added in v4.0

At introduction in v4.0, v2 negotiation: 4 Tamarin lemmas + 3 ProVerif
queries, all STATED. This is historical status; the latest ProVerif candidate
and Tamarin results are recorded above.

v4.0 introduces an **opt-in protocol v2** that negotiates a
transcript-bound capability block (shipped and live over the socket
in `v4.0.0-dev.2 .. dev.4`; the binaries offer/accept it when
configured with `max_protocol_version = 2`). Two models describe it:

- `verification/tamarin/evelin-v2-negotiation.spthy` (6 lemmas)
- `verification/proverif/evelin-v2-negotiation.pv` (4 queries in 4.5.0 development)

**These are NOT the deleted aspirational models.** The crucial
difference from the v3.8-removed files: those modeled a protocol the
code did **not** ship (hybrid X25519 KEX / unwired extensions). The
v2 negotiation, by contrast, **is implemented and reachable over the
wire** — there is a real-TCP integration test
(`tcp_v2_handshake_over_socket_negotiates`,
`tcp_v2_negotiated_frame_size_gates_record_layer`) and a data-level
downgrade test (`any_byte_flip_changes_or_breaks_decode`). So a
model of it describes shipping code, which is exactly the condition
the v3.8 note set for adding new models ("if transcript-bound
extension negotiation is implemented in a future protocol version,
new models that match that code should be added then").

The original seven v2 properties were STATED at introduction. The current
model distinguishes preparing Finish from confirming peer acceptance. The
Tamarin server can send its first application record only after verifying
Finish. The client can confirm only after authenticating that record.

| Model | Lemma / query | v4.5.0 development result |
|---|---|---|
| Tamarin | `v2_exec` | `verified` |
| Tamarin | `v2_caps_agreement` | `verified` |
| Tamarin | `v2_server_sees_client_caps` | `verified` |
| Tamarin | `v2_key_binds_caps` | `verified` |
| Tamarin | `v2_undelivered_finish` | `verified` |
| Tamarin | `v2_silent_server` | `verified` |
| ProVerif | Signed hello authenticates both offers and the pinned signer (Q1) | `true` |
| ProVerif | `ServerAccepted ⇒ ClientOffered` (Q2) | `true` |
| ProVerif | `attacker(secretMsg)` (Q3, negated reachability) | `true` |
| ProVerif | One distinct `VerifiedFinish` per `FirstServerRecord` for the same transcript and offers (Q4) | `true` |

The Rust CLI reports sending Finish once the write and flush complete. If
the server closes before reading Finish, the first channel open fails and
the client reports no peer confirmation. If the server verifies Finish and
replies, the client reports confirmation once. Both cases ran with protocol
v1 and v2. The symbolic models treat capability offers as opaque. Rust
computes the negotiated settings from the decoded fields.

[4.5.1 Tamarin results](tamarin/results-4.5.1-development.tsv) ·
[4.5.0 historical Tamarin results](tamarin/results-4.5.0-development.tsv) ·
[ProVerif results](proverif/results-4.5.0-development.tsv).

## Remaining verification work

All 15 primary Tamarin lemmas, all 6 v2 Tamarin lemmas, all 10 primary
ProVerif queries and all 4 v2 ProVerif queries pass their respective symbolic
checks. The ProVerif primary model omits ratchet, agent-binding and file-copy
properties, and symbolic verification does not substitute for code-level
proofs or an independent cryptographic audit.

## How to actually run the proofs

```bash
# Tamarin (≥ 1.10):
bash scripts/run-formal-models.sh tamarin

# ProVerif (≥ 2.05), both primary and v2 models:
bash scripts/run-formal-models.sh proverif
```

The `.forgejo/workflows/formal-models.yaml` CI job installs both
provers and is the intended place to turn STATED lemmas into
PROVEN ones. When a STATED lemma is machine-checked, move it to
PROVEN here and reference the run log; the manifest test will keep
the counts honest.
