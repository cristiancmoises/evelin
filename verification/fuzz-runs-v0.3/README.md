# Fuzz campaign — v0.3.0 release

This document records the fuzz campaign run during the v0.3
sprint. Six fuzz targets were exercised at 20 seconds each
(libFuzzer max_total_time=20). Results are summarized here and
the per-target raw output is in this same directory under
`<target>.log`.

## Summary

| Target | Total runs | Coverage edges (ft) | New corpus | Crashes |
|---|---|---|---|---|
| `fuzz_filecopy_params` | 8,418,648 | 62 | 0 | **0** |
| `fuzz_known_hosts` | 968,459 | (unreported) | 271 | **0** |
| `fuzz_agent_proto` | 5,408,704 | 95 | 0 | **0** |
| `fuzz_channel_msg` | 5,176,000 | 187 | 0 | **0** |
| `fuzz_aead_open` | 452,041 | 781 | 0 | **0** |
| `fuzz_authorized_keys` | 523,603 | (unreported) | 248 | **0** |
| **Total** | **20,947,455** | — | **519** | **0** |

Re-run of `fuzz_filecopy_params` for verification: 6,317,503
additional runs, 0 crashes, 0 new corpus.

## Interpretation

- **Zero crashes** across all 6 targets at ~21M total executions.
  Decoders are robust against arbitrary byte inputs.
- The `known_hosts` and `authorized_keys` parsers added new
  corpus inputs during the run, indicating they're worth running
  longer (the search space isn't saturated yet). Neither found a
  panic.
- The four PROTOCOL.md-relevant decoders (`filecopy_params`,
  `agent_proto`, `channel_msg`, `aead_open`) saturated their
  coverage quickly, which is expected for parsers with a small
  number of branches.
- `fuzz_aead_open` has the highest coverage (781 ft) because
  it reaches the underlying ChaCha20-Poly1305 implementation —
  the AEAD's authentication tag check is its primary branch.

## How to reproduce

```bash
cd fuzz
for target in fuzz_filecopy_params fuzz_known_hosts fuzz_agent_proto \
              fuzz_channel_msg fuzz_aead_open fuzz_authorized_keys; do
    cargo +nightly fuzz run "$target" -- \
        -max_total_time=20 -print_final_stats=1
done
```

For a longer campaign, change `max_total_time` (in seconds).
For shipping confidence we recommend ≥ 1 hour per target on
each release; this 20-second sweep is the smoke test.

## Known limitations

- The handshake fuzz targets (`fuzz_hello_client`,
  `fuzz_hello_server`, `fuzz_finish`) were not run in this
  sweep because libFuzzer's per-run setup of cryptographic
  state makes them ~10× slower; they should run as part of the
  v0.3.1 longer campaign.
- Coverage numbers reported here are libFuzzer's `ft` (feature)
  counter, which is a coverage proxy, not exhaustive line
  coverage. For ground-truth coverage measurement use
  `cargo +nightly fuzz coverage <target>`.
- A 20-second run is **not** a security guarantee — it's a
  smoke test that demonstrates none of the decoders panic on
  obvious inputs. A real audit campaign should run for hours
  per target on dedicated CI infrastructure.

## Validation discipline

Every test added in this v0.3 sprint was run twice
consecutively with the same result. The fuzz campaign itself
was re-run for `fuzz_filecopy_params` (highest-priority target,
covering the new v0.2 UploadResume op) and produced the same
"0 crashes, 0 new corpus" outcome — i.e. the corpus is
saturated for this exec budget.
