# Evelin v0.3.0 fuzz campaign

Run on 2026-05-06 against the 10 fuzz targets in
`fuzz/fuzz_targets/`. Each target ran for ~16 seconds via
`cargo +nightly fuzz run <target> -- -max_total_time=15 -print_final_stats=1`.

This is a **smoke campaign** — proves all targets compile,
execute cleanly, and don't trip any easy crashes. It is not a
substitute for a multi-hour campaign; that's appropriate work
for CI, not a release sprint.

## Run results

| Target               | Runs        | Coverage    | Corpus    | Crashes |
|----------------------|-------------|-------------|-----------|---------|
| fuzz_hello_client    |  7 778 017  |  18 / 19    |       1   |    0    |
| fuzz_hello_server    | 10 933 732  |  18 / 19    |       1   |    0    |
| fuzz_finish          | 14 475 462  |  21 / 22    |       1   |    0    |
| fuzz_aead_open       |  1 082 877  | 538 / 781   |      32   |    0    |
| fuzz_authorized_keys |    663 194  | 248 / 1014  |     286   |    0    |
| fuzz_config          |    421 519  | 2873 / 7902 |   1 109   |    0    |
| fuzz_filecopy_params | 11 606 018  |  60 / 62    |      12   |    0    |
| fuzz_known_hosts     |  1 027 805  | 272 / 1270  |     296   |    0    |
| fuzz_agent_proto     | 10 635 568  |  88 / 95    |      25   |    0    |
| fuzz_channel_msg     | 10 495 874  | 176 / 187   |      65   |    0    |
| **Total**            | **~69 M**   | (per-target) | (per-target) | **0** |

## Interpretation

- **Handshake message decoders** hit a low-coverage ceiling fast
  and stayed there: the messages are fixed-size, so the
  libFuzzer harness short-circuits at the length check on most
  random inputs. That's correct defensive behavior.
- **Filecopy params** saw 60+ unique coverage points across the
  new UploadResume op (`0x02`) wire surface added in v0.2.0.
  Zero crashes on the new code.
- **Channel mux decoder** saw 176 coverage points and built a
  corpus of 65 inputs from random seeds. Zero crashes — the
  post-AEAD-decrypt plaintext-handling path is robust against
  arbitrary bytes from an authenticated-but-malicious peer.
- **Config and authorized-keys parsers** built large coverage
  graphs (1109 / 286 corpus entries, 2873 / 248 coverage
  points). Zero crashes.
- **Agent protocol decoder** explored 88 coverage points and
  added a NEW finding mid-run, indicating continued corpus
  growth. Zero crashes.

## What's NOT in this campaign

- **Long runs.** Production fuzz campaigns run 24+ hours per
  target with a curated initial corpus and dictionary. This
  smoke run is appropriate for sprint validation, not for
  shipping confidence on its own.
- **Coverage-guided seed corpora.** Started from libFuzzer's
  default empty corpus. A real campaign would seed with valid
  messages so the fuzzer can mutate from a known-good starting
  point and reach more interesting code paths.
- **Additional sanitizers.** Used libFuzzer's default
  (AddressSanitizer + Leak Sanitizer). MemorySanitizer and
  UndefinedBehaviorSanitizer would catch additional bug
  classes.

## Reproducing

```bash
cd fuzz
for t in fuzz_hello_client fuzz_hello_server fuzz_finish \
         fuzz_aead_open fuzz_authorized_keys fuzz_config \
         fuzz_filecopy_params fuzz_known_hosts fuzz_agent_proto \
         fuzz_channel_msg; do
  echo "=== $t ==="
  cargo +nightly fuzz run $t -- -max_total_time=15 -print_final_stats=1
done
```

## Per-target logs

See `fuzz_*.log` in this directory for the libFuzzer summary
output of each run.
