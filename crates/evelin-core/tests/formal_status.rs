// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// v3.5: keep the formal-verification CLAIMS honest by construction.
//
// Prior to v3.5, README.md claimed "5/5 Tamarin lemmas verified"
// and "10/10 ProVerif queries proved", while the model files
// actually contained 8 Tamarin lemmas (primary) and the project's
// own status notes said 3 of them were unproven. This test pins
// the GROUND-TRUTH counts taken directly from the model files and
// asserts that VERIFICATION_STATUS.md reports the same totals, so
// the numbers can never silently drift from the files again.
//
// It deliberately does NOT assert anything is "proven" — proving
// is done by `tamarin-prover` / `proverif` in release CI (no prover
// runs in the unit-test environment). It only enforces that the
// documented inventory matches the files on disk.

use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR = <root>/crates/evelin-core
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn count_lines_starting_with(path: &PathBuf, prefix: &str) -> usize {
    let text =
        fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    text.lines().filter(|l| l.starts_with(prefix)).count()
}

#[test]
fn formal_status_manifest_matches_model_files() {
    let root = repo_root();

    // --- Ground truth: count lemmas/queries in the actual files. ---
    let tamarin_primary =
        count_lines_starting_with(&root.join("verification/tamarin/evelin.spthy"), "lemma ");
    let proverif_primary =
        count_lines_starting_with(&root.join("verification/proverif/evelin.pv"), "query ");

    // These are the real numbers as of v3.5. If a model file gains
    // or loses a lemma/query, this test fails and the manifest +
    // README must be updated in lockstep — that is the point.
    assert_eq!(tamarin_primary, 15, "primary Tamarin lemma count changed");
    assert_eq!(proverif_primary, 10, "primary ProVerif query count changed");

    // v3.8: the aspirational extension/hybrid models were removed
    // (they modeled an unshipped protocol). Assert they stay gone so
    // they cannot silently reappear and re-introduce claims about a
    // protocol the code does not implement.
    for gone in [
        "verification/tamarin/evelin-v1.5-extensions.spthy",
        "verification/tamarin/evelin-v1.8-extensions.spthy",
        "verification/proverif/evelin-v1.5-extensions.pv",
        "verification/proverif/evelin-v1.8-extensions.pv",
    ] {
        assert!(
            !root.join(gone).exists(),
            "aspirational model {gone} was removed in v3.8 and must not return \
             without matching shipped code"
        );
    }

    // --- The manifest must state the same primary totals. ---
    let manifest = fs::read_to_string(root.join("verification/VERIFICATION_STATUS.md"))
        .expect("VERIFICATION_STATUS.md must exist");
    assert!(
        manifest.contains("Primary Tamarin: 15 lemmas"),
        "manifest must state the primary Tamarin total of {tamarin_primary} lemmas"
    );
    assert!(
        manifest.contains("Primary ProVerif: 10 queries"),
        "manifest must state the primary ProVerif total of {proverif_primary} queries"
    );
    // NOTE: the manifest is permitted to *quote* the old "5/5"
    // wording inside its correction note (it explains what was
    // fixed). The hard requirement is that the README — the
    // shipping headline — no longer carries the inflated claim,
    // checked below.

    // --- README must not carry the old inaccurate headline. ---
    let readme = fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    assert!(
        !readme.contains("5/5 lemmas verified"),
        "README still claims '5/5 lemmas verified' — corrected in v3.5"
    );
    assert!(
        !readme.contains("10/10 queries proved"),
        "README still claims '10/10 queries proved' — corrected in v3.5"
    );
}

#[test]
fn v2_negotiation_inventory_matches_the_documented_models() {
    let root = repo_root();

    let tam_v2 = root.join("verification/tamarin/evelin-v2-negotiation.spthy");
    let pv_v2 = root.join("verification/proverif/evelin-v2-negotiation.pv");
    assert!(tam_v2.exists(), "v2 Tamarin model must exist (Sprint 5)");
    assert!(pv_v2.exists(), "v2 ProVerif model must exist (Sprint 5)");

    // Counts in the v2 model files.
    let tam_v2_lemmas = count_lines_starting_with(&tam_v2, "lemma ");
    let pv_v2_queries = count_lines_starting_with(&pv_v2, "query ");
    assert_eq!(tam_v2_lemmas, 6, "v2 Tamarin lemma count changed");
    assert_eq!(pv_v2_queries, 4, "v2 ProVerif query count changed");

    // The primary inventory also includes reachability controls for both sending directions.
    let tam_primary =
        count_lines_starting_with(&root.join("verification/tamarin/evelin.spthy"), "lemma ");
    let pv_primary =
        count_lines_starting_with(&root.join("verification/proverif/evelin.pv"), "query ");
    assert_eq!(
        tam_primary, 15,
        "v2 work must not change the primary Tamarin count"
    );
    assert_eq!(
        pv_primary, 10,
        "v2 work must not change the primary ProVerif count"
    );

    let tamarin = fs::read_to_string(&tam_v2).unwrap();
    assert!(tamarin.contains("VERIFICATION_STATUS.md"));

    let manifest = fs::read_to_string(root.join("verification/VERIFICATION_STATUS.md")).unwrap();
    let collapsed: String = manifest.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        collapsed.contains("v2 negotiation: 4 Tamarin lemmas + 3 ProVerif queries, all STATED"),
        "manifest must preserve the historical v4.0 status"
    );
    assert!(
        collapsed.contains("evelin-v2-negotiation.spthy")
            && collapsed.contains("evelin-v2-negotiation.pv"),
        "manifest must reference both v2 model files"
    );
    assert!(manifest.contains("results-4.5.0-development.tsv"));
    assert!(manifest.contains("results-4.5.1-development.tsv"));
}

#[test]
fn recorded_proverif_results_match_the_measured_inputs() {
    let root = repo_root();
    let models = root.join("verification/proverif");
    let report = fs::read_to_string(models.join("results-4.5.0-development.tsv")).unwrap();
    let mut lines = report.lines();
    assert_eq!(
        lines.next(),
        Some("model\tmodel_sha256\trunner_sha256\tproverif\tresults_in_query_order")
    );
    let runner = fs::read(root.join("scripts/run-formal-models.sh")).unwrap();
    let runner_hash = hex::encode(Sha256::digest(runner));
    for (name, results) in [
        (
            "evelin.pv",
            "true,true,true,true,true,true,true,true,true,true",
        ),
        ("evelin-v2-negotiation.pv", "true,true,true,true"),
    ] {
        let model_hash = hex::encode(Sha256::digest(fs::read(models.join(name)).unwrap()));
        let expected = format!("{name}\t{model_hash}\t{runner_hash}\t2.05\t{results}");
        assert_eq!(
            lines.next(),
            Some(expected.as_str()),
            "refresh the evidence for {name}"
        );
    }
    assert_eq!(
        lines.next(),
        None,
        "unexpected rows in ProVerif result table"
    );
}

#[test]
fn recorded_tamarin_results_match_the_measured_inputs() {
    let root = repo_root();
    let models = root.join("verification/tamarin");
    let report = fs::read_to_string(models.join("results-4.5.1-development.tsv")).unwrap();
    let runner = fs::read(root.join("scripts/run-formal-models.sh")).unwrap();
    let runner_hash = hex::encode(Sha256::digest(runner));
    let mut lines = report.lines();
    assert_eq!(
        lines.next(),
        Some(
            "model\tmodel_sha256\trunner_sha256\ttamarin\tmaude\tprocess_exit\tresults_in_lemma_order"
        )
    );
    for maude in ["3.2"] {
        for (name, exit, results) in [
            (
                "evelin.spthy",
                0,
                "verified,verified,verified,verified,verified,verified,verified,verified,verified,verified,verified,verified,verified,verified,verified",
            ),
            (
                "evelin-v2-negotiation.spthy",
                0,
                "verified,verified,verified,verified,verified,verified",
            ),
        ] {
            let model_hash = hex::encode(Sha256::digest(fs::read(models.join(name)).unwrap()));
            let expected =
                format!("{name}\t{model_hash}\t{runner_hash}\t1.10.0\t{maude}\t{exit}\t{results}");
            assert_eq!(
                lines.next(),
                Some(expected.as_str()),
                "refresh the evidence for {name}"
            );
        }
    }
    assert_eq!(
        lines.next(),
        None,
        "unexpected rows in Tamarin result table"
    );
}
