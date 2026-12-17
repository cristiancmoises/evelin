// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Validate that representative Log and Kill deny-list filters compile to
// distinct BPF programs. This test does not install a filter. Actual isolated
// process installation is exercised by seccomp_probe_integration.rs; neither
// test establishes confinement of all threads in the production server.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

#[test]
fn seccomp_log_and_kill_filters_compile_to_distinct_bpf() {
    use seccompiler::{SeccompAction, SeccompFilter, SeccompRule, TargetArch};
    use std::collections::BTreeMap;

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for nr in &[165i64, 166, 155, 101, 246, 320, 321] {
        rules.insert(*nr, Vec::new());
    }

    // Build in Log mode — the safe "audit only" mode that
    // operators should deploy first.
    let filter_log = SeccompFilter::new(
        rules.clone(),
        SeccompAction::Allow,
        SeccompAction::Log,
        TargetArch::x86_64,
    )
    .expect("Log filter must build");
    let prog_log: seccompiler::BpfProgram = filter_log
        .try_into()
        .expect("Log filter must compile to BPF");
    assert!(
        !prog_log.is_empty(),
        "compiled BPF program must contain instructions"
    );

    // Build in Kill mode.
    let filter_kill = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::KillProcess,
        TargetArch::x86_64,
    )
    .expect("Kill filter must build");
    let prog_kill: seccompiler::BpfProgram = filter_kill
        .try_into()
        .expect("Kill filter must compile to BPF");
    assert!(!prog_kill.is_empty());

    // Sanity: Log and Kill filters differ (different actions
    // produce different BPF instruction sequences).
    assert_ne!(prog_log, prog_kill, "Log and Kill BPF programs must differ");
}
