// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

mod common;

use std::collections::BTreeSet;

use evelin_cell::{
    BINDING_FRAME_LEN, Backend, CELL_CONTEXT_MAX_LEN, CELL_EXTENSION_VERSION, CellSessionContext,
    CellType, ContextBindingFrame, DELEGATED_MANIFEST_MAX_LEN, DelegatedIdentityManifest,
    EvelinProtocolVersion, Transport,
};
use proptest::prelude::*;

fn context_strategy() -> impl Strategy<Value = CellSessionContext> {
    (
        "[a-z][a-z0-9]{0,31}",
        "[a-z][a-z0-9]{0,31}",
        "[a-z][a-z0-9]{0,31}",
        prop::collection::btree_set("[a-z][a-z0-9]{0,15}", 0..8),
        1u8..=255,
        1u8..=255,
        any::<bool>(),
    )
        .prop_map(
            |(cell_id, destination, purpose, capabilities, seed, digest, v2)| {
                let requested_capabilities: Vec<String> = capabilities.into_iter().collect();
                CellSessionContext {
                    extension_version: CELL_EXTENSION_VERSION,
                    evelin_protocol_version: if v2 {
                        EvelinProtocolVersion::V2
                    } else {
                        EvelinProtocolVersion::V1
                    },
                    device_id: [seed; 32],
                    cell_id: cell_id.clone(),
                    instance_id: [seed.wrapping_add(1).max(1); 32],
                    cell_type: CellType::UserDefined,
                    backend: Backend::DisposableMicrovm,
                    policy_digest: [digest; 32],
                    policy_generation: u64::from(seed),
                    template_digest: [digest.wrapping_add(1).max(1); 32],
                    template_generation: u64::from(digest),
                    source_cell: cell_id,
                    destination_service: destination,
                    requested_capabilities: requested_capabilities.clone(),
                    granted_capabilities: requested_capabilities,
                    transport: Transport::Vsock,
                    boot_nonce: [seed.wrapping_add(2).max(1); 32],
                    rollback_counter: u64::from(seed),
                    channel_purpose: purpose,
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn valid_contexts_have_one_stable_encoding(context in context_strategy()) {
        let encoded = context.encode().unwrap();
        let decoded = CellSessionContext::decode(&encoded).unwrap();
        prop_assert_eq!(&decoded, &context);
        prop_assert_eq!(decoded.encode().unwrap(), encoded);
        prop_assert_eq!(decoded.digest().unwrap(), context.digest().unwrap());
    }

    #[test]
    fn context_parser_never_panics_and_success_is_canonical(
        bytes in prop::collection::vec(any::<u8>(), 0..=CELL_CONTEXT_MAX_LEN + 1)
    ) {
        if let Ok(decoded) = CellSessionContext::decode(&bytes) {
            prop_assert_eq!(decoded.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn binding_parser_never_panics_and_success_is_canonical(
        bytes in prop::collection::vec(any::<u8>(), 0..=BINDING_FRAME_LEN + 1)
    ) {
        if let Ok(decoded) = ContextBindingFrame::decode(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }

    #[test]
    fn delegated_manifest_parser_never_panics_and_success_is_canonical(
        bytes in prop::collection::vec(any::<u8>(), 0..=DELEGATED_MANIFEST_MAX_LEN + 1)
    ) {
        if let Ok(decoded) = DelegatedIdentityManifest::decode(&bytes) {
            prop_assert_eq!(decoded.encode().unwrap(), bytes);
        }
    }
}

#[test]
fn generated_capability_sets_are_strictly_ordered() {
    let set: BTreeSet<_> = ["audit", "filecopy", "portal"].into_iter().collect();
    let values: Vec<_> = set.into_iter().collect();
    assert!(values.windows(2).all(|pair| pair[0] < pair[1]));
}
