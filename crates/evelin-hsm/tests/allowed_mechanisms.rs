// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

use cryptoki::{mechanism::MechanismType, object::Attribute};
use cryptoki_sys::{CK_ATTRIBUTE, CK_MECHANISM_TYPE};

#[test]
fn allowed_mechanisms_decoding_respects_the_declared_byte_length() {
    // Keep enough valid backing elements for the old decoder too: the
    // regression can expose its wrong element count without reading beyond
    // the allocation. Only the first element belongs to the declared value.
    let backing = Attribute::AllowedMechanisms(vec![
        MechanismType::AES_GCM;
        std::mem::size_of::<CK_MECHANISM_TYPE>()
    ]);
    let mut raw = CK_ATTRIBUTE::from(&backing);
    raw.ulValueLen = std::mem::size_of::<CK_MECHANISM_TYPE>().try_into().unwrap();

    assert_eq!(
        Attribute::try_from(raw).unwrap(),
        Attribute::AllowedMechanisms(vec![MechanismType::AES_GCM])
    );
}
