// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

use evelin_session::fixed_export::*;

const DEFINITION_SHA: [u8; 32] = [0xa5; 32];
const STDOUT_SHA: [u8; 32] = [0x5a; 32];
const CHALLENGE: [u8; 32] = [0x3c; 32];

fn sample_open() -> FixedExportOpen {
    FixedExportOpen {
        producer_id: "postgres-main_1.example".to_owned(),
        expected_format: FixedExportFormat::PostgreSqlCustom,
        client_max_bytes: 0x0102_0304_0506_0708,
        expected_definition_sha256: DEFINITION_SHA,
    }
}

fn sample_result(status: FixedExportStatus) -> FixedExportResult {
    FixedExportResult {
        status,
        format: FixedExportFormat::PostgreSqlCustom,
        total_bytes: 0x1112_1314_1516_1718,
        stdout_sha256: STDOUT_SHA,
        definition_sha256: DEFINITION_SHA,
    }
}

fn sample_commit() -> FixedExportCommit {
    FixedExportCommit {
        total_bytes: 0x2122_2324_2526_2728,
        stdout_sha256: STDOUT_SHA,
        challenge: CHALLENGE,
    }
}

fn sample_commit_ack() -> FixedExportCommitAck {
    FixedExportCommitAck {
        total_bytes: 0x2122_2324_2526_2728,
        stdout_sha256: STDOUT_SHA,
        definition_sha256: DEFINITION_SHA,
        challenge: CHALLENGE,
    }
}

fn raw_open(
    version: u16,
    flags: u16,
    producer_id: &[u8],
    format: u16,
    client_max_bytes: u64,
    definition_sha256: [u8; 32],
) -> Vec<u8> {
    let mut encoded = Vec::new();
    encoded.extend_from_slice(&version.to_be_bytes());
    encoded.extend_from_slice(&flags.to_be_bytes());
    encoded.extend_from_slice(&(producer_id.len() as u16).to_be_bytes());
    encoded.extend_from_slice(producer_id);
    encoded.extend_from_slice(&format.to_be_bytes());
    encoded.extend_from_slice(&client_max_bytes.to_be_bytes());
    encoded.extend_from_slice(&definition_sha256);
    encoded
}

#[test]
fn protocol_constants_are_stable() {
    assert_eq!(
        FIXED_EXPORT_CHANNEL_TYPE,
        "fixed-export-v2@evelin.securityops.co"
    );
    assert_eq!(
        FIXED_EXPORT_RESULT_REQUEST_TYPE,
        "fixed-export-result@evelin.securityops.co"
    );
    assert_eq!(
        FIXED_EXPORT_COMMIT_REQUEST_TYPE,
        "fixed-export-commit@evelin.securityops.co"
    );
    assert_eq!(
        FIXED_EXPORT_COMMIT_ACK_REQUEST_TYPE,
        "fixed-export-commit-ack@evelin.securityops.co"
    );
    assert_eq!(FIXED_EXPORT_VERSION, 2);
    assert_eq!(FIXED_EXPORT_OPEN_BASE_LEN, 48);
    assert_eq!(FIXED_EXPORT_RESULT_LEN, 80);
    assert_eq!(FIXED_EXPORT_COMMIT_LEN, 76);
    assert_eq!(FIXED_EXPORT_COMMIT_ACK_LEN, 108);
}

#[test]
fn open_roundtrip_has_exact_length_and_big_endian_fields() {
    let open = sample_open();
    let encoded = encode_fixed_export_open(&open).unwrap();
    let id_len = open.producer_id.len();

    assert_eq!(encoded.len(), FIXED_EXPORT_OPEN_BASE_LEN + id_len);
    assert_eq!(&encoded[0..2], &[0x00, 0x02]);
    assert_eq!(&encoded[2..4], &[0x00, 0x00]);
    assert_eq!(&encoded[4..6], &(id_len as u16).to_be_bytes());
    assert_eq!(&encoded[6..6 + id_len], open.producer_id.as_bytes());
    assert_eq!(&encoded[6 + id_len..8 + id_len], &[0x00, 0x01]);
    assert_eq!(
        &encoded[8 + id_len..16 + id_len],
        &open.client_max_bytes.to_be_bytes()
    );
    assert_eq!(&encoded[16 + id_len..48 + id_len], &DEFINITION_SHA);
    assert_eq!(decode_fixed_export_open(&encoded).unwrap(), open);
}

#[test]
fn every_open_truncation_and_trailing_suffix_is_rejected() {
    let encoded = encode_fixed_export_open(&sample_open()).unwrap();
    for end in 0..encoded.len() {
        assert_eq!(
            decode_fixed_export_open(&encoded[..end]),
            Err(FixedExportCodecError::Truncated),
            "truncation at byte {end}"
        );
    }
    for suffix_len in 1..=8 {
        let mut with_suffix = encoded.clone();
        with_suffix.extend(std::iter::repeat_n(0xcc, suffix_len));
        assert_eq!(
            decode_fixed_export_open(&with_suffix),
            Err(FixedExportCodecError::TrailingBytes)
        );
    }
}

#[test]
fn open_rejects_unknown_version_flags_format_and_zero_limit() {
    for version in [0, 1, 3, u16::MAX] {
        let encoded = raw_open(version, 0, b"valid", 1, 1, DEFINITION_SHA);
        assert_eq!(
            decode_fixed_export_open(&encoded),
            Err(FixedExportCodecError::UnsupportedVersion)
        );
    }
    for flags in [1, 2, u16::MAX] {
        let encoded = raw_open(FIXED_EXPORT_VERSION, flags, b"valid", 1, 1, DEFINITION_SHA);
        assert_eq!(
            decode_fixed_export_open(&encoded),
            Err(FixedExportCodecError::NonZeroFlags)
        );
    }
    for format in [0, 3, u16::MAX] {
        let encoded = raw_open(FIXED_EXPORT_VERSION, 0, b"valid", format, 1, DEFINITION_SHA);
        assert_eq!(
            decode_fixed_export_open(&encoded),
            Err(FixedExportCodecError::UnsupportedFormat)
        );
    }
    let encoded = raw_open(FIXED_EXPORT_VERSION, 0, b"valid", 1, 0, DEFINITION_SHA);
    assert_eq!(
        decode_fixed_export_open(&encoded),
        Err(FixedExportCodecError::ZeroClientMaxBytes)
    );
}

#[test]
fn forgejo_tar_format_roundtrips_without_aliasing_postgresql() {
    let mut open = sample_open();
    open.expected_format = FixedExportFormat::ForgejoTarPax;
    let encoded = encode_fixed_export_open(&open).unwrap();
    assert_eq!(decode_fixed_export_open(&encoded).unwrap(), open);

    let mut result = sample_result(FixedExportStatus::Success);
    result.format = FixedExportFormat::ForgejoTarPax;
    let encoded = encode_fixed_export_result(&result);
    assert_eq!(decode_fixed_export_result(&encoded).unwrap(), result);
}

#[test]
fn open_rejects_invalid_identifier_lengths_on_decode_and_encode() {
    for producer_id in [&b""[..], &[b'a'; 65][..]] {
        let encoded = raw_open(FIXED_EXPORT_VERSION, 0, producer_id, 1, 1, DEFINITION_SHA);
        assert_eq!(
            decode_fixed_export_open(&encoded),
            Err(FixedExportCodecError::InvalidProducerIdLength)
        );

        let open = FixedExportOpen {
            producer_id: String::from_utf8(producer_id.to_vec()).unwrap(),
            ..sample_open()
        };
        assert_eq!(
            encode_fixed_export_open(&open),
            Err(FixedExportCodecError::InvalidProducerIdLength)
        );
    }
}

#[test]
fn identifier_grammar_is_exhaustive_for_each_byte_position() {
    for byte in 0u8..=u8::MAX {
        let encoded = raw_open(FIXED_EXPORT_VERSION, 0, &[byte], 1, 1, DEFINITION_SHA);
        let accepted = decode_fixed_export_open(&encoded).is_ok();
        assert_eq!(
            accepted,
            byte.is_ascii_lowercase() || byte.is_ascii_digit(),
            "first identifier byte {byte:#04x}"
        );

        let encoded = raw_open(FIXED_EXPORT_VERSION, 0, &[b'a', byte], 1, 1, DEFINITION_SHA);
        let accepted = decode_fixed_export_open(&encoded).is_ok();
        let expected = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'.' | b'_' | b'-');
        assert_eq!(accepted, expected, "subsequent identifier byte {byte:#04x}");
    }
}

#[test]
fn identifier_boundaries_and_definition_digest_are_preserved() {
    for producer_id in ["a".to_owned(), format!("a{}", "-".repeat(63))] {
        let mut open = sample_open();
        open.producer_id = producer_id;
        open.expected_definition_sha256 = [0; 32];
        let encoded = encode_fixed_export_open(&open).unwrap();
        assert_eq!(decode_fixed_export_open(&encoded).unwrap(), open);
    }
}

#[test]
fn open_encoder_rejects_bad_identifier_and_zero_limit() {
    for producer_id in ["Upper", ".leading", "a/slash", "a space", "a:port", "é"] {
        let mut open = sample_open();
        open.producer_id = producer_id.to_owned();
        assert_eq!(
            encode_fixed_export_open(&open),
            Err(FixedExportCodecError::InvalidProducerId)
        );
    }

    let mut open = sample_open();
    open.client_max_bytes = 0;
    assert_eq!(
        encode_fixed_export_open(&open),
        Err(FixedExportCodecError::ZeroClientMaxBytes)
    );
}

#[test]
fn result_roundtrips_every_status_and_uses_big_endian_fields() {
    let statuses = [
        FixedExportStatus::Success,
        FixedExportStatus::BackendUnavailable,
        FixedExportStatus::ProducerFailed,
        FixedExportStatus::OutputLimitExceeded,
        FixedExportStatus::IdleTimeout,
        FixedExportStatus::WallClockTimeout,
        FixedExportStatus::ServerIoFailure,
        FixedExportStatus::OperatorCancellation,
    ];

    for (wire_status, status) in statuses.into_iter().enumerate() {
        let result = sample_result(status);
        let encoded = encode_fixed_export_result(&result);
        assert_eq!(encoded.len(), FIXED_EXPORT_RESULT_LEN);
        assert_eq!(&encoded[0..2], &[0x00, 0x02]);
        assert_eq!(&encoded[2..4], &(wire_status as u16).to_be_bytes());
        assert_eq!(&encoded[4..6], &[0x00, 0x01]);
        assert_eq!(&encoded[6..8], &[0x00, 0x00]);
        assert_eq!(&encoded[8..16], &result.total_bytes.to_be_bytes());
        assert_eq!(&encoded[16..48], &STDOUT_SHA);
        assert_eq!(&encoded[48..80], &DEFINITION_SHA);
        assert_eq!(decode_fixed_export_result(&encoded).unwrap(), result);
    }
}

#[test]
fn every_result_truncation_and_trailing_suffix_is_rejected() {
    let encoded = encode_fixed_export_result(&sample_result(FixedExportStatus::Success));
    for end in 0..encoded.len() {
        assert_eq!(
            decode_fixed_export_result(&encoded[..end]),
            Err(FixedExportCodecError::Truncated),
            "truncation at byte {end}"
        );
    }
    for suffix_len in 1..=8 {
        let mut with_suffix = encoded.clone();
        with_suffix.extend(std::iter::repeat_n(0xcc, suffix_len));
        assert_eq!(
            decode_fixed_export_result(&with_suffix),
            Err(FixedExportCodecError::TrailingBytes)
        );
    }
}

#[test]
fn result_rejects_unknown_version_status_format_and_reserved_bits() {
    let valid = encode_fixed_export_result(&sample_result(FixedExportStatus::Success));
    let cases = [
        (
            0usize,
            [0x00, 0x01],
            FixedExportCodecError::UnsupportedVersion,
        ),
        (2, [0x00, 0x08], FixedExportCodecError::InvalidStatus),
        (2, [0xff, 0xff], FixedExportCodecError::InvalidStatus),
        (4, [0x00, 0x00], FixedExportCodecError::UnsupportedFormat),
        (4, [0x00, 0x03], FixedExportCodecError::UnsupportedFormat),
        (6, [0x00, 0x01], FixedExportCodecError::NonZeroReserved),
    ];
    for (offset, replacement, expected) in cases {
        let mut encoded = valid.clone();
        encoded[offset..offset + 2].copy_from_slice(&replacement);
        assert_eq!(decode_fixed_export_result(&encoded), Err(expected));
    }
}

#[test]
fn commit_roundtrip_has_exact_length_and_big_endian_fields() {
    let commit = sample_commit();
    let encoded = encode_fixed_export_commit(&commit);
    assert_eq!(encoded.len(), FIXED_EXPORT_COMMIT_LEN);
    assert_eq!(&encoded[0..2], &[0x00, 0x02]);
    assert_eq!(&encoded[2..4], &[0x00, 0x00]);
    assert_eq!(&encoded[4..12], &commit.total_bytes.to_be_bytes());
    assert_eq!(&encoded[12..44], &STDOUT_SHA);
    assert_eq!(&encoded[44..76], &CHALLENGE);
    assert_eq!(decode_fixed_export_commit(&encoded).unwrap(), commit);
}

#[test]
fn every_commit_truncation_and_trailing_suffix_is_rejected() {
    let encoded = encode_fixed_export_commit(&sample_commit());
    for end in 0..encoded.len() {
        assert_eq!(
            decode_fixed_export_commit(&encoded[..end]),
            Err(FixedExportCodecError::Truncated),
            "truncation at byte {end}"
        );
    }
    for suffix_len in 1..=8 {
        let mut with_suffix = encoded.clone();
        with_suffix.extend(std::iter::repeat_n(0xcc, suffix_len));
        assert_eq!(
            decode_fixed_export_commit(&with_suffix),
            Err(FixedExportCodecError::TrailingBytes)
        );
    }
}

#[test]
fn commit_rejects_unknown_version_and_reserved_bits() {
    let valid = encode_fixed_export_commit(&sample_commit());
    let cases = [
        (
            0usize,
            [0x00, 0x00],
            FixedExportCodecError::UnsupportedVersion,
        ),
        (0, [0x00, 0x01], FixedExportCodecError::UnsupportedVersion),
        (2, [0x00, 0x01], FixedExportCodecError::NonZeroReserved),
        (2, [0xff, 0xff], FixedExportCodecError::NonZeroReserved),
    ];
    for (offset, replacement, expected) in cases {
        let mut encoded = valid.clone();
        encoded[offset..offset + 2].copy_from_slice(&replacement);
        assert_eq!(decode_fixed_export_commit(&encoded), Err(expected));
    }
}

#[test]
fn commit_ack_roundtrip_has_exact_length_and_bound_fields() {
    let ack = sample_commit_ack();
    let encoded = encode_fixed_export_commit_ack(&ack);
    assert_eq!(encoded.len(), FIXED_EXPORT_COMMIT_ACK_LEN);
    assert_eq!(&encoded[0..2], &[0x00, 0x02]);
    assert_eq!(&encoded[2..4], &[0x00, 0x00]);
    assert_eq!(&encoded[4..12], &ack.total_bytes.to_be_bytes());
    assert_eq!(&encoded[12..44], &STDOUT_SHA);
    assert_eq!(&encoded[44..76], &DEFINITION_SHA);
    assert_eq!(&encoded[76..108], &CHALLENGE);
    assert_eq!(decode_fixed_export_commit_ack(&encoded).unwrap(), ack);
}

#[test]
fn every_commit_ack_truncation_trailing_version_and_reserved_are_rejected() {
    let encoded = encode_fixed_export_commit_ack(&sample_commit_ack());
    for end in 0..encoded.len() {
        assert_eq!(
            decode_fixed_export_commit_ack(&encoded[..end]),
            Err(FixedExportCodecError::Truncated),
            "truncation at byte {end}"
        );
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        decode_fixed_export_commit_ack(&trailing),
        Err(FixedExportCodecError::TrailingBytes)
    );
    for (offset, replacement, expected) in [
        (
            0usize,
            [0x00, 0x01],
            FixedExportCodecError::UnsupportedVersion,
        ),
        (2, [0x00, 0x01], FixedExportCodecError::NonZeroReserved),
    ] {
        let mut invalid = encoded.clone();
        invalid[offset..offset + 2].copy_from_slice(&replacement);
        assert_eq!(decode_fixed_export_commit_ack(&invalid), Err(expected));
    }
}

#[test]
fn arbitrary_short_and_oversized_inputs_never_decode_accidentally() {
    for len in 0..FIXED_EXPORT_OPEN_BASE_LEN {
        assert!(decode_fixed_export_open(&vec![0; len]).is_err());
    }
    for len in 0..FIXED_EXPORT_COMMIT_LEN {
        assert!(decode_fixed_export_commit(&vec![0; len]).is_err());
    }
    for len in 0..FIXED_EXPORT_RESULT_LEN {
        assert!(decode_fixed_export_result(&vec![0; len]).is_err());
    }
    for len in 0..FIXED_EXPORT_COMMIT_ACK_LEN {
        assert!(decode_fixed_export_commit_ack(&vec![0; len]).is_err());
    }

    assert!(decode_fixed_export_commit(&vec![0; FIXED_EXPORT_COMMIT_LEN + 1024]).is_err());
    assert!(decode_fixed_export_result(&vec![0; FIXED_EXPORT_RESULT_LEN + 1024]).is_err());
    assert!(decode_fixed_export_commit_ack(&vec![0; FIXED_EXPORT_COMMIT_ACK_LEN + 1024]).is_err());
}

#[test]
fn codec_errors_do_not_embed_peer_controlled_values() {
    let secret_marker = "do-not-log-this-producer";
    let encoded = raw_open(
        FIXED_EXPORT_VERSION,
        0,
        secret_marker.as_bytes(),
        0,
        1,
        DEFINITION_SHA,
    );
    let error = decode_fixed_export_open(&encoded).unwrap_err();
    let rendered = format!("{error:?}: {error}");
    assert!(!rendered.contains(secret_marker));
}
