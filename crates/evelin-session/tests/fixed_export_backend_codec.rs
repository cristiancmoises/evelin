// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

use evelin_session::fixed_export::backend::*;

const DEFINITION_SHA: [u8; 32] = [0xa5; 32];
const STDOUT_SHA: [u8; 32] = [0x5a; 32];

fn sample_header() -> FixedExportBackendHeader {
    FixedExportBackendHeader {
        format: FixedExportBackendFormat::PostgreSqlCustom,
        definition_sha256: DEFINITION_SHA,
    }
}

fn sample_terminal(status: FixedExportBackendStatus) -> FixedExportBackendTerminal {
    FixedExportBackendTerminal {
        status,
        total_bytes: 0x0102_0304_0506_0708,
        stdout_sha256: STDOUT_SHA,
    }
}

#[test]
fn constants_and_header_encoding_are_exact() {
    assert_eq!(FIXED_EXPORT_BACKEND_MAGIC, *b"EVFXPG01");
    assert_eq!(FIXED_EXPORT_BACKEND_FORGEJO_TAR_MAGIC, *b"EVFXFJ01");
    assert_eq!(FIXED_EXPORT_BACKEND_VERSION, 1);
    assert_eq!(FIXED_EXPORT_BACKEND_FORMAT_POSTGRESQL_CUSTOM, 1);
    assert_eq!(FIXED_EXPORT_BACKEND_FORMAT_FORGEJO_TAR_PAX, 2);
    assert_eq!(FIXED_EXPORT_BACKEND_HEADER_LEN, 44);
    assert_eq!(FIXED_EXPORT_BACKEND_FRAME_PREFIX_LEN, 4);
    assert_eq!(FIXED_EXPORT_BACKEND_MAX_DATA_LEN, 1_048_576);
    assert_eq!(FIXED_EXPORT_BACKEND_TERMINAL_LEN, 48);

    let header = sample_header();
    let encoded = encode_fixed_export_backend_header(&header);
    assert_eq!(&encoded[0..8], b"EVFXPG01");
    assert_eq!(&encoded[8..10], &[0, 1]);
    assert_eq!(&encoded[10..12], &[0, 1]);
    assert_eq!(&encoded[12..44], &DEFINITION_SHA);
    assert_eq!(
        decode_fixed_export_backend_header(&encoded).unwrap(),
        header
    );
}

#[test]
fn every_header_truncation_and_trailing_suffix_is_rejected() {
    let encoded = encode_fixed_export_backend_header(&sample_header());
    for end in 0..encoded.len() {
        assert_eq!(
            decode_fixed_export_backend_header(&encoded[..end]),
            Err(FixedExportBackendCodecError::Truncated),
            "header truncation at byte {end}"
        );
    }
    for suffix_len in 1..=8 {
        let mut trailing = encoded.to_vec();
        trailing.extend(std::iter::repeat_n(0xcc, suffix_len));
        assert_eq!(
            decode_fixed_export_backend_header(&trailing),
            Err(FixedExportBackendCodecError::TrailingBytes)
        );
    }
}

#[test]
fn header_rejects_each_corrupt_magic_position() {
    let valid = encode_fixed_export_backend_header(&sample_header());
    for offset in 0..FIXED_EXPORT_BACKEND_MAGIC.len() {
        let mut encoded = valid;
        encoded[offset] ^= 0xff;
        assert_eq!(
            decode_fixed_export_backend_header(&encoded),
            Err(FixedExportBackendCodecError::InvalidMagic)
        );
    }
}

#[test]
fn header_rejects_unknown_version_and_format() {
    let valid = encode_fixed_export_backend_header(&sample_header());
    for version in [0u16, 2, u16::MAX] {
        let mut encoded = valid;
        encoded[8..10].copy_from_slice(&version.to_be_bytes());
        assert_eq!(
            decode_fixed_export_backend_header(&encoded),
            Err(FixedExportBackendCodecError::UnsupportedVersion)
        );
    }
    for format in [0u16, 3, u16::MAX] {
        let mut encoded = valid;
        encoded[10..12].copy_from_slice(&format.to_be_bytes());
        assert_eq!(
            decode_fixed_export_backend_header(&encoded),
            Err(FixedExportBackendCodecError::UnsupportedFormat)
        );
    }
}

#[test]
fn forgejo_header_is_distinct_and_cross_format_magic_is_rejected() {
    let header = FixedExportBackendHeader {
        format: FixedExportBackendFormat::ForgejoTarPax,
        definition_sha256: DEFINITION_SHA,
    };
    let encoded = encode_fixed_export_backend_header(&header);
    assert_eq!(&encoded[0..8], b"EVFXFJ01");
    assert_eq!(&encoded[10..12], &[0, 2]);
    assert_eq!(
        decode_fixed_export_backend_header(&encoded).unwrap(),
        header
    );

    let mut mismatched = encoded;
    mismatched[10..12].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        decode_fixed_export_backend_header(&mismatched),
        Err(FixedExportBackendCodecError::InvalidMagic)
    );
}

#[test]
fn prefix_codec_supports_incremental_readers() {
    let data_prefix = 0x0001_0203u32.to_be_bytes();
    for end in 0..data_prefix.len() {
        assert_eq!(
            decode_fixed_export_backend_frame_prefix(&data_prefix[..end]),
            Err(FixedExportBackendCodecError::Truncated)
        );
    }
    assert_eq!(
        decode_fixed_export_backend_frame_prefix(&data_prefix).unwrap(),
        FixedExportBackendFramePrefix::Data { len: 0x0001_0203 }
    );
    assert_eq!(
        decode_fixed_export_backend_frame_prefix(&[0, 0, 0, 0]).unwrap(),
        FixedExportBackendFramePrefix::Terminal
    );

    let mut trailing = data_prefix.to_vec();
    trailing.push(0);
    assert_eq!(
        decode_fixed_export_backend_frame_prefix(&trailing),
        Err(FixedExportBackendCodecError::TrailingBytes)
    );
    assert_eq!(
        decode_fixed_export_backend_frame_prefix(
            &((FIXED_EXPORT_BACKEND_MAX_DATA_LEN as u32) + 1).to_be_bytes()
        ),
        Err(FixedExportBackendCodecError::DataFrameTooLarge)
    );
}

#[test]
fn data_frame_boundaries_roundtrip_and_use_big_endian_length() {
    for len in [1usize, 255, 65_535, FIXED_EXPORT_BACKEND_MAX_DATA_LEN] {
        let data = vec![0x3c; len];
        let encoded = encode_fixed_export_backend_data_frame(&data).unwrap();
        assert_eq!(encoded.len(), 4 + len);
        assert_eq!(&encoded[0..4], &(len as u32).to_be_bytes());
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded).unwrap(),
            FixedExportBackendFrame::Data(data.as_slice())
        );
    }
}

#[test]
fn data_encoder_rejects_zero_and_maximum_plus_one() {
    assert_eq!(
        encode_fixed_export_backend_data_frame(&[]),
        Err(FixedExportBackendCodecError::EmptyDataFrame)
    );
    let oversized = vec![0; FIXED_EXPORT_BACKEND_MAX_DATA_LEN + 1];
    assert_eq!(
        encode_fixed_export_backend_data_frame(&oversized),
        Err(FixedExportBackendCodecError::DataFrameTooLarge)
    );
}

#[test]
fn every_data_frame_truncation_and_trailing_suffix_is_rejected() {
    let encoded = encode_fixed_export_backend_data_frame(b"fragmented-payload").unwrap();
    for end in 0..encoded.len() {
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded[..end]),
            Err(FixedExportBackendCodecError::Truncated),
            "data-frame truncation at byte {end}"
        );
    }
    for suffix_len in 1..=8 {
        let mut trailing = encoded.clone();
        trailing.extend(std::iter::repeat_n(0xcc, suffix_len));
        assert_eq!(
            decode_fixed_export_backend_frame(&trailing),
            Err(FixedExportBackendCodecError::TrailingBytes)
        );
    }
}

#[test]
fn oversized_announced_data_length_is_rejected_before_payload_access() {
    for len in [(FIXED_EXPORT_BACKEND_MAX_DATA_LEN as u32) + 1, u32::MAX] {
        assert_eq!(
            decode_fixed_export_backend_frame(&len.to_be_bytes()),
            Err(FixedExportBackendCodecError::DataFrameTooLarge)
        );
    }
}

#[test]
fn terminal_roundtrips_every_status_and_uses_big_endian_fields() {
    let statuses = [
        FixedExportBackendStatus::Success,
        FixedExportBackendStatus::ProducerFailed,
        FixedExportBackendStatus::HelperIoFailure,
        FixedExportBackendStatus::Cancelled,
    ];
    for (wire_status, status) in statuses.into_iter().enumerate() {
        let terminal = sample_terminal(status);
        let encoded = encode_fixed_export_backend_terminal(&terminal);
        assert_eq!(encoded.len(), FIXED_EXPORT_BACKEND_TERMINAL_LEN);
        assert_eq!(&encoded[0..4], &[0, 0, 0, 0]);
        assert_eq!(&encoded[4..6], &(wire_status as u16).to_be_bytes());
        assert_eq!(&encoded[6..8], &[0, 0]);
        assert_eq!(&encoded[8..16], &terminal.total_bytes.to_be_bytes());
        assert_eq!(&encoded[16..48], &STDOUT_SHA);
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded).unwrap(),
            FixedExportBackendFrame::Terminal(terminal)
        );
    }
}

#[test]
fn every_terminal_truncation_and_trailing_suffix_is_rejected() {
    let encoded =
        encode_fixed_export_backend_terminal(&sample_terminal(FixedExportBackendStatus::Success));
    for end in 0..encoded.len() {
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded[..end]),
            Err(FixedExportBackendCodecError::Truncated),
            "terminal truncation at byte {end}"
        );
    }
    for suffix_len in 1..=8 {
        let mut trailing = encoded.to_vec();
        trailing.extend(std::iter::repeat_n(0xcc, suffix_len));
        assert_eq!(
            decode_fixed_export_backend_frame(&trailing),
            Err(FixedExportBackendCodecError::TrailingBytes)
        );
    }
}

#[test]
fn terminal_rejects_unknown_status_and_reserved_bits() {
    let valid =
        encode_fixed_export_backend_terminal(&sample_terminal(FixedExportBackendStatus::Success));
    for status in [4u16, u16::MAX] {
        let mut encoded = valid;
        encoded[4..6].copy_from_slice(&status.to_be_bytes());
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded),
            Err(FixedExportBackendCodecError::InvalidStatus)
        );
    }
    for reserved in [1u16, u16::MAX] {
        let mut encoded = valid;
        encoded[6..8].copy_from_slice(&reserved.to_be_bytes());
        assert_eq!(
            decode_fixed_export_backend_frame(&encoded),
            Err(FixedExportBackendCodecError::NonZeroReserved)
        );
    }
}

#[test]
fn byte_fragment_assembly_decodes_only_when_complete() {
    let header = encode_fixed_export_backend_header(&sample_header());
    let data = encode_fixed_export_backend_data_frame(b"bytewise").unwrap();
    let terminal =
        encode_fixed_export_backend_terminal(&sample_terminal(FixedExportBackendStatus::Success));

    let mut assembled = Vec::new();
    for (index, byte) in header.iter().copied().enumerate() {
        assembled.push(byte);
        let decoded = decode_fixed_export_backend_header(&assembled);
        if index + 1 == header.len() {
            assert_eq!(decoded.unwrap(), sample_header());
        } else {
            assert_eq!(decoded, Err(FixedExportBackendCodecError::Truncated));
        }
    }

    assembled.clear();
    for (index, byte) in data.iter().copied().enumerate() {
        assembled.push(byte);
        let decoded = decode_fixed_export_backend_frame(&assembled);
        if index + 1 == data.len() {
            assert_eq!(decoded.unwrap(), FixedExportBackendFrame::Data(b"bytewise"));
        } else {
            assert_eq!(decoded, Err(FixedExportBackendCodecError::Truncated));
        }
    }

    assembled.clear();
    for (index, byte) in terminal.iter().copied().enumerate() {
        assembled.push(byte);
        let decoded = decode_fixed_export_backend_frame(&assembled);
        if index + 1 == terminal.len() {
            assert_eq!(
                decoded.unwrap(),
                FixedExportBackendFrame::Terminal(sample_terminal(
                    FixedExportBackendStatus::Success
                ))
            );
        } else {
            assert_eq!(decoded, Err(FixedExportBackendCodecError::Truncated));
        }
    }
}

#[test]
fn codec_errors_do_not_embed_peer_controlled_values() {
    let marker = b"SENSITIVE";
    let mut encoded = encode_fixed_export_backend_data_frame(marker).unwrap();
    encoded.push(0);
    let error = decode_fixed_export_backend_frame(&encoded).unwrap_err();
    let rendered = format!("{error:?}: {error}");
    assert!(!rendered.contains("SENSITIVE"));
}
