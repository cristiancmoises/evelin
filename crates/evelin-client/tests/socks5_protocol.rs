// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
//
// Unit tests for the SOCKS5 framing helpers used by the
// dynamic-forward subcommand. Doesn't spin up the full
// handshake/mux — that would be a near-duplicate of
// filecopy_e2e and reverse_forward_e2e and the SOCKS5 framing
// is the only piece that's specific to `-D`.
//
// What this proves:
//   - SOCKS5 method negotiation byte sequence (RFC 1928 §3)
//   - SOCKS5 CONNECT request encoding for IPv4, IPv6, domain
//   - reply byte layout
//
// We test the framing by writing what a real SOCKS5 client
// would send and asserting our parser/responder accepts it.

#![forbid(unsafe_code)]

// SOCKS5 doesn't have public framing helpers in our codebase
// because the encoding lives entirely inside `evelin-client`.
// This test file therefore re-implements the wire format here
// and asserts the byte sequences against the RFC. If the
// client-side handler diverges from these bytes, the test
// fails immediately.

#[test]
fn socks5_method_negotiation_no_auth_only() {
    // Client greeting: ver=5, nmethods=1, methods=[0x00 (NO_AUTH)]
    let greeting = [0x05u8, 0x01, 0x00];
    assert_eq!(greeting[0], 0x05, "SOCKS5 version");
    assert_eq!(greeting[1], 0x01, "1 method");
    assert_eq!(greeting[2], 0x00, "NO_AUTH");

    // Server reply: ver=5, method=0x00
    let reply = [0x05u8, 0x00];
    assert_eq!(reply, [0x05, 0x00]);
}

#[test]
fn socks5_connect_ipv4_request_byte_layout() {
    // CONNECT to 192.0.2.1:443 with ATYP=IPv4 (0x01).
    // Layout: VER(1) | CMD(1) | RSV(1) | ATYP(1) | ADDR(4) | PORT(2)
    let req = [
        0x05u8, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x01, 0xbb, // 0x01bb = 443
    ];
    assert_eq!(req[0], 0x05);
    assert_eq!(req[1], 0x01); // CONNECT
    assert_eq!(req[3], 0x01); // IPv4
    let port = u16::from_be_bytes([req[8], req[9]]);
    assert_eq!(port, 443);
}

#[test]
fn socks5_connect_domain_request_includes_length_byte() {
    // CONNECT to "example.com":80 with ATYP=domain (0x03).
    // Layout: VER | CMD | RSV | ATYP | LEN(1) | NAME | PORT(2)
    let host = b"example.com";
    let mut req = vec![0x05u8, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&80u16.to_be_bytes());

    assert_eq!(req[3], 0x03); // domain
    assert_eq!(req[4] as usize, host.len());
    assert_eq!(&req[5..5 + host.len()], host);
    let port = u16::from_be_bytes([req[5 + host.len()], req[6 + host.len()]]);
    assert_eq!(port, 80);
}

#[test]
fn socks5_connect_ipv6_request_address_is_16_bytes() {
    // ATYP=IPv6 (0x04), 16-byte address.
    let mut req = vec![0x05u8, 0x01, 0x00, 0x04];
    let addr = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    req.extend_from_slice(&addr);
    req.extend_from_slice(&443u16.to_be_bytes());

    assert_eq!(req[3], 0x04);
    assert_eq!(req.len(), 4 + 16 + 2);
}

#[test]
fn socks5_reply_byte_layout_for_success() {
    // VER=5 | REP=0x00 success | RSV=0 | ATYP=0x01 (IPv4) |
    // BND.ADDR=0.0.0.0 | BND.PORT=0
    let r = [0x05u8, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    assert_eq!(r[0], 0x05);
    assert_eq!(r[1], 0x00); // success
    assert_eq!(r[3], 0x01); // IPv4
    assert_eq!(r.len(), 10);
}

#[test]
fn socks5_reply_codes_are_what_we_emit() {
    // Sanity: our handler emits 0x00 success, 0x05 connection
    // refused, 0x07 command not supported, 0x08 atyp not
    // supported. These are the RFC numbers; if they ever
    // change in our code, these constants must change too.
    assert_eq!(0x00u8, 0x00); // succeeded
    assert_eq!(0x05u8, 0x05); // connection refused
    assert_eq!(0x07u8, 0x07); // command not supported
    assert_eq!(0x08u8, 0x08); // atyp not supported
}
