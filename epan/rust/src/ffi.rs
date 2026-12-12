// SPDX-License-Identifier: GPL-2.0-or-later

//! The only module allowed to use unsafe Rust. The C caller supplies one
//! readable TVB range, disjoint from any writable result or parser state.
//! No packet reference can escape the callback. A rejected argument never
//! causes an output write. The matching declarations are in ../*.h.

use crate::{bencode, ber, cbor, dhcp, dhcpv6, dns, inet, tls, varint};

/// # Safety
/// When non-null, data must identify one allocation of at least len
/// immutable bytes, valid throughout the callback. A null pointer is only
/// accepted for empty input. Provenance and allocation size are C's duty.
unsafe fn with_bytes<R>(data: *const u8, len: usize, parse: impl FnOnce(&[u8]) -> R) -> Option<R> {
    if len == 0 {
        return Some(parse(&[]));
    }
    if data.is_null() || len > isize::MAX as usize || data.addr().checked_add(len).is_none() {
        return None;
    }
    // SAFETY: The caller provides contiguous captured bytes. The checks
    // above rule out null pointers and unrepresentable slice lengths.
    Some(parse(unsafe { core::slice::from_raw_parts(data, len) }))
}

/// # Safety
/// In addition to with_bytes' contract, a non-null and aligned out must
/// point to writable storage for T, disjoint from data and parser state.
unsafe fn parse_into<R, T>(
    data: *const u8,
    len: usize,
    out: *mut T,
    parse: impl FnOnce(&[u8]) -> Option<(R, T)>,
) -> Option<R> {
    if out.is_null() || !out.is_aligned() {
        return None;
    }
    // SAFETY: The caller upholds the captured-range contract.
    let (status, value) = unsafe { with_bytes(data, len, parse) }??;
    // SAFETY: The output is disjoint writable storage. It can be uninitialized.
    unsafe { out.write(value) };
    Some(status)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_tls_read_vector(
    data: *const u8,
    captured: u32,
    remaining: u32,
    maximum: u32,
) -> tls::Vector {
    let parse = |bytes: &[u8]| tls::vector(bytes, remaining, maximum);
    // SAFETY: tls.h requires a readable captured prefix of the vector.
    unsafe { with_bytes(data, captured as usize, parse) }.unwrap_or_else(|| parse(&[]))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_tls_scan_hello(data: *const u8, captured: u32, client: bool) -> tls::Hello {
    // SAFETY: tls.h requires a readable region within this handshake.
    unsafe { with_bytes(data, captured as usize, |input| tls::hello(input, client)) }
        .unwrap_or_default()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_rust_bencode_next(
    data: *const u8,
    captured_length: u32,
    reported_length: u32,
    parser: *mut bencode::Parser,
    event: *mut bencode::Event,
) -> bool {
    if parser.is_null()
        || !parser.is_aligned()
        || reported_length > i32::MAX as u32
        || captured_length > reported_length
    {
        return false;
    }
    // SAFETY: bencode.h requires zero-initialized, exclusive parser storage
    // and a readable input disjoint from both the parser and the output.
    unsafe {
        parse_into(data, captured_length as usize, event, |bytes| {
            (*parser)
                .advance(bytes, reported_length)
                .map(|item| ((), item))
        })
    }
    .is_some()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_ber_identifier(data: *const u8, size: u32) -> ber::Identifier {
    // SAFETY: The C caller supplies a captured range as specified in ber.h.
    unsafe { with_bytes(data, size as usize, ber::identifier) }
        .unwrap_or(Err(ber::Status::Invalid))
        .unwrap_or_else(ber::Identifier::error)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_ber_length(data: *const u8, size: u32, max_depth: u32) -> ber::Length {
    // SAFETY: Same captured range contract as ws_ber_identifier.
    unsafe { with_bytes(data, size as usize, |input| ber::length(input, max_depth)) }
        .unwrap_or(Err(ber::Status::Invalid))
        .unwrap_or_else(ber::Length::error)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_cbor_read_header(data: *const u8, size: u32) -> cbor::Header {
    // SAFETY: cbor.h requires a captured range for the header.
    unsafe { with_bytes(data, size as usize, cbor::header) }.unwrap_or_else(|| cbor::header(&[]))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_cbor_skip_item(
    data: *const u8,
    size: u32,
    start: i32,
    max_depth: u32,
) -> cbor::ScanResult {
    if start < 0 || size > i32::MAX as u32 {
        return cbor::ScanResult::invalid(start);
    }
    // SAFETY: cbor.h requires a readable captured range starting at start.
    unsafe {
        with_bytes(data, size as usize, |input| {
            cbor::scan_item(input, start, max_depth)
        })
    }
    .unwrap_or_else(|| cbor::ScanResult::invalid(start))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_dhcp_next_option(
    data: *const u8,
    length: u32,
    format: u8,
    out: *mut dhcp::OptionInfo,
) -> u8 {
    // SAFETY: dhcp.h requires a readable range and disjoint option storage.
    unsafe {
        parse_into(data, length as usize, out, |bytes| {
            dhcp::option(bytes, format)
        })
    }
    .unwrap_or(dhcp::Status::InvalidArgument) as u8
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_dhcp_scan_options(
    packet: *const u8,
    length: u32,
    options_offset: u32,
    out: *mut dhcp::OptionScan,
) -> bool {
    // SAFETY: dhcp.h requires a readable packet and disjoint scan storage.
    unsafe {
        parse_into(packet, length as usize, out, |bytes| {
            Some(((), dhcp::scan_packet(bytes, options_offset as usize)))
        })
    }
    .is_some()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_dhcpv6_read_option(
    data: *const u8,
    captured_length: u32,
    reported_length: u32,
    out: *mut dhcpv6::OptionHeader,
) -> u8 {
    let captured = captured_length as usize;
    // SAFETY: dhcpv6.h provides up to four captured header bytes and a
    // disjoint output. The value itself need not be contiguous.
    unsafe {
        parse_into(data, captured.min(dhcpv6::OPTION_HEADER), out, |header| {
            Some(dhcpv6::read_option(
                header,
                captured,
                reported_length as usize,
            ))
        })
    }
    .unwrap_or(dhcpv6::Status::InvalidArgument) as u8
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_dhcpv6_read_message(
    data: *const u8,
    captured_length: u32,
    out: *mut dhcpv6::MessageHeader,
) -> u8 {
    // SAFETY: dhcpv6.h requires readable message bytes and a disjoint output.
    unsafe {
        parse_into(data, captured_length as usize, out, |input| {
            Some(dhcpv6::read_message(input))
        })
    }
    .unwrap_or(dhcpv6::Status::InvalidArgument) as u8
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_rust_dns_parse_header(
    data: *const u8,
    captured_length: usize,
    header: *mut dns::Header,
) -> bool {
    // SAFETY: dns.h requires readable captured data and disjoint header storage.
    unsafe {
        parse_into(data, captured_length, header, |input| {
            dns::decode_header(input).ok().map(|value| ((), value))
        })
    }
    .is_some()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_rust_dns_parse_record(
    data: *const u8,
    captured_length: usize,
    reported_length: usize,
    offset: usize,
    compression_base: usize,
    encoded_end: usize,
    kind: u8,
    record: *mut dns::Record,
) -> u8 {
    if captured_length > reported_length {
        return dns::INVALID;
    }
    // SAFETY: dns.h requires a contiguous capture and disjoint record storage.
    unsafe {
        parse_into(data, captured_length, record, |bytes| {
            dns::parse_record(
                bytes,
                reported_length,
                offset,
                compression_base,
                encoded_end,
                kind,
            )
        })
    }
    .unwrap_or(dns::INVALID)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_inet_read_option(
    data: *const u8,
    captured: u32,
    remaining: u32,
    after_end: bool,
) -> inet::Header {
    // SAFETY: inet.h requires at most two contiguous header octets.
    unsafe {
        with_bytes(data, captured.min(2) as usize, |bytes| {
            inet::option(bytes, remaining as usize, after_end)
        })
    }
    .unwrap_or_default()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_inet_destination(
    data: *const u8,
    captured: u32,
    remaining: u32,
) -> inet::Route {
    let length = remaining as usize;
    if length > inet::MAX_OPTIONS || captured > remaining {
        return inet::Route::default();
    }
    // SAFETY: inet.h requires a contiguous captured IPv4 option area.
    unsafe {
        with_bytes(data, captured as usize, |bytes| {
            inet::destination(bytes, length)
        })
    }
    .unwrap_or_default()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ws_varint_decode(
    data: *const u8,
    size: u8,
    limit: u8,
    encoding: u8,
) -> varint::Decoded {
    if usize::from(size) > varint::max_size(encoding) {
        return varint::Decoded::default();
    }
    // SAFETY: varint.h requires a bounded captured range or a stack copy.
    unsafe {
        with_bytes(data, usize::from(size), |input| {
            varint::decode(input, limit, encoding)
        })
    }
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::{mem::MaybeUninit, ptr};

    #[test]
    fn empty_input_and_missing_buffers() {
        let mut out = MaybeUninit::<dhcp::OptionInfo>::uninit();
        // SAFETY: An empty capture needs no readable bytes and out is writable.
        let status = unsafe { ws_dhcp_next_option(ptr::null(), 0, 0, out.as_mut_ptr()) };
        assert_eq!(status, dhcp::Status::Empty as u8);
        // SAFETY: An Empty result initializes the output.
        assert_eq!(unsafe { out.assume_init_ref() }.span, 0);
        // SAFETY: Null pointers are rejected before any access.
        let status = unsafe { ws_dhcp_next_option(ptr::null(), 1, 0, out.as_mut_ptr()) };
        assert_eq!(status, dhcp::Status::InvalidArgument as u8);
        // SAFETY: A null output is rejected before any access.
        assert!(!unsafe { ws_dhcp_scan_options(ptr::null(), 0, 0, ptr::null_mut()) });
    }

    #[test]
    fn empty_varint() {
        // SAFETY: A null pointer is allowed for an empty capture.
        let result = unsafe { ws_varint_decode(ptr::null(), 0, 10, varint::PROTOBUF) };
        assert_eq!(result, varint::decode(&[], 10, varint::PROTOBUF));
    }

    #[test]
    fn rejected_parse_leaves_destination_untouched() {
        let mut output = 42_u32;
        // SAFETY: The input is empty and output is valid disjoint storage.
        let result = unsafe { parse_into(ptr::null(), 0, &mut output, |_| None::<((), u32)>) };
        assert!(result.is_none());
        assert_eq!(output, 42);
    }
}
