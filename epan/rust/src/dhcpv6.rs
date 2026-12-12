// SPDX-License-Identifier: GPL-2.0-or-later

//! DHCPv6 message, relay, and option framing (RFC 8415 sections 7, 9, and 21).
//!
//! Option callers supply the captured bytes and the logical length remaining
//! within the enclosing message or option. This preserves the distinction
//! between a capture truncated by snaplen and an invalid wire length. Relay
//! depth accounting and option-specific rendering belong to the C dissector.

const RELAY_FORWARD: u8 = 12;
const RELAY_REPLY: u8 = 13;
const CLIENT_SERVER_HEADER: usize = 4;
const RELAY_HEADER: usize = 34;
pub(super) const OPTION_HEADER: usize = 4;

#[repr(u8)]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Status {
    Complete = 0,
    ShortHeader = 1,
    ShortValue = 2,
    CaptureTruncatedHeader = 3,
    CaptureTruncatedValue = 4,
    InvalidArgument = 5,
}

#[repr(C)]
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct OptionHeader {
    code: u16,
    length: u16,
}

#[repr(C)]
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct MessageHeader {
    transaction_id: u32,
    message_type: u8,
    length: u8,
    hop_count: u8,
    relay: u8,
}

pub(super) fn read_option(
    header: &[u8],
    captured: usize,
    reported: usize,
) -> (Status, OptionHeader) {
    if reported < OPTION_HEADER {
        return (Status::ShortHeader, OptionHeader::default());
    }
    let [code_high, code_low, length_high, length_low, ..] = header else {
        return (Status::CaptureTruncatedHeader, OptionHeader::default());
    };
    let option = OptionHeader {
        code: u16::from_be_bytes([*code_high, *code_low]),
        length: u16::from_be_bytes([*length_high, *length_low]),
    };

    let span = OPTION_HEADER + usize::from(option.length);
    if span > reported {
        (Status::ShortValue, option)
    } else if span > captured {
        (Status::CaptureTruncatedValue, option)
    } else {
        (Status::Complete, option)
    }
}

pub(super) fn read_message(captured: &[u8]) -> (Status, MessageHeader) {
    let Some(&message_type) = captured.first() else {
        return (Status::CaptureTruncatedHeader, MessageHeader::default());
    };
    let relay = matches!(message_type, RELAY_FORWARD | RELAY_REPLY);
    let length = if relay {
        RELAY_HEADER
    } else {
        CLIENT_SERVER_HEADER
    };
    let mut header = MessageHeader {
        message_type,
        length: length as u8,
        relay: u8::from(relay),
        ..MessageHeader::default()
    };
    match *captured {
        [_, hop_count, ..] if relay => header.hop_count = hop_count,
        [_, high, middle, low, ..] => {
            header.transaction_id = u32::from_be_bytes([0, high, middle, low]);
        }
        _ => {}
    }
    if captured.len() < length {
        (Status::CaptureTruncatedHeader, header)
    } else {
        (Status::Complete, header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_framing_distinguishes_wire_and_capture_lengths() {
        let bytes = [0, 9, 0, 4];
        let expected = || OptionHeader { code: 9, length: 4 };
        assert_eq!(read_option(&bytes, 8, 8), (Status::Complete, expected()));
        assert_eq!(read_option(&bytes, 6, 6), (Status::ShortValue, expected()));
        assert_eq!(
            read_option(&bytes, 6, 8),
            (Status::CaptureTruncatedValue, expected())
        );
        assert_eq!(
            read_option(&bytes[..3], 3, 8),
            (Status::CaptureTruncatedHeader, OptionHeader::default())
        );
        assert_eq!(
            read_option(&bytes[..3], 3, 3),
            (Status::ShortHeader, OptionHeader::default())
        );
        assert_eq!(
            read_option(&[0xff, 0xff, 0xff, 0xff], 4, 65_539).0,
            Status::CaptureTruncatedValue
        );
        assert_eq!(
            read_option(&[0, 14, 0, 0], 4, 4),
            (
                Status::Complete,
                OptionHeader {
                    code: 14,
                    length: 0
                }
            )
        );
    }

    #[test]
    fn message_framing_keeps_relay_and_client_headers_distinct() {
        let mut relay = [0; RELAY_HEADER];
        relay[..2].copy_from_slice(&[RELAY_FORWARD, 2]);
        assert_eq!(
            read_message(&relay),
            (
                Status::Complete,
                MessageHeader {
                    message_type: RELAY_FORWARD,
                    length: RELAY_HEADER as u8,
                    hop_count: 2,
                    relay: 1,
                    transaction_id: 0,
                }
            )
        );
        let (status, header) = read_message(&relay[..RELAY_HEADER - 1]);
        assert_eq!(status, Status::CaptureTruncatedHeader);
        assert_eq!(header.hop_count, 2);
        assert_eq!(
            read_message(&[7, 1, 2, 3]),
            (
                Status::Complete,
                MessageHeader {
                    message_type: 7,
                    length: CLIENT_SERVER_HEADER as u8,
                    transaction_id: 0x010203,
                    ..MessageHeader::default()
                }
            )
        );
        assert_eq!(
            read_message(&[]),
            (Status::CaptureTruncatedHeader, MessageHeader::default())
        );
    }
}
