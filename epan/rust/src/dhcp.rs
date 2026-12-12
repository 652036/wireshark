// SPDX-License-Identifier: GPL-2.0-or-later

//! DHCPv4 option framing and packet-local option discovery.
//!
//! Each option stream is confined to its own slice, including the BOOTP
//! fields overloaded by option 52. The preliminary scan uses the same parser
//! as dissection and visits the streams in RFC 3396 concatenation order. C
//! uses the returned offsets and counts to render fields, dispatch option
//! dissectors, and reassemble their payloads.

const OPTION_OVERLOAD: u8 = 52;
const OPTION_MESSAGE_TYPE: u8 = 53;
const OPTION_VENDOR_CLASS: u8 = 60;

// RFC 2132 section 9.3 and the BOOTP header layout.
const OVERLOAD_FILE: u8 = 1;
const OVERLOAD_SNAME: u8 = 2;
const SNAME_START: usize = 44;
const FILE_START: usize = 108;
const FILE_END: usize = 236;

// Keep the format and status discriminants synchronized with dhcp.h.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Options = 0,
    Encapsulated = 1,
    Suboptions = 2,
}

#[repr(u8)]
pub(super) enum Status {
    Empty = 0,
    Padding = 1,
    End = 2,
    Value = 3,
    MissingLength = 4,
    MissingValue = 5,
    InvalidArgument = 6,
}

#[derive(Debug, PartialEq, Eq)]
enum Entry<'a> {
    Empty,
    Padding(usize),
    End,
    Value(u8, &'a [u8]),
    MissingLength(u8),
    MissingValue(u8, u8),
}

fn next_option(bytes: &[u8], format: Format) -> Entry<'_> {
    let Some((&code, rest)) = bytes.split_first() else {
        return Entry::Empty;
    };

    if format != Format::Suboptions {
        match code {
            0 => {
                let padding = if format == Format::Options {
                    1 + rest.iter().take_while(|&&byte| byte == 0).count()
                } else {
                    1
                };
                return Entry::Padding(padding);
            }
            255 => return Entry::End,
            _ => {}
        }
    }

    let Some((&length, rest)) = rest.split_first() else {
        return Entry::MissingLength(code);
    };
    match rest.get(..usize::from(length)) {
        Some(value) => Entry::Value(code, value),
        None => Entry::MissingValue(code, length),
    }
}

#[repr(C)]
pub(super) struct OptionInfo {
    pub(super) span: u32,
    code: u8,
    length: u8,
}

#[repr(C)]
pub(super) struct OptionScan {
    counts: [u32; 256],
    vendor_class_offset: u32,
    vendor_class_length: u8,
    overload: u8,
    message_type: u8,
    has_message_type: u8,
}

fn scan_region(bytes: &[u8], start: usize, primary: bool, scan: &mut OptionScan) {
    let mut rest = bytes;
    let mut offset = start;
    loop {
        let span = match next_option(rest, Format::Options) {
            Entry::Empty | Entry::End | Entry::MissingLength(_) => break,
            Entry::Padding(span) => span,
            Entry::MissingValue(code, _) => {
                // The primary field can be truncated by the capture. The
                // renderer still sees the fragment's header in that case.
                if primary {
                    scan.counts[usize::from(code)] += 1;
                }
                break;
            }
            Entry::Value(code, value) => {
                scan.counts[usize::from(code)] += 1;
                match (code, value.first()) {
                    (OPTION_OVERLOAD, Some(&overload)) if primary => scan.overload = overload,
                    (OPTION_MESSAGE_TYPE, Some(&message_type)) => {
                        scan.message_type = message_type;
                        scan.has_message_type = 1;
                    }
                    (OPTION_VENDOR_CLASS, _) => {
                        scan.vendor_class_offset = (offset + 2) as u32;
                        scan.vendor_class_length = value.len() as u8;
                    }
                    _ => {}
                }
                value.len() + 2
            }
        };
        // Both a complete TLV and a padding run fit in `rest`.
        rest = &rest[span..];
        offset += span;
    }
}

pub(super) fn scan_packet(packet: &[u8], options_offset: usize) -> OptionScan {
    let mut scan = OptionScan {
        counts: [0; 256],
        vendor_class_offset: 0,
        vendor_class_length: 0,
        overload: 0,
        message_type: 0,
        has_message_type: 0,
    };

    if let Some(options) = packet.get(options_offset..) {
        scan_region(options, options_offset, true, &mut scan);
    }
    if scan.overload & OVERLOAD_FILE != 0 {
        if let Some(file) = packet.get(FILE_START..FILE_END) {
            scan_region(file, FILE_START, false, &mut scan);
        }
    }
    if scan.overload & OVERLOAD_SNAME != 0 {
        if let Some(sname) = packet.get(SNAME_START..FILE_START) {
            scan_region(sname, SNAME_START, false, &mut scan);
        }
    }
    scan
}

pub(super) fn option(bytes: &[u8], format: u8) -> Option<(Status, OptionInfo)> {
    let format = match format {
        0 => Format::Options,
        1 => Format::Encapsulated,
        2 => Format::Suboptions,
        _ => return None,
    };
    let (status, span, code, length) = match next_option(bytes, format) {
        Entry::Empty => (Status::Empty, 0, 0, 0),
        Entry::Padding(span) => (Status::Padding, span as u32, 0, 0),
        Entry::End => (Status::End, 1, 255, 0),
        Entry::Value(code, value) => (
            Status::Value,
            value.len() as u32 + 2,
            code,
            value.len() as u8,
        ),
        Entry::MissingLength(code) => (Status::MissingLength, 1, code, 0),
        Entry::MissingValue(code, length) => {
            (Status::MissingValue, u32::from(length) + 2, code, length)
        }
    };
    Some((status, OptionInfo { span, code, length }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_distinguishes_padding_end_and_regular_suboptions() {
        assert_eq!(next_option(&[], Format::Options), Entry::Empty);
        assert_eq!(
            next_option(&[0, 0, 255], Format::Options),
            Entry::Padding(2)
        );
        assert_eq!(
            next_option(&[0, 0, 255], Format::Encapsulated),
            Entry::Padding(1)
        );
        assert_eq!(next_option(&[255, 12, 5], Format::Options), Entry::End);
        assert_eq!(next_option(&[255, 12, 5], Format::Encapsulated), Entry::End);
        assert_eq!(
            next_option(&[0, 0], Format::Suboptions),
            Entry::Value(0, &[])
        );
        assert_eq!(
            next_option(&[255, 1, 7], Format::Suboptions),
            Entry::Value(255, &[7])
        );
        assert_eq!(
            next_option(&[53], Format::Options),
            Entry::MissingLength(53)
        );
        assert_eq!(
            next_option(&[53, 1], Format::Options),
            Entry::MissingValue(53, 1)
        );
    }

    #[test]
    fn scan_uses_main_file_sname_order_and_scoped_overload() {
        const START: usize = 240;
        let options = [52, 1, 3, 53, 1, 1, 12, 1, b'a', 255, 12, 1, b'd'];
        let file = [52, 1, 0, 53, 1, 3, 12, 1, b'b', 255];
        let sname = [53, 1, 5, 12, 1, b'c', 60, 2, b'i', b'd', 255];
        let mut packet = [0; START + 13];
        packet[START..].copy_from_slice(&options);
        packet[FILE_START..FILE_START + file.len()].copy_from_slice(&file);
        packet[SNAME_START..SNAME_START + sname.len()].copy_from_slice(&sname);

        let scan = scan_packet(&packet, START);
        assert_eq!(scan.overload, 3);
        assert_eq!(scan.counts[52], 2);
        assert_eq!(scan.counts[53], 3);
        assert_eq!(scan.counts[12], 3);
        assert_eq!(scan.counts[0], 0);
        assert_eq!(scan.counts[255], 0);
        assert_eq!(scan.has_message_type, 1);
        assert_eq!(scan.message_type, 5);
        assert_eq!(scan.vendor_class_offset, (SNAME_START + 8) as u32);
        assert_eq!(scan.vendor_class_length, 2);
    }

    #[test]
    fn scan_confines_fragments_and_metadata_to_each_region() {
        const START: usize = 240;
        let options = [52, 1, 1, 53, 0, 60, 0, 255];
        let mut packet = [0; START + 8];
        packet[START..].copy_from_slice(&options);
        packet[FILE_END - 2..FILE_END].copy_from_slice(&[53, 1]);
        packet[FILE_END] = 5;

        let scan = scan_packet(&packet, START);
        assert_eq!(scan.counts[53], 1);
        assert_eq!(scan.has_message_type, 0);
        assert_eq!(scan.vendor_class_offset, (START + 7) as u32);
        assert_eq!(scan.vendor_class_length, 0);

        let scan = scan_packet(&packet[..START + 4], START);
        assert_eq!(scan.counts[53], 0);
        assert_eq!(scan.has_message_type, 0);
        assert_eq!(scan.vendor_class_offset, 0);
    }
}
