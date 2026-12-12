// SPDX-License-Identifier: GPL-2.0-or-later

//! DNS message headers, compressed names, questions and resource record envelopes.
//!
//! The decoder works on a borrowed byte slice. Wireshark owns the packet and
//! presents the returned fields, including byte ranges and name diagnostics.

const MAX_NAME_LENGTH: usize = 255;
const MAX_POINTERS: usize = 255;
const POINTER_SPACE: usize = 1 << 14;

// Values shared with dns.h.
const NAME: u8 = 0;
const RDATA_NAME: u8 = 1;
const QUESTION: u8 = 2;
const RESOURCE_RECORD: u8 = 3;

const OK: u8 = 0;
const BOUNDS: u8 = 1;
pub(super) const INVALID: u8 = 2;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NameStatus {
    Labels,
    Root,
    UnknownExtendedLabel,
    TooLong,
    PointerLoop,
}

#[repr(C)]
pub struct Header {
    id: u16,
    flags: u16,
    questions: u16,
    answers: u16,
    authorities: u16,
    additionals: u16,
}

#[repr(C)]
pub struct Record {
    error_offset: usize,
    error_length: usize,
    name_consumed: usize,
    label_count: u32,
    ttl: u32,
    rr_type: u16,
    dns_class: u16,
    rdata_length: u16,
    name_length: u16,
    name_status: NameStatus,
    name: [u8; MAX_NAME_LENGTH],
}

impl Default for Record {
    fn default() -> Self {
        Self {
            error_offset: 0,
            error_length: 0,
            name_consumed: 0,
            label_count: 0,
            ttl: 0,
            rr_type: 0,
            dns_class: 0,
            rdata_length: 0,
            name_length: 0,
            name_status: NameStatus::Labels,
            name: [0; MAX_NAME_LENGTH],
        }
    }
}

impl Record {
    fn append_name(&mut self, bytes: &[u8]) {
        if self.name_status == NameStatus::TooLong {
            return;
        }
        let start = usize::from(self.name_length);
        let end = start + bytes.len();
        // Reserve a byte for the NUL terminator expected by some C callers.
        if end < self.name.len() {
            self.name[start..end].copy_from_slice(bytes);
            self.name_length = end as u16;
        } else {
            self.name_status = NameStatus::TooLong;
        }
    }

    fn start_label(&mut self, expanded_length: &mut usize, wire_length: usize) {
        *expanded_length = expanded_length.saturating_add(wire_length);
        if *expanded_length > MAX_NAME_LENGTH {
            self.name_status = NameStatus::TooLong;
        }
        if self.label_count != 0 {
            self.append_name(b".");
        }
        self.label_count = self.label_count.saturating_add(1);
    }

    fn append_bitstring(&mut self, label: &[u8], bit_count: u16) {
        const HEX: &[u8; 16] = b"0123456789abcdef";

        self.append_name(b"\\[x");
        for &octet in label {
            let hex = [HEX[usize::from(octet >> 4)], HEX[usize::from(octet & 0x0f)]];
            self.append_name(&hex);
        }
        let digits =
            [bit_count / 100, bit_count / 10 % 10, bit_count % 10].map(|digit| b'0' + digit as u8);
        let first = if bit_count >= 100 {
            0
        } else if bit_count >= 10 {
            1
        } else {
            2
        };
        self.append_name(b"/");
        self.append_name(&digits[first..]);
        self.append_name(b"]");
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DecodeError {
    Bounds { offset: usize, length: usize },
    Invalid,
}

fn read_bytes(
    data: &[u8],
    offset: usize,
    length: usize,
    encoded_end: usize,
) -> Result<&[u8], DecodeError> {
    let end = offset.checked_add(length).ok_or(DecodeError::Invalid)?;
    if end > encoded_end {
        return Err(DecodeError::Invalid);
    }
    data.get(offset..end)
        .ok_or(DecodeError::Bounds { offset, length })
}

fn read_array<const N: usize>(
    data: &[u8],
    offset: usize,
    encoded_end: usize,
) -> Result<[u8; N], DecodeError> {
    read_bytes(data, offset, N, encoded_end)?
        .try_into()
        .map_err(|_| DecodeError::Invalid)
}

pub(super) fn decode_header(data: &[u8]) -> Result<Header, DecodeError> {
    let [id1, id2, f1, f2, q1, q2, a1, a2, ns1, ns2, ar1, ar2] = read_array(data, 0, usize::MAX)?;
    Ok(Header {
        id: u16::from_be_bytes([id1, id2]),
        flags: u16::from_be_bytes([f1, f2]),
        questions: u16::from_be_bytes([q1, q2]),
        answers: u16::from_be_bytes([a1, a2]),
        authorities: u16::from_be_bytes([ns1, ns2]),
        additionals: u16::from_be_bytes([ar1, ar2]),
    })
}

fn decode_name(
    data: &[u8],
    start: usize,
    compression_base: usize,
    encoded_end: usize,
    allow_missing_root: bool,
    record: &mut Record,
) -> Result<(), DecodeError> {
    let mut cursor = start;
    let mut limit = encoded_end;
    let mut expanded_length: usize = 1; // Include the terminating root label.
    let mut pointer_count = 0;
    // Allocate the fixed-size table on the stack and initialize it only if a
    // pointer is followed. Targets have exactly 14 bits.
    let mut pointer_targets: Option<[u64; POINTER_SPACE / 64]> = None;

    if start < compression_base {
        return Err(DecodeError::Invalid);
    }

    loop {
        if record.name_consumed != 0 && record.name_status == NameStatus::TooLong {
            // Once past a pointer we already know how many bytes to skip.
            return Ok(());
        }
        if allow_missing_root && pointer_count == 0 && cursor == limit && cursor > start {
            // Some callers of the shared name decoder supply a length for a
            // name without a terminator. DNS questions and records require it.
            break;
        }
        let [component] = read_array(data, cursor, limit)?;
        cursor += 1;
        match component {
            0 => {
                if record.label_count == 0 {
                    record.name_status = NameStatus::Root;
                }
                break;
            }
            1..=63 => {
                let length = usize::from(component);
                let label = read_bytes(data, cursor, length, limit)?;
                cursor += length;
                record.start_label(&mut expanded_length, length + 1);
                record.append_name(label);
            }
            0x41 => {
                // RFC 2673 encodes 256 bits as a zero length byte.
                let [count] = read_array(data, cursor, limit)?;
                cursor += 1;
                let bit_count = if count == 0 { 256 } else { u16::from(count) };
                let length = usize::from(bit_count.div_ceil(8));
                let label = read_bytes(data, cursor, length, limit)?;
                cursor += length;
                record.start_label(&mut expanded_length, length + 2);
                record.append_bitstring(label, bit_count);
            }
            0x40..=0x7f => {
                // No length is known for an unrecognized extended label.
                record.label_count = record.label_count.saturating_add(1);
                record.name_status = NameStatus::UnknownExtendedLabel;
                break;
            }
            0x80..=0xbf => return Err(DecodeError::Invalid),
            0xc0..=0xff => {
                let [low] = read_array(data, cursor, limit)?;
                let relative = usize::from(u16::from_be_bytes([component & 0x3f, low]));
                let target = compression_base
                    .checked_add(relative)
                    .ok_or(DecodeError::Invalid)?;
                if pointer_count == 0 {
                    record.name_consumed = cursor + 1 - start;
                }
                pointer_count += 1;
                let seen = match pointer_targets {
                    Some(ref mut seen) => seen,
                    None => pointer_targets.insert([0; POINTER_SPACE / 64]),
                };
                let word = &mut seen[relative / 64];
                let bit = 1 << (relative % 64);
                if target == cursor - 1 || *word & bit != 0 || pointer_count > MAX_POINTERS {
                    record.name_status = NameStatus::PointerLoop;
                    return Ok(());
                }
                *word |= bit;
                cursor = target;
                limit = usize::MAX;
            }
        }
    }

    if pointer_count == 0 {
        record.name_consumed = cursor - start;
    }
    Ok(())
}

fn decode_record(
    data: &[u8],
    reported_length: usize,
    offset: usize,
    compression_base: usize,
    encoded_end: usize,
    kind: u8,
    record: &mut Record,
) -> Result<(), DecodeError> {
    if !matches!(kind, NAME | RDATA_NAME | QUESTION | RESOURCE_RECORD) {
        return Err(DecodeError::Invalid);
    }
    decode_name(
        data,
        offset,
        compression_base,
        encoded_end,
        kind == NAME,
        record,
    )?;
    let tail = offset + record.name_consumed;

    match kind {
        QUESTION => {
            let [t1, t2, c1, c2] = read_array(data, tail, encoded_end)?;
            record.rr_type = u16::from_be_bytes([t1, t2]);
            record.dns_class = u16::from_be_bytes([c1, c2]);
        }
        RESOURCE_RECORD => {
            let [t1, t2, c1, c2, ttl1, ttl2, ttl3, ttl4, len1, len2] =
                read_array(data, tail, encoded_end)?;
            record.rr_type = u16::from_be_bytes([t1, t2]);
            record.dns_class = u16::from_be_bytes([c1, c2]);
            record.ttl = u32::from_be_bytes([ttl1, ttl2, ttl3, ttl4]);
            record.rdata_length = u16::from_be_bytes([len1, len2]);

            // Honor the message boundary while allowing the C dissection to
            // present captured fields when a capture omits part of the RDATA.
            let rdata_offset = tail + 10;
            let length = usize::from(record.rdata_length);
            if length > reported_length.saturating_sub(rdata_offset) {
                return Err(DecodeError::Bounds {
                    offset: rdata_offset,
                    length,
                });
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn parse_record(
    data: &[u8],
    reported_length: usize,
    offset: usize,
    compression_base: usize,
    encoded_end: usize,
    kind: u8,
) -> Option<(u8, Record)> {
    let mut decoded = Record::default();
    let status = match decode_record(
        data,
        reported_length,
        offset,
        compression_base,
        encoded_end,
        kind,
        &mut decoded,
    ) {
        Ok(()) => OK,
        Err(DecodeError::Bounds { offset, length }) => {
            decoded.error_offset = offset;
            decoded.error_length = length;
            BOUNDS
        }
        Err(DecodeError::Invalid) => return None,
    };
    Some((status, decoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(data: &[u8], start: usize, base: usize, end: usize, kind: u8) -> Record {
        let mut record = Record::default();
        decode_record(data, data.len(), start, base, end, kind, &mut record).unwrap();
        record
    }

    fn text(record: &Record) -> &[u8] {
        let length = usize::from(record.name_length);
        assert_eq!(record.name[length], 0);
        &record.name[..length]
    }

    #[test]
    fn message_header_uses_network_byte_order_and_requires_all_counts() {
        let data = b"\x12\x34\x81\x80\x00\x01\x00\x02\x00\x03\x00\x04";
        for end in 0..data.len() {
            assert!(decode_header(&data[..end]).is_err());
        }
        let header = decode_header(data).unwrap();
        assert_eq!(header.id, 0x1234);
        assert_eq!(header.flags, 0x8180);
        assert_eq!(header.questions, 1);
        assert_eq!(header.answers, 2);
        assert_eq!(header.authorities, 3);
        assert_eq!(header.additionals, 4);
    }

    #[test]
    fn pointer_chains_are_relative_to_the_dns_message() {
        let data = b"\x00\xff\x01a\x03com\x00\x01b\xc0\x02\xc0\x07";
        let direct = name(data, 9, 2, 13, RDATA_NAME);
        let chain = name(data, 13, 2, 15, RDATA_NAME);
        assert_eq!(text(&direct), b"b.com");
        assert_eq!(direct.name_consumed, 4);
        assert_eq!(chain.name_consumed, 2);
        assert_eq!(chain.label_count, 2);
        assert_eq!(text(&chain), b"b.com");
    }

    #[test]
    fn root_and_binary_labels_preserve_name_boundaries() {
        let data = b"\x00\xc0\x00\x02\x00a\x41\x09\xab\x80\x00";
        for (offset, length) in [(0, 1), (1, 2)] {
            let root = name(data, offset, 0, usize::MAX, NAME);
            assert_eq!(root.name_status, NameStatus::Root);
            assert_eq!(root.name_consumed, length);
            assert_eq!(root.label_count, 0);
        }
        let binary = name(data, 3, 0, usize::MAX, NAME);
        assert_eq!(binary.name_status, NameStatus::Labels);
        assert_eq!(binary.label_count, 2);
        assert_eq!(text(&binary), b"\x00a.\\[xab80/9]");

        let mut full_label = [0u8; 35];
        full_label[0] = 0x41;
        full_label[2..34].fill(0x1a);
        let binary = name(&full_label, 0, 0, usize::MAX, NAME);
        assert_eq!(
            text(&binary),
            format!("\\[x{}/256]", "1a".repeat(32)).as_bytes()
        );
    }

    #[test]
    fn maximum_expanded_length_includes_label_lengths_and_root() {
        let mut data = Vec::new();
        for length in [63, 63, 63, 61] {
            data.push(length);
            data.extend(std::iter::repeat_n(b'a', usize::from(length)));
        }
        data.push(0);
        let maximum = name(&data, 0, 0, usize::MAX, NAME);
        assert_eq!(maximum.name_status, NameStatus::Labels);
        assert_eq!(maximum.name_consumed, 255);
        assert_eq!(text(&maximum).len(), 253);

        data[192] += 1;
        data.insert(data.len() - 1, b'a');
        let long = name(&data, 0, 0, usize::MAX, NAME);
        assert_eq!(long.name_status, NameStatus::TooLong);
        assert_eq!(long.name_consumed, 256);
    }

    #[test]
    fn loop_diagnostics_keep_the_original_consumed_length() {
        let direct = name(b"\xc0\x00", 0, 0, usize::MAX, NAME);
        let indirect = name(b"\x01a\xc0\x04\xc0\x00", 0, 0, usize::MAX, NAME);
        assert_eq!(direct.name_status, NameStatus::PointerLoop);
        assert_eq!(direct.name_consumed, 2);
        assert_eq!(indirect.name_status, NameStatus::PointerLoop);
        assert_eq!(indirect.name_consumed, 4);

        let mut data = vec![0; MAX_POINTERS * 2 + 3];
        for start in (0..data.len() - 1).step_by(2) {
            data[start..start + 2].copy_from_slice(&(0xc000 | (start + 2) as u16).to_be_bytes());
        }
        let long_chain = name(&data, 0, 0, usize::MAX, NAME);
        assert_eq!(long_chain.name_status, NameStatus::PointerLoop);
        assert_eq!(long_chain.name_consumed, 2);
    }

    #[test]
    fn complete_labels_and_pointer_bytes_must_fit_the_encoded_name() {
        let mut record = Record::default();
        let data = b"\xc0\x02\x01x\x00";
        let pointer = name(data, 0, 0, 2, RDATA_NAME);
        assert_eq!(text(&pointer), b"x");
        assert_eq!(pointer.name_consumed, 2);
        assert_eq!(
            decode_record(data, data.len(), 0, 0, 1, RDATA_NAME, &mut record),
            Err(DecodeError::Invalid),
        );
        assert_eq!(
            decode_record(&data[..2], 5, 0, 0, 2, RDATA_NAME, &mut record),
            Err(DecodeError::Bounds {
                offset: 2,
                length: 1
            }),
        );

        let data = b"\x01x\x00";
        let bounded = name(data, 0, 0, 2, NAME);
        assert_eq!(text(&bounded), b"x");
        let mut record = Record::default();
        assert_eq!(
            decode_record(data, data.len(), 0, 0, 2, RDATA_NAME, &mut record),
            Err(DecodeError::Invalid),
        );
        assert_eq!(
            decode_record(b"\x41\x09\xab\x80", 4, 0, 0, 3, RDATA_NAME, &mut record),
            Err(DecodeError::Invalid),
        );
    }

    #[test]
    fn resource_record_validates_rdlength_against_the_reported_message() {
        let data = b"\x00\x00\x01\x00\x01\x01\x23\x45\x67\x00\x04\xc0\x00\x02\x01";
        let question = name(data, 0, 0, usize::MAX, QUESTION);
        assert_eq!(question.name_consumed, 1);
        assert_eq!(question.rr_type, 1);
        assert_eq!(question.dns_class, 1);
        let resource_record = name(data, 0, 0, usize::MAX, RESOURCE_RECORD);
        assert_eq!(resource_record.ttl, 0x0123_4567);
        assert_eq!(resource_record.rdata_length, 4);

        let mut record = Record::default();
        let capture = &data[..11];
        assert!(decode_record(capture, 15, 0, 0, usize::MAX, RESOURCE_RECORD, &mut record).is_ok());
        let mut record = Record::default();
        assert_eq!(
            decode_record(capture, 14, 0, 0, usize::MAX, RESOURCE_RECORD, &mut record),
            Err(DecodeError::Bounds {
                offset: 11,
                length: 4
            }),
        );
        for end in 0..11 {
            let mut record = Record::default();
            assert!(
                decode_record(
                    &data[..end],
                    15,
                    0,
                    0,
                    usize::MAX,
                    RESOURCE_RECORD,
                    &mut record
                )
                .is_err()
            );
        }
    }
}
