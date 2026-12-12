// CBOR decoding based on wscbor.c, Copyright 2019-2021, Brian Sipos.
// SPDX-License-Identifier: LGPL-2.1-or-later

//! CBOR headers and item traversal (RFC 8949 sections 3 and 3.2).

const BYTE_STRING: u8 = 2;
const TEXT_STRING: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;
const TAG: u8 = 6;
const SIMPLE: u8 = 7;
const INDEFINITE: u8 = 31;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Header {
    value: u64,
    octets: u8,
    major: u8,
    minor: u8,
    invalid: u8,
}

impl Header {
    fn is_break(self) -> bool {
        self.major == SIMPLE && self.minor == INDEFINITE
    }
}

fn read_header(input: &[u8]) -> Result<Header, u8> {
    let &first = input.first().ok_or(1_u8)?;
    let major = first >> 5;
    let minor = first & 31;
    let octets: u8 = match minor {
        24 => 2,
        25 => 3,
        26 => 5,
        27 => 9,
        _ => 1,
    };
    let value = match minor {
        0..=23 => u64::from(minor),
        24..=27 => input
            .get(1..usize::from(octets))
            .ok_or(octets)?
            .iter()
            .fold(0, |value, &digit| (value << 8) | u64::from(digit)),
        _ => 0,
    };
    let invalid = minor > 27 && (minor != INDEFINITE || matches!(major, 0 | 1 | TAG));
    Ok(Header {
        value,
        octets,
        major,
        minor,
        invalid: u8::from(invalid),
    })
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Complete,
    Invalid,
    Truncated,
    OffsetOverflow,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ScanResult {
    offset: i32,
    status: Status,
    needed: u8,
}

enum ScanError {
    Invalid,
    Truncated(u8),
    OffsetOverflow,
}

enum Container {
    Indefinite,
    // A map contains two child items per pair, even when the pair count
    // uses all 64 bits of the header argument.
    Definite(u128),
}

struct Scan<'a> {
    data: &'a [u8],
    start: i32,
    offset: i32,
}

impl Scan<'_> {
    fn header(&mut self) -> Result<Header, ScanError> {
        let input = self
            .data
            .get((self.offset - self.start) as usize..)
            .unwrap_or_default();
        let head = read_header(input).map_err(ScanError::Truncated)?;
        let (offset, overflow) = self.offset.overflowing_add(i32::from(head.octets));
        self.offset = offset;
        if overflow {
            return Err(ScanError::OffsetOverflow);
        }
        Ok(head)
    }

    fn skip_string_bytes(&mut self, len: u64) -> bool {
        // Wireshark advances by the declared length of a definite string,
        // even if its payload is outside the capture. A following header
        // read will report the TVB exception if one is needed.
        let next = i32::try_from(len)
            .ok()
            .and_then(|len| self.offset.checked_add(len));
        self.offset = next.unwrap_or(i32::MAX);
        next.is_some()
    }

    fn skip_indefinite_string(&mut self, major: u8) -> Result<bool, ScanError> {
        let mut valid = true;
        loop {
            let part = self.header()?;
            if part.is_break() {
                return Ok(valid);
            }
            valid &= part.invalid == 0;
            if part.major == major {
                valid &= self.skip_string_bytes(part.value);
            } else {
                // The C API reports the wrong type and looks for the next
                // header immediately after the offending header.
                valid = false;
            }
        }
    }

    fn chunk(&mut self) -> Result<Header, ScanError> {
        let mut valid = true;
        let head = loop {
            let head = self.header()?;
            valid &= head.invalid == 0;
            if head.major != TAG {
                break head;
            }
        };

        if matches!(head.major, BYTE_STRING | TEXT_STRING) {
            valid &= if head.minor == INDEFINITE {
                self.skip_indefinite_string(head.major)?
            } else {
                self.skip_string_bytes(head.value)
            };
        }
        if valid {
            Ok(head)
        } else {
            Err(ScanError::Invalid)
        }
    }

    fn item(&mut self, max_depth: u32) -> Result<(), ScanError> {
        let mut parents = Vec::new();
        loop {
            if parents.len() > max_depth as usize {
                return Err(ScanError::Invalid);
            }
            let head = self.chunk()?;
            if head.is_break() {
                if !matches!(parents.pop(), Some(Container::Indefinite)) {
                    return Err(ScanError::Invalid);
                }
            } else if matches!(head.major, ARRAY | MAP)
                && (head.minor == INDEFINITE || head.value != 0)
            {
                let frame = if head.minor == INDEFINITE {
                    Container::Indefinite
                } else {
                    let children = u128::from(head.value) * if head.major == MAP { 2 } else { 1 };
                    Container::Definite(children)
                };
                parents.try_reserve(1).map_err(|_| ScanError::Invalid)?;
                parents.push(frame);
                continue;
            }

            // A completed child can also finish one or more definite parents.
            loop {
                match parents.last_mut() {
                    None => return Ok(()),
                    Some(Container::Indefinite) => break,
                    Some(Container::Definite(remaining)) => {
                        *remaining -= 1;
                        if *remaining != 0 {
                            break;
                        }
                        parents.pop();
                    }
                }
            }
        }
    }
}

pub(super) fn scan_item(data: &[u8], start: i32, max_depth: u32) -> ScanResult {
    let mut scan = Scan {
        data,
        start,
        offset: start,
    };
    let (status, needed) = match scan.item(max_depth) {
        Ok(()) => (Status::Complete, 0),
        Err(ScanError::Invalid) => (Status::Invalid, 0),
        Err(ScanError::Truncated(needed)) => (Status::Truncated, needed),
        Err(ScanError::OffsetOverflow) => (Status::OffsetOverflow, 0),
    };
    ScanResult {
        offset: scan.offset,
        status,
        needed,
    }
}

pub(super) fn header(bytes: &[u8]) -> Header {
    read_header(bytes).unwrap_or_else(|octets| Header {
        octets,
        ..Header::default()
    })
}

impl ScanResult {
    pub(super) fn invalid(offset: i32) -> Self {
        Self {
            offset,
            status: Status::Invalid,
            needed: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_arguments_of_each_width() {
        let examples: &[(&[u8], u64)] = &[
            (&[0x17], 23),
            (&[0x18, 0x9f], 0x9f),
            (&[0x19, 0x01, 0x02], 0x0102),
            (&[0x1a, 0x01, 0x02, 0x03, 0x04], 0x0102_0304),
            (&[0x1b, 1, 2, 3, 4, 5, 6, 7, 8], 0x0102_0304_0506_0708),
        ];
        for &(encoded, value) in examples {
            let octets = encoded.len() as u8;
            assert_eq!(
                read_header(encoded),
                Ok(Header {
                    value,
                    octets,
                    major: 0,
                    minor: encoded[0] & 31,
                    invalid: 0,
                })
            );
            for available in 1..encoded.len() {
                assert_eq!(read_header(&encoded[..available]), Err(octets));
            }
        }
        assert_eq!(read_header(&[]), Err(1));
    }

    #[test]
    fn preserves_reserved_arguments_and_break_rules() {
        for major in 0..=7 {
            for minor in 28..=30 {
                assert_eq!(read_header(&[major << 5 | minor]).unwrap().invalid, 1);
            }
            let head = read_header(&[major << 5 | INDEFINITE]).unwrap();
            assert_eq!(head.invalid != 0, matches!(major, 0 | 1 | TAG));
            assert_eq!(head.is_break(), major == SIMPLE);
        }
        assert_eq!(scan_item(&[0xff], 0, 10).status, Status::Invalid);
        assert_eq!(scan_item(&[0x81, 0xff], 0, 10).status, Status::Invalid);
        assert_eq!(scan_item(&[0x9f, 0xff], 0, 10).status, Status::Complete);
    }

    #[test]
    fn skips_nested_arrays_maps_and_strings_up_to_the_depth_limit() {
        // [{1: (_ "hi")}, []], followed by a separate integer.
        let item = [0x82, 0xa1, 0x01, 0x9f, 0x62, b'h', b'i', 0xff, 0x80, 0x01];
        assert_eq!(
            scan_item(&item, 5, 3),
            ScanResult {
                offset: 14,
                status: Status::Complete,
                needed: 0
            }
        );
        assert_eq!(
            scan_item(&item, 5, 2),
            ScanResult {
                offset: 9,
                status: Status::Invalid,
                needed: 0
            }
        );
        let mut nested = vec![0x81; 512];
        nested.push(0x00);
        assert_eq!(scan_item(&nested, 0, 512).status, Status::Complete);
        assert_eq!(scan_item(&nested, 0, 511).status, Status::Invalid);
    }

    #[test]
    fn preserves_string_and_tag_error_offsets() {
        // A definite string may end beyond the bytes available to read.
        assert_eq!(
            scan_item(&[0x42, b'a'], 7, 0),
            ScanResult {
                offset: 10,
                status: Status::Complete,
                needed: 0
            }
        );
        let wrong_type = [0x7f, 0x01, 0x61, b'a', 0xff];
        let result = scan_item(&wrong_type, 0, 0);
        assert_eq!((result.offset, result.status), (5, Status::Invalid));
        let invalid_tag = scan_item(&[0xdd, 0x01], 0, 0);
        assert_eq!(
            (invalid_tag.offset, invalid_tag.status),
            (2, Status::Invalid)
        );
        assert_eq!(
            scan_item(&[0xc1, 0x19, 0x12], 5, 0),
            ScanResult {
                offset: 6,
                status: Status::Truncated,
                needed: 3
            }
        );
    }

    #[test]
    fn handles_wide_map_counts_and_offset_overflow() {
        let mut item = [0xff; 9];
        item[0] = 0xbb;
        assert_eq!(
            scan_item(&item, 0, 1),
            ScanResult {
                offset: 9,
                status: Status::Truncated,
                needed: 1
            }
        );
        let string = scan_item(&[0x5a, 0x80, 0x00, 0x00, 0x00], 0, 0);
        assert_eq!((string.offset, string.status), (i32::MAX, Status::Invalid));
        assert_eq!(
            scan_item(&[0x00], i32::MAX, 0),
            ScanResult {
                offset: i32::MIN,
                status: Status::OffsetOverflow,
                needed: 0
            }
        );
    }
}
