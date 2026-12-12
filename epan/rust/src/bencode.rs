// SPDX-License-Identifier: GPL-2.0-or-later

//! Bencode framing and scalar decoding for the Wireshark dissector.
//!
//! The parser walks one root value and emits events in wire order. A bounded
//! stack tracks list and dictionary state. Events carry byte offsets for the
//! C protocol tree and the parser retains no references to packet data.

// Shared with bencode.h. The original dissector allows levels 0 through 10.
const MAX_COLLECTIONS: usize = 11;

const LIST: u8 = 1;
const DICT_KEY: u8 = 2;
const DICT_VALUE: u8 = 3;
const DICT_ENTRY_END: u8 = 4;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    String,
    Integer,
    ListStart,
    DictStart,
    Key,
    EntryEnd,
    Truncated,
    InvalidString,
    InvalidStringLength,
    InvalidInteger,
    TooDeep,
    InvalidKey,
    InvalidValue,
    InvalidType,
    Bounds,
}

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    integer: i64,
    offset: u32,
    length: u32,
    prefix_length: u32,
    kind: Kind,
    depth: u8,
}

impl Event {
    fn span(kind: Kind, depth: u8, offset: u32, length: u32) -> Self {
        Self {
            integer: 0,
            offset,
            length,
            prefix_length: 0,
            kind,
            depth,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Frame {
    key_offset: u32,
    value_offset: u32,
    phase: u8,
}

#[repr(C)]
#[derive(Default)]
pub struct Parser {
    frames: [Frame; MAX_COLLECTIONS],
    offset: u32,
    depth: u8,
    started: u8,
    failed: u8,
}

struct Packet<'a> {
    captured: &'a [u8],
    reported: u32,
}

struct Error {
    kind: Kind,
    offset: u32,
    length: u32,
}

impl Error {
    fn span(kind: Kind, offset: u32, length: u32) -> Self {
        Self {
            kind,
            offset,
            length,
        }
    }
}

impl Packet<'_> {
    fn remaining(&self, offset: u32) -> u32 {
        self.reported.saturating_sub(offset)
    }

    fn byte(&self, offset: u32) -> Result<u8, Error> {
        self.captured
            .get(offset as usize)
            .copied()
            .ok_or_else(|| Error::span(Kind::Bounds, offset, 1))
    }

    fn string(&self, offset: u32, kind: Kind, depth: u8) -> Result<Event, Error> {
        let length = self.remaining(offset);
        let invalid = || Error::span(Kind::InvalidString, offset, length);
        if length < 2 {
            return Err(invalid());
        }

        let mut value_length = 0u32;
        let mut leading_zero = false;
        for cursor in offset..self.reported {
            let octet = self.byte(cursor)?;
            if octet == b':' && cursor > offset {
                let payload_offset = cursor + 1;
                if value_length > self.remaining(payload_offset) {
                    return Err(Error::span(Kind::InvalidStringLength, offset, length));
                }
                let prefix_length = payload_offset - offset;
                return Ok(Event {
                    prefix_length,
                    ..Event::span(kind, depth, offset, prefix_length + value_length)
                });
            }
            if !octet.is_ascii_digit() || leading_zero {
                return Err(invalid());
            }
            leading_zero = octet == b'0' && cursor == offset;
            value_length = value_length
                .checked_mul(10)
                .and_then(|value| value.checked_add(u32::from(octet - b'0')))
                .ok_or_else(invalid)?;
        }
        Err(Error::span(Kind::Truncated, offset, length))
    }

    fn integer(&self, offset: u32, depth: u8) -> Result<Event, Error> {
        let length = self.remaining(offset);
        if length < 3 {
            return Err(Error::span(Kind::InvalidInteger, offset, length));
        }

        let mut negative = false;
        let mut leading_zero = false;
        let mut magnitude = 0u64;
        for cursor in offset + 1..self.reported {
            let used = cursor + 1 - offset;
            let octet = self.byte(cursor)?;
            match octet {
                b'e' => {
                    // Retain the C dissector's interpretation of i-e as zero.
                    let value = if negative && magnitude == i64::MIN.unsigned_abs() {
                        i64::MIN
                    } else {
                        let value = i64::try_from(magnitude)
                            .map_err(|_| Error::span(Kind::InvalidInteger, offset, used))?;
                        if negative { -value } else { value }
                    };
                    return Ok(Event {
                        integer: value,
                        ..Event::span(Kind::Integer, depth, offset, used)
                    });
                }
                b'-' if used == 2 => negative = true,
                b'0' if used == 2 => leading_zero = true,
                b'0'..=b'9' if !leading_zero && !(octet == b'0' && used == 3 && negative) => {
                    magnitude = magnitude
                        .checked_mul(10)
                        .and_then(|value| value.checked_add(u64::from(octet - b'0')))
                        .ok_or_else(|| Error::span(Kind::InvalidInteger, offset, used))?;
                }
                _ => {
                    return Err(Error::span(
                        Kind::InvalidInteger,
                        offset,
                        self.remaining(cursor + 1),
                    ));
                }
            }
        }
        Err(Error::span(Kind::Truncated, offset, 0))
    }
}

impl Parser {
    fn next_value(&mut self, input: &Packet<'_>) -> Event {
        match self.parse_value(input) {
            Ok(event) => event,
            Err(error) => self.fail(error),
        }
    }

    fn parse_value(&mut self, input: &Packet<'_>) -> Result<Event, Error> {
        let offset = self.offset;
        let remaining = input.remaining(offset);
        if usize::from(self.depth) == MAX_COLLECTIONS {
            return Err(Error::span(Kind::TooDeep, offset, remaining));
        }
        if remaining == 0 {
            return Err(Error::span(Kind::Truncated, offset, 0));
        }

        let event = match input.byte(offset)? {
            kind @ (b'l' | b'd') => {
                let (kind, phase) = if kind == b'l' {
                    (Kind::ListStart, LIST)
                } else {
                    (Kind::DictStart, DICT_KEY)
                };
                let depth = self.depth;
                self.frames[usize::from(depth)] = Frame {
                    phase,
                    ..Frame::default()
                };
                self.depth += 1;
                self.offset += 1;
                return Ok(Event::span(kind, depth, offset, remaining));
            }
            b'i' => input.integer(offset, self.depth)?,
            b'0'..=b'9' => input.string(offset, Kind::String, self.depth)?,
            _ => return Err(Error::span(Kind::InvalidType, offset, remaining)),
        };
        self.offset += event.length;
        Ok(event)
    }

    fn fail(&mut self, error: Error) -> Event {
        let event = Event::span(error.kind, self.depth, error.offset, error.length);
        if error.kind == Kind::Bounds {
            // The caller raises a tvbuff exception for missing captured bytes.
            self.depth = 0;
        } else {
            self.failed = 1;
        }
        event
    }

    fn next(&mut self, input: &Packet<'_>) -> Option<Event> {
        loop {
            if self.depth == 0 {
                if self.started != 0 {
                    return None;
                }
                self.started = 1;
                return Some(self.next_value(input));
            }

            let frame = &mut self.frames[usize::from(self.depth - 1)];
            let offset = self.offset;
            let remaining = input.remaining(offset);
            if self.failed != 0 {
                let depth = self.depth;
                self.depth -= 1;
                if matches!(frame.phase, DICT_VALUE | DICT_ENTRY_END) {
                    return Some(Event::span(
                        Kind::InvalidValue,
                        depth,
                        frame.value_offset,
                        input.remaining(frame.value_offset),
                    ));
                }
                continue;
            }

            match frame.phase {
                DICT_VALUE => {
                    // The shortest values are two bytes long.
                    if remaining < 2 {
                        self.failed = 1;
                        continue;
                    }
                    frame.phase = DICT_ENTRY_END;
                    return Some(self.next_value(input));
                }
                DICT_ENTRY_END => {
                    frame.phase = DICT_KEY;
                    return Some(Event::span(
                        Kind::EntryEnd,
                        self.depth,
                        frame.key_offset,
                        offset - frame.key_offset,
                    ));
                }
                LIST | DICT_KEY => {
                    if remaining == 0 {
                        return Some(self.fail(Error::span(Kind::Truncated, offset, 0)));
                    }
                    match input.byte(offset) {
                        Ok(b'e') => {
                            self.offset += 1;
                            self.depth -= 1;
                            continue;
                        }
                        Err(error) => return Some(self.fail(error)),
                        Ok(_) => {}
                    }
                    if frame.phase == LIST {
                        return Some(self.next_value(input));
                    }
                    match input.string(offset, Kind::Key, self.depth) {
                        Ok(event) => {
                            self.offset += event.length;
                            *frame = Frame {
                                phase: DICT_VALUE,
                                key_offset: offset,
                                value_offset: self.offset,
                            };
                            return Some(event);
                        }
                        Err(error) if error.kind == Kind::Bounds => return Some(self.fail(error)),
                        Err(_) => {
                            return Some(self.fail(Error::span(
                                Kind::InvalidKey,
                                offset,
                                remaining,
                            )));
                        }
                    }
                }
                _ => return None,
            }
        }
    }
}

impl Parser {
    pub(super) fn advance(&mut self, captured: &[u8], reported: u32) -> Option<Event> {
        if usize::from(self.depth) > MAX_COLLECTIONS {
            return None;
        }
        self.next(&Packet { captured, reported })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(data: &[u8], reported: u32) -> Vec<Event> {
        let mut parser = Parser::default();
        let packet = Packet {
            captured: data,
            reported,
        };
        std::iter::from_fn(|| parser.next(&packet)).collect()
    }

    fn decode(data: &[u8]) -> Vec<Event> {
        events(data, data.len() as u32)
    }

    #[test]
    fn nested_entries_and_values_have_wire_offsets() {
        let output = decode(b"d1:ali42e0:e1:bd1:ci-1eee");
        let ranges: Vec<_> = output
            .iter()
            .map(|event| (event.kind, event.depth, event.offset, event.length))
            .collect();
        assert_eq!(
            ranges,
            [
                (Kind::DictStart, 0, 0, 25),
                (Kind::Key, 1, 1, 3),
                (Kind::ListStart, 1, 4, 21),
                (Kind::Integer, 2, 5, 4),
                (Kind::String, 2, 9, 2),
                (Kind::EntryEnd, 1, 1, 11),
                (Kind::Key, 1, 12, 3),
                (Kind::DictStart, 1, 15, 10),
                (Kind::Key, 2, 16, 3),
                (Kind::Integer, 2, 19, 4),
                (Kind::EntryEnd, 2, 16, 7),
                (Kind::EntryEnd, 1, 12, 12),
            ]
        );
        assert_eq!(output[3].integer, 42);
        assert_eq!(output[4].prefix_length, 2);
        assert_eq!(output[9].integer, -1);
    }

    #[test]
    fn strings_are_byte_ranges_and_length_overflow_is_rejected() {
        let output = decode(b"3:a\x00\xffi12e");
        assert_eq!(output.len(), 1);
        assert_eq!(output[0].kind, Kind::String);
        assert_eq!(output[0].length, 5);
        assert_eq!(output[0].prefix_length, 2);
        for invalid in [b"1".as_slice(), b"01:x", b"1x:a", b"8589934593:a"] {
            assert_eq!(decode(invalid)[0].kind, Kind::InvalidString);
        }
        assert_eq!(decode(b"6:abc")[0].kind, Kind::InvalidStringLength);
        assert_eq!(decode(b"2147483648:a")[0].kind, Kind::InvalidStringLength);
    }

    #[test]
    fn integer_syntax_and_i64_limits_are_checked() {
        for (data, value) in [
            (b"i0e".as_slice(), 0),
            (b"i-e", 0),
            (b"i9223372036854775807e", i64::MAX),
            (b"i-9223372036854775808e", i64::MIN),
        ] {
            let output = decode(data);
            assert_eq!(output[0].kind, Kind::Integer);
            assert_eq!(output[0].integer, value);
        }
        for data in [
            b"ie".as_slice(),
            b"i-0e",
            b"i01e",
            b"i1-2e",
            b"i1xe",
            b"i9223372036854775808e",
            b"i-9223372036854775809e",
            b"i18446744073709551616e",
        ] {
            assert_eq!(decode(data)[0].kind, Kind::InvalidInteger);
        }
    }

    #[test]
    fn capture_truncation_and_incomplete_bencoding_are_distinct() {
        let cut = events(b"d1", 6);
        assert_eq!(cut[1], Event::span(Kind::Bounds, 1, 2, 1));
        let cut = events(b"4:ab", 6);
        assert_eq!(cut[0].kind, Kind::String);
        assert_eq!(cut[0].length, 6);

        assert_eq!(decode(b"112")[0], Event::span(Kind::Truncated, 0, 0, 3));
        assert_eq!(decode(b"i123")[0], Event::span(Kind::Truncated, 0, 0, 0));
        assert_eq!(decode(b"l0:")[2], Event::span(Kind::Truncated, 1, 3, 0));
        assert_eq!(decode(b"d1:a")[2], Event::span(Kind::InvalidValue, 1, 4, 0));
        assert_eq!(decode(b"d1:a5:ab")[2].kind, Kind::InvalidStringLength);
        assert_eq!(decode(b"d1:a5:ab")[3].kind, Kind::InvalidValue);
        assert_eq!(decode(b"di1ei2ee")[1].kind, Kind::InvalidKey);
    }

    #[test]
    fn nested_failures_report_all_enclosing_dictionary_values() {
        let mut input = b"d1:a".repeat(MAX_COLLECTIONS);
        input.extend_from_slice(b"0:");
        input.extend(std::iter::repeat_n(b'e', MAX_COLLECTIONS));
        let output = decode(&input);
        assert_eq!(output[2 * MAX_COLLECTIONS].kind, Kind::TooDeep);
        let failed = &output[2 * MAX_COLLECTIONS + 1..];
        assert_eq!(failed.len(), MAX_COLLECTIONS);
        for (index, error) in failed.iter().enumerate() {
            let depth = MAX_COLLECTIONS - index;
            assert_eq!(error.kind, Kind::InvalidValue);
            assert_eq!(usize::from(error.depth), depth);
            assert_eq!(error.offset as usize, depth * 4);
        }
    }

    #[test]
    fn sibling_collections_reuse_stack_slots() {
        let mut input = vec![b'l'];
        input.extend_from_slice(&b"le".repeat(600));
        input.push(b'e');
        let output = decode(&input);
        assert_eq!(output.len(), 601);
        assert!(output.iter().all(|event| event.kind == Kind::ListStart));
    }
}
