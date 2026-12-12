// SPDX-License-Identifier: GPL-2.0-or-later

//! Variable-length integer decoders for `tvb_get_varint`. Keep the value
//! accumulated before a failed read and let C apply tvbuff bounds exceptions
//! at the same byte range as the corresponding accessor.

const MAX_BASE128_BYTES: usize = 10;
const MAX_QUIC_BYTES: usize = 8;

// Formats from varint.h.
pub(super) const PROTOBUF: u8 = 0x02;
const QUIC: u8 = 0x04;
const ZIGZAG: u8 = 0x08;
const SDNV: u8 = 0x10;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Decoded {
    value: u64,
    consumed: u8,
    missing_offset: u8,
    missing_length: u8,
}

impl Decoded {
    fn complete(value: u64, consumed: u8) -> Self {
        Self {
            value,
            consumed,
            ..Self::default()
        }
    }

    fn missing(value: u64, offset: u8, length: u8) -> Self {
        Self {
            value,
            missing_offset: offset,
            missing_length: length,
            ..Self::default()
        }
    }
}

fn base128(input: &[u8], limit: u8, encoding: u8) -> Decoded {
    let limit = usize::from(limit).min(MAX_BASE128_BYTES);
    let mut value = 0;
    for (index, &octet) in input.iter().take(limit).enumerate() {
        let digit = u64::from(octet & 0x7f);
        if encoding == SDNV {
            if value > u64::MAX >> 7 {
                return Decoded {
                    value,
                    ..Decoded::default()
                };
            }
            value = (value << 7) | digit;
        } else {
            // The tenth Protobuf/ZigZag octet contributes only its low bit.
            value |= digit << (index * 7);
        }

        if octet & 0x80 == 0 {
            if encoding == ZIGZAG {
                value = (value >> 1) ^ 0_u64.wrapping_sub(value & 1);
            }
            return Decoded::complete(value, (index + 1) as u8);
        }
    }

    if input.len() < limit {
        return Decoded::missing(value, input.len() as u8, 1);
    }
    Decoded {
        value,
        ..Decoded::default()
    }
}

fn quic(input: &[u8]) -> Decoded {
    let Some((&first, tail)) = input.split_first() else {
        return Decoded::missing(0, 0, 1);
    };
    let size = 1 << (first >> 6);
    let Some(digits) = tail.get(..usize::from(size - 1)) else {
        // The first octet was read, but the full network-order read failed.
        return Decoded::missing(first.into(), 0, size);
    };
    let value = digits
        .iter()
        .fold(u64::from(first & 0x3f), |value, &digit| {
            (value << 8) | u64::from(digit)
        });
    Decoded::complete(value, size)
}

pub(super) fn decode(input: &[u8], limit: u8, encoding: u8) -> Decoded {
    match encoding {
        PROTOBUF | ZIGZAG | SDNV => base128(input, limit, encoding),
        QUIC => quic(input),
        _ => Decoded::default(),
    }
}

pub(super) fn max_size(encoding: u8) -> usize {
    if encoding == QUIC {
        MAX_QUIC_BYTES
    } else {
        MAX_BASE128_BYTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_accumulates_little_endian_digits() {
        assert_eq!(
            decode(&[0xac, 0x02, 0xee], 10, PROTOBUF),
            Decoded::complete(300, 2)
        );
        assert_eq!(decode(&[0x81], 10, PROTOBUF), Decoded::missing(1, 1, 1));
        assert_eq!(
            decode(&[0x81, 0x02], 1, PROTOBUF),
            Decoded {
                value: 1,
                ..Decoded::default()
            }
        );
        assert_eq!(decode(&[], 0, PROTOBUF), Decoded::default());
        assert_eq!(
            decode(&[0xff; 10], u8::MAX, PROTOBUF),
            Decoded {
                value: u64::MAX,
                ..Decoded::default()
            }
        );

        let mut maximum = [0xff; 10];
        maximum[9] = 1;
        assert_eq!(
            decode(&maximum, 10, PROTOBUF),
            Decoded::complete(u64::MAX, 10)
        );
        maximum[9] = 2;
        assert_eq!(
            decode(&maximum, 10, PROTOBUF),
            Decoded::complete(u64::MAX >> 1, 10)
        );
    }

    #[test]
    fn zigzag_decodes_sign_after_termination() {
        for (input, decoded) in [
            (&[0][..], 0_i64),
            (&[1], -1),
            (&[2], 1),
            (&[3], -2),
            (&[0x81, 1], -65),
        ] {
            assert_eq!(
                decode(input, 10, ZIGZAG),
                Decoded::complete(decoded as u64, input.len() as u8)
            );
        }
        assert_eq!(decode(&[0x81], 10, ZIGZAG), Decoded::missing(1, 1, 1));
        let mut minimum = [0xff; 10];
        minimum[9] = 1;
        assert_eq!(
            decode(&minimum, 10, ZIGZAG),
            Decoded::complete(i64::MIN as u64, 10)
        );
    }

    #[test]
    fn sdnv_accumulates_big_endian_digits_and_checks_overflow() {
        assert_eq!(decode(&[0x82, 0x2c], 10, SDNV), Decoded::complete(300, 2));
        assert_eq!(decode(&[0x81], 10, SDNV), Decoded::missing(1, 1, 1));

        let mut maximum = [0xff; 10];
        maximum[0] = 0x81;
        maximum[9] = 0x7f;
        assert_eq!(decode(&maximum, 10, SDNV), Decoded::complete(u64::MAX, 10));

        let mut overflow = [0x80; 10];
        overflow[0] = 0x82;
        overflow[9] = 0;
        assert_eq!(
            decode(&overflow[..9], 10, SDNV),
            Decoded::missing(1 << 57, 9, 1)
        );
        assert_eq!(
            decode(&overflow, 10, SDNV),
            Decoded {
                value: 1 << 57,
                ..Decoded::default()
            }
        );
    }

    #[test]
    fn quic_width_comes_from_the_first_two_bits() {
        let cases: &[(&[u8], u64)] = &[
            (&[0x3f], 63),
            (&[0x7b, 0xbd], 15_293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0xff; 8], (1 << 62) - 1),
        ];
        for &(input, value) in cases {
            let width = input.len() as u8;
            assert_eq!(decode(input, 0, QUIC), Decoded::complete(value, width));
            for end in 1..input.len() {
                assert_eq!(
                    decode(&input[..end], 8, QUIC),
                    Decoded::missing(input[0].into(), 0, width)
                );
            }
        }
        assert_eq!(decode(&[], 0, QUIC), Decoded::missing(0, 0, 1));
        assert_eq!(decode(&[0x40, 1, 0xff], 0, QUIC), Decoded::complete(1, 2));
    }
}
