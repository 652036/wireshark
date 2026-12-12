// SPDX-License-Identifier: GPL-2.0-or-later

//! X.690 §§8.1.2–8.1.3. Definite lengths describe a value which may be
//! outside the capture. An indefinite length requires finding its matching
//! end-of-contents (EOC) within the capture. Skip definite children in one
//! step, even if they contain zero octets that look like an EOC.

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Status {
    #[default]
    Ok,
    Truncated,
    Invalid,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Identifier {
    tag: u32,
    octets: u8,
    ber_class: u8,
    constructed: u8,
    status: Status,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Length {
    value: u32,
    last: Identifier,
    octets: u8,
    indefinite: u8,
    status: Status,
}

pub(super) fn identifier(input: &[u8]) -> Result<Identifier, Status> {
    let (&first, rest) = input.split_first().ok_or(Status::Truncated)?;
    let mut id = Identifier {
        tag: u32::from(first & 31),
        octets: 1,
        ber_class: first >> 6,
        constructed: (first >> 5) & 1,
        status: Status::Ok,
    };
    if id.tag != 31 {
        return Ok(id);
    }

    // The first base-128 digit must be nonzero. The public BER API
    // represents tags in 32 bits, so at most five digits can fit.
    if rest.first().is_some_and(|b| b & 127 == 0) {
        return Err(Status::Invalid);
    }
    id.tag = 0;
    for &digit in rest {
        id.tag = id.tag.checked_mul(128).ok_or(Status::Invalid)? | u32::from(digit & 127);
        id.octets += 1;
        if digit & 128 == 0 {
            return Ok(id);
        }
        if id.octets == 6 {
            return Err(Status::Invalid);
        }
    }
    Err(Status::Truncated)
}

fn length_octets(input: &[u8]) -> Result<Length, Status> {
    let (&first, rest) = input.split_first().ok_or(Status::Truncated)?;
    let mut len = Length {
        octets: 1,
        ..Length::default()
    };
    match first {
        0..=127 => len.value = first.into(),
        128 => len.indefinite = 1,
        255 => return Err(Status::Invalid), // reserved in X.690
        _ => {
            let width = first & 127;
            let digits = rest.get(..usize::from(width)).ok_or(Status::Truncated)?;
            // BER permits leading zero octets. Preserve Wireshark's signed
            // length cap without letting a large value wrap to a small one.
            let value = digits
                .iter()
                .fold(0_u32, |n, &b| n.saturating_mul(256) | u32::from(b));
            len.value = value.min(i32::MAX as u32);
            len.octets += width;
        }
    }
    Ok(len)
}

pub(super) fn length(input: &[u8], max_depth: u32) -> Result<Length, Status> {
    let mut result = length_octets(input)?;
    if result.indefinite == 0 {
        return Ok(result);
    }

    // No recursion or heap stack. Every iteration consumes at least two
    // octets or returns an error, including on clipped nested values.
    let body = input.get(1..).ok_or(Status::Truncated)?;
    let mut rest = body;
    let mut depth = 1;
    while depth != 0 {
        if let Some(tail) = rest.strip_prefix(&[0, 0]) {
            rest = tail;
            depth -= 1;
            continue;
        }
        if depth >= max_depth {
            return Err(Status::Invalid);
        }
        let id = identifier(rest)?;
        result.last = id;
        rest = rest
            .get(usize::from(id.octets)..)
            .ok_or(Status::Truncated)?;
        let child = length_octets(rest)?;
        rest = rest
            .get(usize::from(child.octets)..)
            .ok_or(Status::Truncated)?;
        if child.indefinite != 0 {
            depth += 1;
        } else {
            rest = rest.get(child.value as usize..).ok_or(Status::Truncated)?;
        }
    }
    result.value = (body.len() - rest.len()).min(i32::MAX as usize) as u32;
    Ok(result)
}

impl Identifier {
    pub(super) fn error(status: Status) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

impl Length {
    pub(super) fn error(status: Status) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_and_construction() {
        for first in 0..=u8::MAX {
            if first & 31 != 31 {
                let id = identifier(&[first]).unwrap();
                assert_eq!(id.tag, u32::from(first & 31));
                assert_eq!(id.ber_class, first / 64);
                assert_eq!(id.constructed != 0, first & 32 != 0);
                assert_eq!(id.octets, 1);
            }
        }
    }

    #[test]
    fn long_tags_must_fit_the_abi() {
        let max = [0xbf, 0x8f, 0xff, 0xff, 0xff, 0x7f];
        let id = identifier(&max).unwrap();
        assert_eq!((id.tag, id.octets), (u32::MAX, 6));
        for end in 0..max.len() {
            assert_eq!(identifier(&max[..end]), Err(Status::Truncated));
        }
        assert_eq!(identifier(&[31, 128, 31]), Err(Status::Invalid));
        assert_eq!(
            identifier(&[31, 144, 128, 128, 128, 0]),
            Err(Status::Invalid)
        );
    }

    #[test]
    fn definite_length_only_requires_its_header() {
        let cases: &[(&[u8], u32)] = &[
            (&[0], 0),
            (&[127], 127),
            (&[129, 128], 128),
            (&[130, 1, 0], 256),
            (&[133, 0, 0, 0, 0, 7], 7),
            (&[132, 0xff, 0xff, 0xff, 0xff], i32::MAX as u32),
            (&[133, 1, 0, 0, 0, 0], i32::MAX as u32),
        ];
        for &(data, value) in cases {
            let len = length(data, 100).unwrap();
            assert_eq!(len.value, value);
            assert_eq!(usize::from(len.octets), data.len());
            assert_eq!(len.indefinite, 0);
            for end in 0..data.len() {
                assert_eq!(length(&data[..end], 100), Err(Status::Truncated));
            }
        }
        assert_eq!(length(&[255], 100), Err(Status::Invalid));
    }

    #[test]
    fn scan_nested_lengths_without_consuming_siblings() {
        let input = [128, 48, 128, 4, 2, 0, 0, 0, 0, 159, 31, 1, 7, 0, 0, 2, 1, 1];
        let len = length(&input, 100).unwrap();
        assert_eq!((len.value, len.octets, len.indefinite), (14, 1, 1));
        assert_eq!((len.last.ber_class, len.last.tag), (2, 31));
        for end in 0..15 {
            assert_eq!(length(&input[..end], 100), Err(Status::Truncated));
        }
        assert_eq!(length(&[128, 0, 0], 1).unwrap().value, 2);
        assert_eq!(length(&input, 2), Err(Status::Invalid));
    }

    #[test]
    fn enforce_nesting_budget() {
        let mut input = vec![128];
        input.extend([48, 128].repeat(99));
        input.extend([0, 0].repeat(100));
        assert_eq!(length(&input, 100).unwrap().value, 398);
        assert_eq!(length(&input, 99), Err(Status::Invalid));
    }
}
