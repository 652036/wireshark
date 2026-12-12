// SPDX-License-Identifier: GPL-2.0-or-later

//! TLS presentation language vectors and Hello version discovery (RFC 8446
//! §§3.4 and 4.1, RFC 9147 §5.3). The scan is stateless, including on a
//! retransmission. The full dissector in C reports handshakes it cannot parse.

const TLS12: u16 = 0x0303;
const DTLS12: u16 = 0xfefd;
const SUPPORTED_VERSIONS: u16 = 43;
// SHA-256("HelloRetryRequest"), RFC 8446 §4.1.3.
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Header {
    Complete,
    NoRoom,
    Truncated,
}

#[repr(C)]
#[derive(Debug)]
pub(super) struct Vector {
    declared: u32,
    usable: u32,
    width: u8,
    header: Header,
}

/// The maximum value in the type definition determines the prefix width.
/// Only the prefix needs to be captured here. The enclosing vector limits
/// the logical payload even when further bytes are present in the TVB.
pub(super) fn vector(input: &[u8], remaining: u32, maximum: u32) -> Vector {
    let width = (32 - maximum.leading_zeros()).max(1).div_ceil(8);
    let mut result = Vector {
        declared: 0,
        usable: 0,
        width: width as u8,
        header: Header::NoRoom,
    };
    if let Some(room) = remaining.checked_sub(width) {
        result.header = Header::Truncated;
        if let Some(prefix) = input.get(..width as usize) {
            result.header = Header::Complete;
            result.declared = prefix.iter().fold(0, |n, &byte| (n << 8) | u32::from(byte));
            result.usable = result.declared.min(room);
        }
    }
    result
}

#[repr(C)]
#[derive(Debug, Default)]
pub(super) struct Hello {
    version: u16,
    supported: u8,
    retry: u8,
}

fn take<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = cursor.split_at_checked(len)?;
    *cursor = tail;
    Some(head)
}

fn two(cursor: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(cursor, 2)?.try_into().ok()?))
}

fn octet_vector(cursor: &mut &[u8]) -> Option<()> {
    let (&length, tail) = cursor.split_first()?;
    *cursor = tail.get(usize::from(length)..)?;
    Some(())
}

fn find_versions(mut body: &[u8], client: bool, dtls: bool) -> Option<&[u8]> {
    octet_vector(&mut body)?; // legacy_session_id
    if client {
        if dtls {
            octet_vector(&mut body)?; // legacy_cookie
        }
        let suites = two(&mut body)?;
        take(&mut body, usize::from(suites))?;
        octet_vector(&mut body)?; // compression methods
    } else {
        take(&mut body, 3)?; // selected cipher suite and compression method
    }

    // A DTLS fragment may contain only the beginning of the list. A fully
    // captured extension can still be used before the missing portion.
    let length = usize::from(two(&mut body)?);
    let mut extensions = body.get(..length.min(body.len()))?;
    while !extensions.is_empty() {
        let kind = two(&mut extensions)?;
        let size = two(&mut extensions)?;
        let value = take(&mut extensions, usize::from(size))?;
        if kind == SUPPORTED_VERSIONS {
            return Some(value);
        }
    }
    None
}

pub(super) fn hello(mut input: &[u8], client: bool) -> Hello {
    let Some(version) = two(&mut input) else {
        return Hello::default();
    };
    let mut result = Hello {
        version,
        ..Hello::default()
    };
    if !matches!(version, TLS12 | DTLS12) {
        return result;
    }
    let Some(random) = take(&mut input, 32) else {
        return result;
    };
    result.retry = u8::from(!client && random == RETRY_RANDOM);
    if let Some(value) = find_versions(input, client, version == DTLS12) {
        result.supported = 1;
        if let (false, [major, minor]) = (client, value) {
            result.version = u16::from_be_bytes([*major, *minor]);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn width_comes_from_the_vector_definition() {
        for (max, width, value) in [
            (0, 1, 1),
            (255, 1, 1),
            (256, 2, 0x0102),
            (65535, 2, 0x0102),
            (65536, 3, 0x010203),
            (0xffffff, 3, 0x010203),
            (0x1000000, 4, 0x01020304),
            (u32::MAX, 4, 0x01020304),
        ] {
            let bytes = [1, 2, 3, 4];
            let v = vector(&bytes, u32::MAX, max);
            assert_eq!(v.header, Header::Complete);
            assert_eq!((v.width, v.declared, v.usable), (width, value, value));
            for end in 0..width {
                assert_eq!(vector(&bytes, end.into(), max).header, Header::NoRoom);
                assert_eq!(
                    vector(&bytes[..end as usize], 4, max).header,
                    Header::Truncated
                );
            }
        }
        let v = vector(&[255; 4], 11, u32::MAX);
        assert_eq!((v.declared, v.usable), (u32::MAX, 7));
    }

    #[test]
    fn client_versions_respect_cookie_and_extension_boundaries() {
        for version in [TLS12, DTLS12] {
            let mut data = version.to_be_bytes().to_vec();
            data.extend([0; 32]);
            data.extend([2, 7, 8]);
            if version == DTLS12 {
                data.extend([3, 8, 9, 10]);
            }
            data.extend([0, 2, 0x13, 1, 1, 0]);
            let end = data.len() + 1;
            data.extend([0, 11, 0, 23, 0, 0, 0, 43, 0, 3, 2, 3, 4]);
            for cut in 0..data.len() {
                assert_eq!(hello(&data[..cut], true).supported, 0);
            }
            let result = hello(&data, true);
            assert_eq!(
                (result.version, result.supported, result.retry),
                (version, 1, 0)
            );
            data[end] = 4;
            assert_eq!(hello(&data, true).supported, 0);
        }
    }

    #[test]
    fn server_version_and_hello_retry_request() {
        let mut data = TLS12.to_be_bytes().to_vec();
        data.extend(RETRY_RANDOM);
        data.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        let result = hello(&data, false);
        assert_eq!(
            (result.version, result.supported, result.retry),
            (0x0304, 1, 1)
        );
        for cut in 2..data.len() {
            let result = hello(&data[..cut], false);
            assert_eq!((result.version, result.supported), (TLS12, 0));
        }
        data[2] ^= 1;
        assert_eq!(hello(&data, false).retry, 0);
        data[1] = 2;
        assert_eq!(hello(&data, false).version, 0x0302);
        assert_eq!(hello(&data, false).supported, 0);
    }
}
