// SPDX-License-Identifier: GPL-2.0-or-later

//! IPv4 and TCP share the same option framing. The length includes its
//! own header. EOL and NOP each consume a single octet. The enclosing
//! header, not any following payload, sets the logical limit.

const END: u8 = 0;
const NOP: u8 = 1;
const LOOSE_ROUTE: u8 = 131;
const STRICT_ROUTE: u8 = 137;
pub(super) const MAX_OPTIONS: usize = 40;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Status {
    Ok,
    NoLength,
    TooShort,
    TooLong,
    NonzeroPadding,
    #[default]
    Truncated,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Header {
    kind: u8,
    length: u8,
    status: Status,
    needed: u8,
}

pub(super) fn option(bytes: &[u8], remaining: usize, after_end: bool) -> Header {
    let Some(&kind) = bytes.first().filter(|_| remaining != 0) else {
        return Header {
            needed: 1,
            ..Header::default()
        };
    };
    let mut header = Header {
        kind,
        length: 1,
        status: Status::Ok,
        needed: 0,
    };
    if after_end && kind != END {
        header.status = Status::NonzeroPadding;
    } else if !matches!(kind, END | NOP) {
        if remaining == 1 {
            header.status = Status::NoLength;
        } else if let Some(&length) = bytes.get(1) {
            header.length = length;
            if length < 2 {
                header.status = Status::TooShort;
            } else if usize::from(length) > remaining {
                header.status = Status::TooLong;
            }
        } else {
            header.status = Status::Truncated;
            header.needed = 2;
        }
    }
    header
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Route {
    end: u8,
    needed: u8,
}

/// Locate the effective destination for an IPv4 source route (RFC 791).
/// Offsets are relative to the option area. Zero selects the fixed header.
/// A short capture requests the exact byte read by the original TVB code.
pub(super) fn destination(bytes: &[u8], length: usize) -> Route {
    if length > MAX_OPTIONS {
        return Route::default();
    }
    let mut offset = 0;
    while offset < length {
        let rest = bytes.get(offset..).unwrap_or_default();
        let header = option(rest, length - offset, false);
        if header.needed != 0 {
            return Route {
                end: 0,
                needed: offset as u8 + header.needed,
            };
        }
        if header.status != Status::Ok || header.kind == END {
            break;
        }
        let end = offset + usize::from(header.length);
        if matches!(header.kind, LOOSE_ROUTE | STRICT_ROUTE) {
            // Type, length, pointer and at least one four-byte address.
            if header.length < 7 {
                break;
            }
            let Some(&pointer) = rest.get(2) else {
                return Route {
                    end: 0,
                    needed: offset as u8 + 3,
                };
            };
            if pointer < 4 || pointer & 3 != 0 || pointer > header.length {
                break;
            }
            return Route {
                end: end as u8,
                needed: 0,
            };
        }
        offset = end;
    }
    Route::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_and_header_bounds_are_independent() {
        assert_eq!(option(&[], 3, false).needed, 1);
        assert_eq!(option(&[8], 3, false).needed, 2);
        assert_eq!(option(&[8, 2], 1, false).status, Status::NoLength);
        assert_eq!(option(&[2, 4], 3, false).status, Status::TooLong);
        assert_eq!(option(&[2, 4], 4, false).status, Status::Ok);
        for length in 0..2 {
            assert_eq!(option(&[2, length], 4, false).status, Status::TooShort);
        }
        for kind in 0..=u8::MAX {
            assert_eq!(
                option(&[kind], 1, true).status,
                if kind == END {
                    Status::Ok
                } else {
                    Status::NonzeroPadding
                }
            );
        }
    }

    #[test]
    fn source_routes_stop_at_the_first_route_or_end_marker() {
        for kind in [LOOSE_ROUTE, STRICT_ROUTE] {
            let mut opts = [NOP, kind, 7, 4, 192, 0, 2, 1, END];
            for end in 0..4 {
                assert_eq!(destination(&opts[..end], opts.len()).needed, end as u8 + 1);
            }
            assert_eq!(destination(&opts, opts.len()).end, 8);
            for pointer in [0, 3, 5, 8, 255] {
                opts[3] = pointer;
                assert_eq!(destination(&opts, opts.len()), Route::default());
            }
            opts[3] = 4;
            assert_eq!(destination(&opts, 7), Route::default());
            opts[0] = END;
            assert_eq!(destination(&opts, opts.len()), Route::default());
        }
    }

    #[test]
    fn option_cursor_never_crosses_the_declared_header() {
        for remaining in 1..=MAX_OPTIONS {
            for length in 0..=u8::MAX {
                let header = option(&[254, length], remaining, false);
                let valid = (2..=remaining).contains(&usize::from(length));
                assert_eq!(header.status == Status::Ok, valid);
                assert_eq!(header.needed, 0);
            }
        }
        assert_eq!(
            destination(&[NOP; MAX_OPTIONS], MAX_OPTIONS),
            Route::default()
        );
    }
}
