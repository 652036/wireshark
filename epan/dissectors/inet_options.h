/* Private IPv4 and TCP option reader.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef WS_DISSECTORS_INET_OPTIONS_H
#define WS_DISSECTORS_INET_OPTIONS_H

#include <epan/tvbuff.h>
#include <epan/rust/inet.h>

/* Both protocols count the kind and length octets in the option length.
 * Remaining excludes any payload following the header. Never borrow the
 * length byte from a subsequent payload, even if the capture includes it.
 */
static inline struct ws_inet_option
inet_read_option(tvbuff_t *tvb, int offset, unsigned remaining, bool after_end)
{
#ifdef HAVE_RUST_DISSECTORS
    const unsigned captured = tvb_captured_length_remaining(tvb, offset);
    const unsigned size = MIN(2U, MIN(captured, remaining));
    const uint8_t *bytes = size ? tvb_get_ptr(tvb, offset, size) : NULL;
    const struct ws_inet_option header = ws_inet_read_option(bytes, size, remaining, after_end);
    if (header.status == WS_INET_TRUNCATED) {
        tvb_ensure_bytes_exist(tvb, offset, header.needed);
    }
#else
    struct ws_inet_option header = { tvb_get_uint8(tvb, offset), 1, WS_INET_OK, 0 };
    if (after_end && header.kind != 0) {
        header.status = WS_INET_NONZERO_PADDING;
    } else if (header.kind > 1) {
        if (remaining == 1) {
            header.status = WS_INET_NO_LENGTH;
        } else {
            header.length = tvb_get_uint8(tvb, offset + 1);
            if (header.length < 2)
                header.status = WS_INET_TOO_SHORT;
            else if (header.length > remaining)
                header.status = WS_INET_TOO_LONG;
        }
    }
#endif
    return header;
}

#endif /* WS_DISSECTORS_INET_OPTIONS_H */
