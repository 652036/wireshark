/* Private IPv4 and TCP option framing ABI.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef EPAN_RUST_INET_H
#define EPAN_RUST_INET_H

#include <stdint.h>
#include <stdbool.h>

enum ws_inet_option_status {
    WS_INET_OK,
    WS_INET_NO_LENGTH,
    WS_INET_TOO_SHORT,
    WS_INET_TOO_LONG,
    WS_INET_NONZERO_PADDING,
    WS_INET_TRUNCATED
};

struct ws_inet_option {
    uint8_t kind;
    uint8_t length;
    uint8_t status;
    uint8_t needed;
};

struct ws_inet_route {
    uint8_t end;    /* Relative option end, or zero for the fixed destination. */
    uint8_t needed; /* One-based index of the missing byte, or zero. */
};

/* Borrow captured bytes from the header for the duration of the call.
 * For the first function only the first two octets need to be contiguous.
 * remaining is the logical size of the option area, excluding any payload.
 */
struct ws_inet_option ws_inet_read_option(const uint8_t *data, uint32_t captured, uint32_t remaining, bool after_end);
struct ws_inet_route ws_inet_destination(const uint8_t *data, uint32_t captured, uint32_t remaining);

#endif /* EPAN_RUST_INET_H */
