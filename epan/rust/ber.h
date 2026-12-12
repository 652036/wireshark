/* ber.h
 * Private X.690 identifier and length decoding ABI for packet-ber.c.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef EPAN_RUST_BER_H
#define EPAN_RUST_BER_H

#include <stdint.h>

enum ws_ber_status {
    WS_BER_OK,
    WS_BER_TRUNCATED,
    WS_BER_INVALID
};

struct ws_ber_identifier {
    uint32_t tag;
    uint8_t octets;
    uint8_t ber_class;
    uint8_t constructed;
    uint8_t status;
};

struct ws_ber_length {
    uint32_t value;
    struct ws_ber_identifier last;
    uint8_t octets;
    uint8_t indefinite;
    uint8_t status;
};

/* Both functions borrow exactly size captured bytes for the call. Inspect
 * status before using any other fields. For indefinite lengths the value
 * includes the EOC and last holds the last identifier visited, if any. */
struct ws_ber_identifier ws_ber_identifier(const uint8_t *data, uint32_t size);
struct ws_ber_length ws_ber_length(const uint8_t *data, uint32_t size, uint32_t max_depth);

#endif /* EPAN_RUST_BER_H */
