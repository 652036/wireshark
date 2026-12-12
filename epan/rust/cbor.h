/* cbor.h
 * Private CBOR header and item traversal ABI for wscbor.c.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef EPAN_RUST_CBOR_H
#define EPAN_RUST_CBOR_H

#include <stdint.h>

enum { WS_CBOR_MAX_HEADER_SIZE = 9 };

enum ws_cbor_status {
    WS_CBOR_COMPLETE,
    WS_CBOR_INVALID,
    WS_CBOR_TRUNCATED,
    WS_CBOR_OFFSET_OVERFLOW
};

struct ws_cbor_header {
    uint64_t value;
    uint8_t octets;
    uint8_t major;
    uint8_t minor;
    uint8_t invalid;
};

struct ws_cbor_scan_result {
    int32_t offset;
    uint8_t status;
    uint8_t needed;
};

/* Both functions borrow exactly size contiguous captured bytes for the call.
 * An empty input may be NULL. The header's octet count is also returned when
 * it exceeds size, in which case the other fields are unspecified. */
struct ws_cbor_header ws_cbor_read_header(const uint8_t *data, uint32_t size);

/* start is the nonnegative TVB offset of the supplied captured bytes. For a
 * truncated item, offset identifies the incomplete header and needed is its
 * total size. The caller can then reproduce the appropriate TVB exception. */
struct ws_cbor_scan_result ws_cbor_skip_item(const uint8_t *data, uint32_t size, int32_t start, uint32_t max_depth);

#endif /* EPAN_RUST_CBOR_H */
