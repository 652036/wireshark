/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef WS_RUST_DNS_H
#define WS_RUST_DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    WS_DNS_NAME,
    WS_DNS_RDATA_NAME,
    WS_DNS_QUESTION,
    WS_DNS_RESOURCE_RECORD,
};

enum {
    WS_DNS_OK,
    WS_DNS_BOUNDS,
    WS_DNS_INVALID,
};

enum {
    WS_DNS_LABELS,
    WS_DNS_ROOT,
    WS_DNS_UNKNOWN_EXTENDED_LABEL,
    WS_DNS_NAME_TOO_LONG,
    WS_DNS_POINTER_LOOP,
};

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t questions;
    uint16_t answers;
    uint16_t authorities;
    uint16_t additionals;
} ws_rust_dns_header_t;

typedef struct {
    size_t error_offset;
    size_t error_length;
    size_t name_consumed;
    uint32_t label_count;
    uint32_t ttl;
    uint16_t type;
    uint16_t dns_class;
    uint16_t rdata_length;
    uint16_t name_length;
    uint8_t name_status;
    uint8_t name[255];
} ws_rust_dns_record_t;

/* These functions borrow the input for the duration of the call and write a
 * result into caller-owned storage. Input and output must not overlap. */
bool ws_rust_dns_parse_header(const uint8_t *data, size_t captured_length,
                              ws_rust_dns_header_t *header);

/* Offsets are measured from the start of data. encoded_end limits the bytes
 * consumed at offset, and SIZE_MAX allows the entire message. Compression
 * targets are relative to compression_base and can be outside encoded_end.
 * WS_DNS_BOUNDS supplies the missing byte range in error_offset/error_length.
 * WS_DNS_OK supplies a NUL-terminated name whose data can contain NUL bytes.
 */
uint8_t ws_rust_dns_parse_record(const uint8_t *data, size_t captured_length,
                                 size_t reported_length, size_t offset,
                                 size_t compression_base, size_t encoded_end,
                                 uint8_t kind, ws_rust_dns_record_t *record);

#endif /* WS_RUST_DNS_H */
