/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef WS_RUST_BENCODE_H
#define WS_RUST_BENCODE_H

#include <stdbool.h>
#include <stdint.h>

#define WS_BENCODE_MAX_COLLECTIONS 11

enum {
    WS_BENCODE_STRING,
    WS_BENCODE_INTEGER,
    WS_BENCODE_LIST_START,
    WS_BENCODE_DICT_START,
    WS_BENCODE_KEY,
    WS_BENCODE_ENTRY_END,
    WS_BENCODE_TRUNCATED,
    WS_BENCODE_INVALID_STRING,
    WS_BENCODE_INVALID_STRING_LENGTH,
    WS_BENCODE_INVALID_INTEGER,
    WS_BENCODE_TOO_DEEP,
    WS_BENCODE_INVALID_KEY,
    WS_BENCODE_INVALID_VALUE,
    WS_BENCODE_INVALID_TYPE,
    WS_BENCODE_BOUNDS,
};

/* The parser state is opaque to C except for its size and zero initialization. */
typedef struct {
    struct {
        uint32_t key_offset;
        uint32_t value_offset;
        uint8_t phase;
    } frames[WS_BENCODE_MAX_COLLECTIONS];
    uint32_t offset;
    uint8_t depth;
    uint8_t started;
    uint8_t failed;
} ws_rust_bencode_parser_t;

typedef struct {
    int64_t integer;
    uint32_t offset;
    uint32_t length;
    uint32_t prefix_length;
    uint8_t kind;
    uint8_t depth;
} ws_rust_bencode_event_t;

/* Supply a zero-initialized parser and the same packet for all calls. Each
 * call borrows the input and writes a single event. Return false at the end
 * of the stream. Event depth counts enclosing collections, and the length
 * of a string or key includes its decimal length and colon (prefix_length).
 * The input and both outputs must be disjoint. */
bool ws_rust_bencode_next(const uint8_t *data, uint32_t captured_length, uint32_t reported_length,
                         ws_rust_bencode_parser_t *parser, ws_rust_bencode_event_t *event);

#endif /* WS_RUST_BENCODE_H */
