/* Private TLS and DTLS parsing ABI.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef EPAN_RUST_TLS_H
#define EPAN_RUST_TLS_H

#include <stdint.h>
#include <stdbool.h>

enum ws_tls_vector_header {
    WS_TLS_VECTOR_COMPLETE,
    WS_TLS_VECTOR_NO_ROOM,
    WS_TLS_VECTOR_TRUNCATED
};

struct ws_tls_vector {
    uint32_t declared;
    uint32_t usable;
    uint8_t width;
    uint8_t header;
};

struct ws_tls_hello {
    uint16_t version;
    uint8_t supported;
    uint8_t retry;
};

/* Borrow captured bytes only for the call. A vector needs at most four
 * contiguous prefix bytes. Remaining includes the prefix. A Hello starts
 * with its legacy version and excludes the handshake type and length. */
struct ws_tls_vector ws_tls_read_vector(const uint8_t *data, uint32_t captured, uint32_t remaining, uint32_t maximum);
struct ws_tls_hello ws_tls_scan_hello(const uint8_t *data, uint32_t captured, bool client);

#endif /* EPAN_RUST_TLS_H */
