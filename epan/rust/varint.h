/* varint.h
 * Private ABI for tvbuff variable-length integer decoding.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef EPAN_RUST_VARINT_H
#define EPAN_RUST_VARINT_H

#include <stdint.h>

/* These constants match src/varint.rs. */
enum ws_varint_encoding {
	WS_VARINT_PROTOBUF = 0x02,
	WS_VARINT_QUIC = 0x04,
	WS_VARINT_ZIGZAG = 0x08,
	WS_VARINT_SDNV = 0x10
};

struct ws_varint_result {
	uint64_t value;
	uint8_t consumed;
	uint8_t missing_offset;
	uint8_t missing_length;
};

/* Borrows size captured bytes for the duration of the call. data may be NULL
 * when size is zero. consumed is zero for incomplete or invalid encodings.
 * Nonzero missing_length identifies the read (relative to data) that would
 * run past the capture. A caller-imposed limit is not a missing read.
 * value retains the accumulated value on either kind of failure.
 */
struct ws_varint_result ws_varint_decode(const uint8_t *data, uint8_t size,
					uint8_t limit, uint8_t encoding);

#endif /* EPAN_RUST_VARINT_H */
