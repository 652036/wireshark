/* dhcpv6.h
 * Private ABI for DHCPv6 message and option framing.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef EPAN_RUST_DHCPV6_H
#define EPAN_RUST_DHCPV6_H

#include <stdint.h>

/* These values match the discriminants in src/dhcpv6.rs. */
enum ws_dhcpv6_status {
    WS_DHCPV6_COMPLETE,
    WS_DHCPV6_SHORT_HEADER,
    WS_DHCPV6_SHORT_VALUE,
    WS_DHCPV6_CAPTURE_TRUNCATED_HEADER,
    WS_DHCPV6_CAPTURE_TRUNCATED_VALUE,
    WS_DHCPV6_INVALID_ARGUMENT
};

struct ws_dhcpv6_option {
    uint16_t code;
    uint16_t length;
};

struct ws_dhcpv6_message {
    uint32_t transaction_id;
    uint8_t type;
    uint8_t length; /* Header length, or zero if the first byte is absent. */
    uint8_t hop_count;
    uint8_t relay;
};

/* captured_length and reported_length are lengths remaining in the containing
 * option or message. For read_option, data points to the first captured_length
 * bytes, up to the four-byte option header. For read_message, data points to
 * captured_length bytes. The input may be NULL if captured_length is zero.
 * The output points to an aligned, writable object disjoint from the input.
 * A complete option header gives code and length even if its value is short.
 * No pointers are retained after the call.
 */
uint8_t ws_dhcpv6_read_option(const uint8_t *data, uint32_t captured_length,
                             uint32_t reported_length, struct ws_dhcpv6_option *option);
uint8_t ws_dhcpv6_read_message(const uint8_t *data, uint32_t captured_length,
                              struct ws_dhcpv6_message *message);

#endif /* EPAN_RUST_DHCPV6_H */
