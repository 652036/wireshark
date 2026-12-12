/* dhcp.h
 * Private ABI for the DHCPv4 option parser.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef EPAN_RUST_DHCP_H
#define EPAN_RUST_DHCP_H

#include <stdbool.h>
#include <stdint.h>

/* These values match the constants in src/dhcp.rs. */
enum ws_dhcp_option_format {
    WS_DHCP_OPTIONS,
    WS_DHCP_ENCAPSULATED_OPTIONS,
    WS_DHCP_SUBOPTIONS
};

enum ws_dhcp_option_status {
    WS_DHCP_OPTION_EMPTY,
    WS_DHCP_OPTION_PADDING,
    WS_DHCP_OPTION_END,
    WS_DHCP_OPTION_VALUE,
    WS_DHCP_OPTION_MISSING_LENGTH,
    WS_DHCP_OPTION_MISSING_VALUE,
    WS_DHCP_OPTION_INVALID_ARGUMENT
};

struct ws_dhcp_option {
    uint32_t span; /* Size including headers, even if the value is incomplete. */
    uint8_t code;
    uint8_t length; /* Declared value length when a length byte is present. */
};

struct ws_dhcp_option_scan {
    uint32_t counts[256];
    uint32_t vendor_class_offset; /* Offset from packet start, or zero if absent. */
    uint8_t vendor_class_length;
    uint8_t overload;
    uint8_t message_type;
    uint8_t has_message_type;
};

/* For both calls the input points to a readable buffer of length bytes, or
 * may be NULL if length is zero. The output points to an aligned, writable
 * object disjoint from the input. No pointers are retained after the call.
 */
uint8_t ws_dhcp_next_option(const uint8_t *data, uint32_t length, uint8_t format,
                          struct ws_dhcp_option *option);
bool ws_dhcp_scan_options(const uint8_t *packet, uint32_t length, uint32_t options_offset,
                         struct ws_dhcp_option_scan *scan);

#endif /* EPAN_RUST_DHCP_H */
