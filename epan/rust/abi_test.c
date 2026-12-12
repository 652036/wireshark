/* abi_test.c
 * Exercise each private C declaration against the actual Rust archive.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#undef G_DISABLE_ASSERT
#include <glib.h>

#include "bencode.h"
#include "ber.h"
#include "cbor.h"
#include "dhcp.h"
#include "dhcpv6.h"
#include "dns.h"
#include "inet.h"
#include "tls.h"
#include "varint.h"

static void
test_bencode(void)
{
    const uint8_t data[] = { 'l', 'i', '-', '4', '2', 'e', 'e' };
    ws_rust_bencode_parser_t parser = { 0 };
    ws_rust_bencode_event_t event;
    g_assert_true(ws_rust_bencode_next(data, sizeof(data), sizeof(data), &parser, &event));
    g_assert_cmpuint(event.kind, ==, WS_BENCODE_LIST_START);
    g_assert_true(ws_rust_bencode_next(data, sizeof(data), sizeof(data), &parser, &event));
    g_assert_cmpuint(event.kind, ==, WS_BENCODE_INTEGER);
    g_assert_cmpint(event.integer, ==, -42);
    g_assert_cmpuint(event.depth, ==, 1);
    g_assert_cmpuint(event.offset, ==, 1);
    g_assert_cmpuint(event.length, ==, 5);
    g_assert_false(ws_rust_bencode_next(data, sizeof(data), sizeof(data), &parser, &event));
}

static void
test_ber(void)
{
    const uint8_t data[] = { 0xbf, 0x81, 0x00, 0x80, 0x02, 0x01, 0x2a, 0x00, 0x00 };
    struct ws_ber_identifier id = ws_ber_identifier(data, sizeof(data));
    g_assert_cmpuint(id.status, ==, WS_BER_OK);
    g_assert_cmpuint(id.tag, ==, 128);
    g_assert_cmpuint(id.ber_class, ==, 2);
    g_assert_cmpuint(id.constructed, ==, 1);
    g_assert_cmpuint(id.octets, ==, 3);
    struct ws_ber_length len = ws_ber_length(data + id.octets, sizeof(data) - id.octets, 100);
    g_assert_cmpuint(len.status, ==, WS_BER_OK);
    g_assert_cmpuint(len.last.tag, ==, 2);
    g_assert_cmpuint(len.value, ==, 5);
    g_assert_cmpuint(len.indefinite, ==, 1);
}

static void
test_cbor(void)
{
    const uint8_t data[] = { 0x82, 0x19, 0x12, 0x34, 0x01 };
    struct ws_cbor_header header = ws_cbor_read_header(data + 1, sizeof(data) - 1);
    g_assert_cmpuint(header.value, ==, 0x1234);
    g_assert_cmpuint(header.octets, ==, 3);
    g_assert_cmpuint(header.minor, ==, 25);
    struct ws_cbor_scan_result result = ws_cbor_skip_item(data, 2, 5, 10);
    g_assert_cmpuint(result.status, ==, WS_CBOR_TRUNCATED);
    g_assert_cmpint(result.offset, ==, 6);
    g_assert_cmpuint(result.needed, ==, 3);
}

static void
test_dhcp(void)
{
    const uint8_t data[] = { 53, 1, 7, 60, 2, 1, 2, 255 };
    struct ws_dhcp_option opt;
    struct ws_dhcp_option_scan scan;
    uint8_t status = ws_dhcp_next_option(data, sizeof(data), WS_DHCP_OPTIONS, &opt);
    g_assert_cmpuint(status, ==, WS_DHCP_OPTION_VALUE);
    g_assert_cmpuint(opt.span, ==, 3);
    g_assert_cmpuint(opt.code, ==, 53);
    g_assert_true(ws_dhcp_scan_options(data, sizeof(data), 0, &scan));
    g_assert_cmpuint(scan.counts[60], ==, 1);
    g_assert_cmpuint(scan.vendor_class_offset, ==, 5);
    g_assert_cmpuint(scan.message_type, ==, 7);
    g_assert_cmpuint(scan.has_message_type, ==, 1);

    const uint8_t v6[] = { 1, 2, 3, 4, 0, 8, 0, 2 };
    struct ws_dhcpv6_message message;
    struct ws_dhcpv6_option option;
    status = ws_dhcpv6_read_message(v6, sizeof(v6), &message);
    g_assert_cmpuint(status, ==, WS_DHCPV6_COMPLETE);
    g_assert_cmpuint(message.transaction_id, ==, 0x020304);
    g_assert_cmpuint(message.length, ==, 4);
    status = ws_dhcpv6_read_option(v6 + message.length, 4, 6, &option);
    g_assert_cmpuint(status, ==, WS_DHCPV6_CAPTURE_TRUNCATED_VALUE);
    g_assert_cmpuint(option.code, ==, 8);
    g_assert_cmpuint(option.length, ==, 2);
}

static void
test_dns(void)
{
    const uint8_t data[] = {
        0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        1, 'a', 0, 0, 28, 0, 1
    };
    ws_rust_dns_header_t header;
    ws_rust_dns_record_t record;
    g_assert_true(ws_rust_dns_parse_header(data, sizeof(data), &header));
    g_assert_cmpuint(header.id, ==, 0xabcd);
    g_assert_cmpuint(header.questions, ==, 1);
    uint8_t status = ws_rust_dns_parse_record(data, sizeof(data), sizeof(data), 12, 0,
                                              SIZE_MAX, WS_DNS_QUESTION, &record);
    g_assert_cmpuint(status, ==, WS_DNS_OK);
    g_assert_cmpuint(record.name_consumed, ==, 3);
    g_assert_cmpuint(record.type, ==, 28);
    g_assert_cmpuint(record.name_length, ==, 1);
    g_assert_cmpuint(record.name[0], ==, 'a');
    g_assert_cmpuint(record.name[1], ==, 0);
}

static void
test_inet(void)
{
    const uint8_t data[] = { 1, 131, 7, 4, 192, 0, 2, 1 };
    struct ws_inet_option option = ws_inet_read_option(data + 1, 2, 7, false);
    g_assert_cmpuint(option.kind, ==, 131);
    g_assert_cmpuint(option.length, ==, 7);
    g_assert_cmpuint(option.status, ==, WS_INET_OK);
    struct ws_inet_route route = ws_inet_destination(data, sizeof(data), sizeof(data));
    g_assert_cmpuint(route.end, ==, 8);
    g_assert_cmpuint(route.needed, ==, 0);
    route = ws_inet_destination(data, 3, sizeof(data));
    g_assert_cmpuint(route.end, ==, 0);
    g_assert_cmpuint(route.needed, ==, 4);
}

static void
test_tls(void)
{
    const uint8_t server[] = {
        3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4
    };
    struct ws_tls_hello hello = ws_tls_scan_hello(server, sizeof(server), false);
    g_assert_cmpuint(hello.version, ==, 0x0304);
    g_assert_cmpuint(hello.supported, ==, 1);
    g_assert_cmpuint(hello.retry, ==, 0);
    struct ws_tls_vector vector = ws_tls_read_vector(server + 38, 2, 7, UINT16_MAX);
    g_assert_cmpuint(vector.header, ==, WS_TLS_VECTOR_COMPLETE);
    g_assert_cmpuint(vector.width, ==, 2);
    g_assert_cmpuint(vector.declared, ==, 6);
    g_assert_cmpuint(vector.usable, ==, 5);
    vector = ws_tls_read_vector(NULL, 0, 7, UINT16_MAX);
    g_assert_cmpuint(vector.header, ==, WS_TLS_VECTOR_TRUNCATED);
}

static void
test_varint(void)
{
    const uint8_t data[] = { 0xac, 0x02 };
    struct ws_varint_result result = ws_varint_decode(data, sizeof(data), 10, WS_VARINT_PROTOBUF);
    g_assert_cmpuint(result.value, ==, 300);
    g_assert_cmpuint(result.consumed, ==, 2);
    g_assert_cmpuint(result.missing_length, ==, 0);
}

int
main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/rust/bencode", test_bencode);
    g_test_add_func("/rust/ber", test_ber);
    g_test_add_func("/rust/cbor", test_cbor);
    g_test_add_func("/rust/dhcp", test_dhcp);
    g_test_add_func("/rust/dns", test_dns);
    g_test_add_func("/rust/inet", test_inet);
    g_test_add_func("/rust/tls", test_tls);
    g_test_add_func("/rust/varint", test_varint);
    return g_test_run();
}
