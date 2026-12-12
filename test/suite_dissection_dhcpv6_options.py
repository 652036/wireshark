# SPDX-License-Identifier: GPL-2.0-or-later

import struct
import subprocess
from ipaddress import IPv6Address

import pytest


def _option(code, value):
    return struct.pack('!HH', code, len(value)) + value


def _address(value):
    return IPv6Address(value).packed


def _relay(hops, message):
    return (bytes([13, hops]) + _address('2001:db8:1::1') + _address('2001:db8:2::2') +
            _option(9, message) + _option(18, bytes([hops + 1])))


def _packet(message, destination_port=547):
    """Synthetic DHCPv6 datagram inside Ethernet/IPv6/UDP."""
    addresses = _address('2001:db8::1') + _address('2001:db8::2')
    udp_length = 8 + len(message)
    udp = struct.pack('!HHHH', 547, destination_port, udp_length, 0) + message
    pseudo_header = addresses + struct.pack('!I3xB', udp_length, 17)
    checksum_data = pseudo_header + udp + (b'\x00' if udp_length % 2 else b'')
    checksum = sum(word for (word,) in struct.iter_unpack('!H', checksum_data))
    while checksum > 0xffff:
        checksum = (checksum & 0xffff) + (checksum >> 16)
    udp = udp[:6] + struct.pack('!H', checksum ^ 0xffff or 0xffff) + udp[8:]
    ip = struct.pack('!IHBB', 0x60000000, udp_length, 17, 64) + addresses
    ethernet = bytes.fromhex('02000000000202000000000186dd')
    return ethernet + ip + udp


def _pcap(packets):
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    return header + b''.join(
        struct.pack('<IIII', number, 0, len(packet), len(packet)) + packet
        for number, packet in enumerate(packets, start=1)
    )


def _relay_packets():
    ia_address = _option(5, _address('2001:db8::20') + struct.pack('!II', 60, 120))
    ia = _option(3, struct.pack('!III', 1, 30, 50) + ia_address)
    vendor = _option(17, struct.pack('!I', 32473) + _option(257, b'test'))
    mos = _option(54, _option(1, _address('2001:db8::21')))
    ntp = _option(56, _option(1, _address('2001:db8::22')))
    reply = bytes.fromhex('07010203') + ia + vendor + mos + ntp
    return [_packet(_relay(1, _relay(0, reply))), _packet(reply, destination_port=546)]


@pytest.mark.affected_by('epan/dissectors/packet-dhcpv6.c', 'epan/rust/**')
class TestDhcpv6Options:
    @pytest.mark.parametrize('passes', [(), ('-2',)], ids=['one-pass', 'two-pass'])
    def test_relay_and_nested_options(self, cmd_tshark, test_env, tmp_path, passes):
        capture = tmp_path / 'dhcpv6-relay-options.pcap'
        capture.write_bytes(_pcap(_relay_packets()))
        fields = (
            'dhcpv6.msgtype', 'dhcpv6.hopcount', 'dhcpv6.xid', 'dhcpv6.option.type',
            'dhcpv6.iaaddr.ip', 'dhcpv6.vendoropts.enterprise.option_code',
            'dhcpv6.mos.addr.addr', 'dhcpv6.ntpserver.addr', 'dhcpv6.error_hopcount',
        )
        field_args = [arg for field in fields for arg in ('-e', field)]
        output = subprocess.check_output(
            [cmd_tshark, *passes, '-n', '-r', str(capture), '-T', 'fields', *field_args],
            encoding='utf-8', env=test_env,
        )
        assert [line.split('\t') for line in output.splitlines()] == [
            ['13,13,7', '1,0', '0x010203', '9,9,3,5,17,54,56,18,18',
             '2001:db8::20', '257', '2001:db8::21', '2001:db8::22', ''],
            ['7', '', '0x010203', '3,5,17,54,56',
             '2001:db8::20', '257', '2001:db8::21', '2001:db8::22', ''],
        ]

    @pytest.mark.parametrize('passes', [(), ('-2',)], ids=['one-pass', 'two-pass'])
    def test_expert_info_on_short_value_and_bad_hopcount(self, cmd_tshark, test_env, tmp_path, passes):
        capture = tmp_path / 'dhcpv6-option-boundary.pcap'
        short_vendor = _option(17, struct.pack('!IHH', 32473, 1, 2) + b'x')
        dns = _option(23, _address('2001:db8::53'))
        short_option = struct.pack('!HH', 23, 16) + b'\x00'
        reply = bytes.fromhex('07010203')
        capture.write_bytes(_pcap([
            _packet(_relay(1, reply + short_vendor + dns)),
            _packet(reply + short_option, destination_port=546),
        ]))
        display_filter = (
            '(frame.number == 1 && dhcpv6.malformed_option && dhcpv6.error_hopcount '
            '&& dhcpv6.dns_server == 2001:db8::53) || '
            '(frame.number == 2 && dhcpv6.bogus_length && !dhcpv6.dns_server)'
        )
        output = subprocess.check_output(
            [cmd_tshark, *passes, '-n', '-r', str(capture), '-Y', display_filter,
             '-T', 'fields', '-e', 'frame.number'],
            encoding='utf-8', env=test_env,
        )
        assert output.splitlines() == ['1', '2']
