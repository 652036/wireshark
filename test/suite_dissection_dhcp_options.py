# SPDX-License-Identifier: GPL-2.0-or-later

import struct
import subprocess

import pytest


def _option(code, value):
    return bytes([code, len(value)]) + value


def _packet(options, *, file=b'', sname=b''):
    """Synthetic DHCPv4 request inside Ethernet/IPv4/UDP."""
    client = bytes.fromhex('020000000001')
    bootp = bytearray(236)
    bootp[:8] = bytes.fromhex('0101060001020304')
    bootp[28:34] = client
    bootp[44:44 + len(sname)] = sname
    bootp[108:108 + len(file)] = file
    dhcp = bytes(bootp) + bytes.fromhex('63825363') + options
    udp = struct.pack('!HHHH', 68, 67, 8 + len(dhcp), 0) + dhcp
    ip = struct.pack('!BBHHHBBHII', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, 0, 0xffffffff)
    checksum = sum(struct.unpack('!10H', ip))
    checksum = (checksum & 0xffff) + (checksum >> 16)
    checksum = (checksum & 0xffff) + (checksum >> 16)
    ip = ip[:10] + struct.pack('!H', checksum ^ 0xffff) + ip[12:]
    return b'\xff' * 6 + client + b'\x08\x00' + ip + udp


def _pcap(packets):
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    return header + b''.join(
        struct.pack('<IIII', number, 0, len(packet), len(packet)) + packet
        for number, packet in enumerate(packets, start=1)
    )


def _option_packets():
    vendor = b'\x00' + _option(224, b'\xaa\xbb') + b'\xff\x01'
    netware = _option(1, b'') + _option(8, b'\x02')
    relay = _option(1, b'\x00\x01') + _option(2, b'\xbb') + _option(255, b'')
    nested = _packet(
        b'\x00\x00' + _option(53, b'\x01') + _option(60, b'example') +
        _option(43, vendor) + _option(63, netware) + _option(82, relay) + b'\xff\x00\x00'
    )

    # The message type and vendor class come from different overloaded fields.
    # The hostname fragments are concatenated in wire processing order.
    overloaded = _packet(
        _option(52, b'\x03') + _option(12, b'main') +
        _option(43, _option(1, bytes([192, 0, 2, 1])) + b'\xff') + b'\xff',
        file=_option(12, b'-file') + _option(53, b'\x01') + b'\xff',
        sname=_option(12, b'-sname') + _option(60, b'PXEClient') + b'\xff',
    )
    opaque_vendor = _packet(_option(53, b'\x01') + _option(43, b'\xe1') + b'\xff')
    return [nested, overloaded, opaque_vendor]


@pytest.mark.affected_by('epan/dissectors/packet-dhcp.c', 'epan/rust/**')
class TestDhcpOptions:
    @pytest.mark.parametrize('passes', [(), ('-2',)], ids=['one-pass', 'two-pass'])
    def test_framing_and_overload(self, cmd_tshark, test_env, tmp_path, passes):
        capture = tmp_path / 'dhcp-options.pcap'
        capture.write_bytes(_pcap(_option_packets()))
        fields = (
            '_ws.col.protocol', 'dhcp.option.dhcp', 'dhcp.option.end', 'dhcp.option.padding',
            'dhcp.option.option_overload', 'dhcp.option.hostname', 'dhcp.option.rfc_3396_detected',
            'dhcp.option.vendor_class_id', 'dhcp.option.vendor.suboption', 'dhcp.option.vendor.value',
            'dhcp.option.vendor.pxeclient.mtftp_ip', 'dhcp.option.novell_options.suboption',
            'dhcp.option.novell_options.autoretries', 'dhcp.option.agent_information_option.suboption',
            'dhcp.option.agent_information_option.agent_circuit_id',
            'dhcp.option.agent_information_option.agent_remote_id',
        )
        field_args = [arg for field in fields for arg in ('-e', field)]
        output = subprocess.check_output(
            [cmd_tshark, *passes, '-n', '-r', str(capture), '-T', 'fields', *field_args],
            encoding='utf-8', env=test_env,
        )
        assert [line.split('\t') for line in output.splitlines()] == [
            ['DHCP', '1', '255', '0000,0000', '', '', '', 'example', '0,224,255', 'aabb',
             '', '1,8', '2', '1,2,255', '0001', 'bb'],
            ['DHCP', '1', '255,255,255', '', '3', 'main-file-sname', '1/3,2/3,3/3', 'PXEClient', '', 'c0000201',
             '192.0.2.1', '', '', '', '', ''],
            ['DHCP', '1', '255', '', '', '', '', '', '', 'e1', '', '', '', '', '', ''],
        ]

    @pytest.mark.parametrize('passes', [(), ('-2',)], ids=['one-pass', 'two-pass'])
    def test_incomplete_nested_options_stay_in_their_fields(self, cmd_tshark, test_env, tmp_path, passes):
        discover = _option(53, b'\x01')
        capture = tmp_path / 'dhcp-incomplete-options.pcap'
        capture.write_bytes(_pcap([
            _packet(discover + _option(52, b'\x02') + b'\xff', sname=b'\x00' * 63 + b'\x0c'),
            _packet(discover + _option(82, b'\x01\x02\xaa') + _option(12, b'client') + b'\xff'),
        ]))
        display_filter = (
            '(frame.number == 1 && dhcp.option.parse_err && !dhcp.option.hostname) || '
            '(frame.number == 2 && dhcp.missing_subopt_value && dhcp.option.hostname == "client")'
        )
        output = subprocess.check_output(
            [cmd_tshark, *passes, '-n', '-r', str(capture), '-Y', display_filter,
             '-T', 'fields', '-e', 'frame.number'],
            encoding='utf-8', env=test_env,
        )
        assert output.splitlines() == ['1', '2']
