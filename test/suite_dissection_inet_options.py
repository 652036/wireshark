# SPDX-License-Identifier: GPL-2.0-or-later

"""IPv4 source routes and TCP option framing on synthetic Ethernet packets."""

import struct
import subprocess

import pytest
from change_select import TSHARK


def _packet(ip_options=b'', tcp_options=b''):
    tcp = struct.pack('!HHIIBBHHH', 50000, 51000, 1, 0, (5 + len(tcp_options) // 4) << 4,
                      2, 8192, 0, 0) + tcp_options
    ipv4 = struct.pack('!BBHHHBBHII', 0x45 + len(ip_options) // 4, 0,
                       20 + len(ip_options) + len(tcp), 1, 0, 64, 6, 0, 0xc0000201, 0xc6336402)
    return bytes.fromhex('0200000000020200000000010800') + ipv4 + ip_options + tcp


def _capture():
    packets = [
        _packet(bytes.fromhex('01 83 07 04 cb007163'), bytes.fromhex('020405b4 04020100')),
        _packet(bytes.fromhex('01 89 07 08 cb007163'), bytes.fromhex('00000001')),
        _packet(bytes.fromhex('01010182'), bytes.fromhex('01010102')),
        _packet(bytes.fromhex('82010000'), bytes.fromhex('02010000')),
        _packet(bytes.fromhex('82080000'), bytes.fromhex('02080000')),
    ]
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    return header + b''.join(
        struct.pack('<IIII', n, 0, len(packet), len(packet)) + packet
        for n, packet in enumerate(packets, 1)
    )


@pytest.mark.affected_by('epan/dissectors/packet-ip.c', 'epan/dissectors/packet-tcp.c',
                         'epan/dissectors/inet_options.h', 'epan/rust/', TSHARK)
@pytest.mark.parametrize('passes', [(), ('-2',)], ids=['one-pass', 'two-pass'])
def test_inet_options(cmd_tshark, test_env, tmp_path, passes):
    capture = tmp_path / 'inet-options.pcap'
    capture.write_bytes(_capture())
    fields = ('ip.dst', 'tcp.option_kind', 'tcp.options.mss_val', 'tcp.non_zero_bytes_after_eol',
              'ip.opt.len.invalid', 'tcp.option.len.invalid')
    output = subprocess.check_output(
        (cmd_tshark, '-n', *passes, '-r', str(capture), '-Tfields', *('-e' + name for name in fields)),
        encoding='utf-8', env=test_env,
    )
    assert [row.split('\t') for row in output.splitlines()] == [
        ['203.0.113.99', '2,4,1,0', '1460', '', '', ''],
        ['198.51.100.2', '0,0,0', '', '1', '', ''],
        ['198.51.100.2', '1,1,1', '', '', '1', '1'],
        ['198.51.100.2', '', '', '', '1', '1'],
        ['198.51.100.2', '', '', '', '1', '1'],
    ]
