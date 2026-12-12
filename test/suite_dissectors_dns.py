# SPDX-License-Identifier: GPL-2.0-or-later

'''DNS name and record framing across UDP and TCP. Text2pcap wraps synthetic DNS messages.'''

import struct
import subprocess

import pytest
from change_select import TSHARK

pytestmark = pytest.mark.affected_by('epan/dissectors/packet-dns*', 'epan/rust/', TSHARK)


def _pointer(offset):
    return struct.pack('!H', 0xc000 | offset)


def _write_capture(message, transport, cmd_text2pcap, test_env, tmp_path):
    if transport == 'tcp':
        message = struct.pack('!H', len(message)) + message
        header = '-T'
    else:
        header = '-u'

    hexdump = tmp_path / 'dns.txt'
    hexdump.write_text('000000 ' + message.hex(' ') + '\n', encoding='ascii')
    capture = tmp_path / 'dns.pcapng'
    subprocess.check_call((cmd_text2pcap, header, '53,53000', str(hexdump), str(capture)), env=test_env)
    return str(capture)


@pytest.mark.parametrize('passes', [(), ('-2',)], ids=['single-pass', 'two-pass'])
@pytest.mark.parametrize('transport', ['udp', 'tcp'])
def test_dns_compressed_records(cmd_tshark, cmd_text2pcap, test_env, tmp_path, passes, transport):
    message = bytearray(struct.pack('!6H', 1234, 0x8180, 4, 2, 0, 0))

    qtype_class = struct.pack('!HH', 1, 1)
    owner = len(message)
    message.extend(b'\x07example\x03net\x00' + qtype_class)
    root = len(message)
    message.extend(b'\x00' + qtype_class)
    message.extend(_pointer(root) + qtype_class)
    message.extend(b'\x03a\x00b\x00' + qtype_class)

    cname = b'\x03www' + _pointer(owner)
    message.extend(_pointer(owner) + struct.pack('!HHIH', 5, 1, 3600, len(cname)))
    cname_offset = len(message)
    message.extend(cname)
    message.extend(_pointer(cname_offset) + struct.pack('!HHIH', 1, 1, 30, 4))
    message.extend(b'\xc0\x00\x02\x0f')

    capture = _write_capture(message, transport, cmd_text2pcap, test_env, tmp_path)
    stdout = subprocess.check_output((cmd_tshark, *passes, '-r', capture, '-Tfields',
            '-edns.count.queries', '-edns.count.answers', '-edns.qry.name', '-edns.qry.name.len',
            '-edns.count.labels', '-edns.resp.name', '-edns.resp.ttl', '-edns.resp.len',
            '-edns.cname', '-edns.a', '-e_ws.expert.message'), encoding='utf-8', env=test_env)
    assert [line.split('\t') for line in stdout.splitlines()] == [[
        '4', '2', r'example.net,<Root>,<Root>,a\\000b', '11,0,0,3', '2,0,0,1',
        'example.net,www.example.net', '3600,30', '6,4', 'www.example.net', '192.0.2.15', '',
    ]]


def test_dns_rdata_name_respects_rdlength(cmd_tshark, cmd_text2pcap, test_env, tmp_path):
    version = subprocess.check_output((cmd_tshark, '-v'), encoding='utf-8', env=test_env)
    if '+Rust dissectors' not in version:
        pytest.skip('Requires Rust dissectors')

    message = bytearray(struct.pack('!6H', 1234, 0x8180, 0, 2, 0, 0))
    message.extend(b'\x00' + struct.pack('!HHIH', 5, 1, 30, 2) + b'\x01x')
    # The next owner name starts at the CNAME's RDLENGTH boundary.
    message.extend(b'\x00' + struct.pack('!HHIH', 1, 1, 30, 4) + b'\xc0\x00\x02\x0f')

    capture = _write_capture(message, 'udp', cmd_text2pcap, test_env, tmp_path)
    stdout = subprocess.check_output((cmd_tshark, '-r', capture, '-Y', '_ws.malformed',
            '-Tfields', '-eframe.number', '-edns.cname'), encoding='utf-8', env=test_env)
    assert stdout.splitlines() == ['1\t']
