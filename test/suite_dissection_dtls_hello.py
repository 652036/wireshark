# SPDX-License-Identifier: GPL-2.0-or-later

"""DTLS ClientHello version discovery with a nonempty legacy cookie."""

import subprocess

import pytest
from change_select import TSHARK


@pytest.mark.affected_by('epan/dissectors/packet-tls-utils.c', 'epan/rust/', TSHARK)
@pytest.mark.parametrize('passes', [(), ('-2',)], ids=['one-pass', 'two-pass'])
def test_dtls_cookie_before_versions(cmd_tshark, capture_file, test_env, passes):
    capture = capture_file('tls_utils_coverage.pcap.gz')
    output = subprocess.check_output(
        (cmd_tshark, '-n', *passes, '-r', capture, '-Y',
         'dtls.handshake.cookie && dtls.handshake.extensions.supported_version',
         '-Tfields', '-edtls.handshake.cookie', '-edtls.handshake.legacy_version',
         '-edtls.handshake.extensions.supported_version'),
        encoding='utf-8', env=test_env,
    )
    assert output.splitlines() == ['636f6f6b696531\t1\t0xfefd,0xfefc']
