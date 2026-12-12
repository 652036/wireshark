#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare C and Rust TShark packet trees, in single-pass and two-pass mode."""

import argparse
import os
import subprocess
import tempfile
from itertools import zip_longest
from pathlib import Path

CAPTURES = Path(__file__).resolve().parents[1] / 'test' / 'captures'
DEFAULT_CASES = (
    'bencode-dict.pcap', 'bencode_coverage.pcap.gz', 'bt_dht_coverage.pcap.gz',
    'bt_tracker_coverage.pcap.gz', 'bittorrent_coverage.pcap.gz',
    'ber_coverage.ber.gz', 'ber_coverage.pcap.gz', 'ldap_coverage.pcap.gz',
    'snmp_coverage.pcap.gz', 'snmp_robust.pcap.gz', 'x509af_coverage.pcap.gz',
    'ocsp_coverage.pcapng.gz', 'pkcs10_coverage.pcap.gz',
    'gsm_a_common_coverage.pcap.gz', 'gsm_a_dtap_coverage.pcap.gz',
    'cbor_coverage.pcapng.gz', 'cbor_variety.pcap', 'cborseq_variety.pcap',
    'cose_coverage.pcap.gz', 'edhoc_coverage.pcapng.gz',
    'dhcp_coverage.pcap.gz', 'dhcp_null_data.pcap.gz', 'dhcpv4_opt139.pcap',
    'dhcpv6_coverage.pcap.gz', 'dhcpv6_slap_quad.pcap',
    'dns_coverage.pcap.gz', 'dns_robust.pcap.gz', 'dns-mdns.pcap',
    'dns_edns_key_tag.pcap', 'dns_resinfo.pcap',
    'ip_coverage.pcap.gz', 'tcp_coverage.pcapng.gz', 'mqtt_coverage.pcap.gz',
    'http2_coverage.pcap.gz', 'tls_coverage.pcapng.gz', 'dtls_coverage.pcapng.gz',
    'tls_utils_coverage.pcap.gz', 'tls_handshake_robustness.pcap.gz',
    'tls-fragmented-handshakes.pcap.gz', 'tls-fragmented-over-tcp-segmented.pcapng.gz',
    'tls-renegotiation.pcap', 'tls-over-tls.pcapng.gz',
    'tls12-aes256gcm.pcap', 'tls12-dsb.pcapng', 'tls13-rfc8446.pcap',
    'tls13-20-chacha20poly1305.pcap', 'dtls_robust.pcap.gz',
    'dtls12-aes128ccm8.pcap', 'dtls12-aes128ccm8-dsb.pcapng', 'dtls_decrypt_state.pcapng.gz',
    'bpv6_coverage.pcap.gz', 'grpc_coverage.pcap.gz', 'protobuf_coverage.pcap.gz',
    'quic_coverage.pcap.gz', 'quic_decrypt_coverage.pcapng.gz',
    'http3_decrypt_coverage.pcapng.gz',
)


def packet_data(output, binary, flags, capture, env):
    subprocess.run(
        [binary, '-n', *flags, '-r', capture, '-T', 'pdml'],
        stdout=output, check=True, env=env, timeout=120,
    )
    output.seek(0)
    # The document header has a generation timestamp and the build path.
    # Compare everything from the first packet onwards without normalization.
    for line in output:
        if line.strip() == b'<packet>':
            yield line
            yield from output
            return
    raise ValueError(f'{binary} did not emit packets for {capture}')


def compare(baseline, candidate, flags, capture, env):
    count = 0
    with tempfile.TemporaryFile() as left, tempfile.TemporaryFile() as right:
        c_tree = packet_data(left, baseline, flags, capture, env)
        rust_tree = packet_data(right, candidate, flags, capture, env)
        for line_number, (c_line, rust_line) in enumerate(zip_longest(c_tree, rust_tree), 1):
            if c_line and c_line.strip() == b'<packet>':
                count += 1
            if c_line != rust_line:
                mode = 'two-pass' if flags else 'single-pass'
                raise ValueError(
                    f'{capture.name} ({mode}) first difference in packet {count}, '
                    f'line {line_number} of packet data'
                )
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', required=True, type=Path, help='C-only TShark executable')
    parser.add_argument('--candidate', required=True, type=Path, help='Rust-enabled TShark executable')
    parser.add_argument('captures', type=Path, nargs='*', help='optional paths replacing built-in fixtures')
    args = parser.parse_args()
    captures = args.captures or [CAPTURES / name for name in DEFAULT_CASES]
    with tempfile.TemporaryDirectory() as config:
        env = dict(os.environ, WIRESHARK_CONFIG_DIR=config, XDG_CONFIG_HOME=config, TZ='UTC', LC_ALL='C')
        for binary, enabled in ((args.baseline, False), (args.candidate, True)):
            version = subprocess.check_output([binary, '-v'], env=env, timeout=30)
            if (b'+Rust dissectors' in version) != enabled:
                parser.error(f'{binary} has the wrong Rust dissector setting')
        for flags in ((), ('-2',)):
            count = 0
            for capture in captures:
                try:
                    count += compare(args.baseline, args.candidate, flags, capture, env)
                except ValueError as error:
                    parser.exit(1, f'{error}\n')
            mode = 'two-pass' if flags else 'single-pass'
            print(f'{mode} matched {count} packet trees in {len(captures)} captures', flush=True)


if __name__ == '__main__':
    main()
