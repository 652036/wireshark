# Rust protocol parsers in libwireshark

[中文说明](README.zh-CN.md) · [Native build instructions](../../INSTALL) · [Differential test](../../tools/compare-rust-dissectors.py)

The private `ws-protocols` static library provides byte-level decoding to the existing EPAN dissectors. Both TShark and the graphical application use libwireshark. This branch has been exercised with native Linux TShark. The default CMake configuration keeps the C implementation and needs no Rust toolchain.

## Build

Install the usual [Wireshark build dependencies](../../INSTALL), CMake with preset support, Ninja, Cargo and rustc 1.85 or newer. Run these commands from the repository root.

```sh
cmake --preset rust-tshark
cmake --build --preset rust-tshark --parallel 4
build-rust/run/tshark -v
build-rust/run/tshark -n -r test/captures/dns_coverage.pcap.gz -c 3 -T fields -e dns.qry.name
```

The preset selects a headless RelWithDebInfo build and includes the native test programs, Rust unit tests and C ABI tests. Look for `+Rust dissectors` in the version output. To enable the same parsers in an existing build, set `-DENABLE_RUST_DISSECTORS=ON` when configuring it. Set the option to `OFF` to switch back. Other build systems, cross-compilation, and non-Linux targets have not been validated here.

Cargo is invoked with `--locked --offline`, with all build artifacts under the CMake binary directory. The crate has no registry dependencies. The Rust archive uses its optimized release profile with overflow checks enabled. The C ABI is private. On Linux the linker hides the archive's symbols from the shared library exports.

## Parsing boundaries

| Module | Rust responsibility | Native integration |
| --- | --- | --- |
| [inet](src/inet.rs) | IPv4/TCP option framing, padding checks, IPv4 source-route destination | `packet-ip.c`, `packet-tcp.c` |
| [tls](src/tls.rs) | TLS/DTLS vector lengths and bounds, Hello version extensions and HelloRetryRequest identification | `packet-tls-utils.c` |
| [dns](src/dns.rs) | Message header, compressed names, questions, resource record envelopes and name limits inside RDATA | `packet-dns.c` |
| [dhcp](src/dhcp.rs) | DHCPv4 option framing, overload and fragment discovery, selected encapsulated and relay suboptions | `packet-dhcp.c` |
| [dhcpv6](src/dhcpv6.rs) | Client/server and relay headers, 16-bit option and selected suboption framing | `packet-dhcpv6.c` |
| [ber](src/ber.rs) | X.690 identifiers, definite lengths and iterative indefinite-length scans | `packet-ber.c`, shared by ASN.1 dissectors |
| [bencode](src/bencode.rs) | Binary strings, signed integers and bounded list/dictionary traversal | `packet-bencode.c` |
| [cbor](src/cbor.rs) | CBOR headers and iterative skipping of a complete item | `wscbor.c` |
| [varint](src/varint.rs) | Protobuf, ZigZag, QUIC and SDNV integer encodings | `tvbuff.c` |

The C code retains protocol registration, field rendering, expert messages, reassembly, conversation state, subordinate dissector calls and TVB exceptions. These are selected parser migrations. For example, the QUIC integer decoder is shared with HTTP/3, while the complete QUIC and HTTP/3 state machines remain in C. A name in DNS RDATA must fit its declared encoded extent before following a compression pointer. A dedicated test covers the stricter boundary in the Rust build.

Two native adjustments affect both builds. DTLS version discovery advances past a nonempty ClientHello cookie before reading cipher suites. An unmatched optional BER CHOICE consumes no content, so end-offset arithmetic is deferred until a branch is selected. Every selected branch still checks for overflow. The comparison below uses the C path of this branch, including these adjustments.

## Ownership and errors

The crate denies unsafe Rust outside [ffi.rs](src/ffi.rs). C bounds the captured region and provides contiguous readable bytes for the call. The shared helper checks null pointers, length and address arithmetic before constructing a slice. A callback restricts the lifetime of that borrow. The caller is responsible for the allocation's validity and for disjoint, writable, aligned output storage. No callbacks into Wireshark execute on a Rust stack. TVB exceptions are raised in C after return, so a Wireshark long jump cannot cross a Rust frame.

The parsers distinguish capture length from protocol lengths. Results contain numeric fields, bounded names, offsets and explicit statuses. Packet data is borrowed where possible. Composite TVBs may be materialized by Wireshark and complex CBOR traversal may allocate a parent stack. Parser state is local to one call or one Bencode packet. The surrounding C dissector remains responsible for recursion limits and first-pass state. These boundaries reduce the amount of unchecked byte handling, while C, the ABI and dependencies still warrant review.

## Verification

The standalone Rust checks need no Wireshark installation.

```sh
cd epan/rust
cargo fmt -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked
```

Run the following from the repository root to exercise C and Rust together. The ABI test calls each exported parser through its C declaration.

```sh
cmake --build build-rust --target rust_dissector_tests
build-rust/run/tvbtest
build-rust/run/wscbor_test
build-rust/run/wscbor_enc_test
(cd build-rust && pytest -n 3 --disable-capture --skip-missing-programs=all \
  -k 'dns or dhcp or inet_options or tls or gsm_a or ber_ or ldap or snmp or x509 or cbor or quic or protobuf or http3 or bencode or bittorrent or bpv6 or bpv7')
```

For a differential test, configure a second binary directory from the same source with identical optional dependencies. The script verifies the version markers, disables network name resolution and compares every byte of the packet trees in both dissection modes. It ignores the PDML document prologue containing the build path and report timestamp. A difference reports the capture, pass, packet and line. You can also pass paths to your own synthetic fixtures after the two executable arguments.

```sh
cmake -S . -B build-c -G Ninja -DBUILD_wireshark=OFF \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_RUST_DISSECTORS=OFF
cmake --build build-c --parallel 4
python3 tools/compare-rust-dissectors.py \
    --baseline build-c/run/tshark --candidate build-rust/run/tshark
```

For new parsers, add a safe Rust module, a private C header and a narrow wrapper in `ffi.rs`. Register the source dependencies and calling C translation units in [CMakeLists.txt](CMakeLists.txt). Add tests covering truncation, valid inputs, numeric bounds, the ABI and native field output. Keep generated dissectors untouched and use synthetic or sanitized captures.
