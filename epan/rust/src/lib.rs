// SPDX-License-Identifier: GPL-2.0-or-later

//! Private protocol parsers for libwireshark.
//!
//! Each ABI call borrows one captured byte range for its duration. No Rust
//! references survive the call. Wireshark exceptions and tree operations
//! stay in C so a longjmp can never skip Rust destructors.

#![deny(unsafe_code)]

mod bencode;
mod ber;
mod cbor;
mod dhcp;
mod dhcpv6;
mod dns;
#[allow(unsafe_code)]
mod ffi;
mod inet;
mod tls;
mod varint;
