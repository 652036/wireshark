# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build into the CMake binary tree. No registry, network, or source-tree
# writes are needed, even for a clean build.
find_program(CARGO_EXECUTABLE cargo REQUIRED)
find_package(Threads REQUIRED)

set(rust_target_dir "${CMAKE_CURRENT_BINARY_DIR}/target")
set(rust_library "${CMAKE_STATIC_LIBRARY_PREFIX}ws_protocols${CMAKE_STATIC_LIBRARY_SUFFIX}")
set(rust_archive "${rust_target_dir}/release/${rust_library}")
set(cargo_args --locked --offline --target-dir "${rust_target_dir}")

add_custom_command(
	OUTPUT "${rust_archive}"
	COMMAND "${CARGO_EXECUTABLE}" build --release ${cargo_args}
	WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
	DEPENDS Cargo.toml Cargo.lock
		src/lib.rs
		src/ffi.rs
		src/bencode.rs
		src/ber.rs
		src/cbor.rs
		src/dhcp.rs
		src/dhcpv6.rs
		src/dns.rs
		src/inet.rs
		src/tls.rs
		src/varint.rs
	COMMENT "Building Rust protocol parsers"
	VERBATIM
)
add_custom_target(rust_dissectors DEPENDS "${rust_archive}")
set(rust_link_libraries "${rust_archive}" Threads::Threads ${CMAKE_DL_LIBS})
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
	# Keep the internal C ABI and Rust runtime out of libwireshark's exports.
	target_link_options(epan PRIVATE "LINKER:--exclude-libs,${rust_library}")
elseif(WIN32)
	list(APPEND rust_link_libraries advapi32 bcrypt ntdll userenv ws2_32)
endif()
add_dependencies(epan rust_dissectors)
target_link_libraries(epan PRIVATE ${rust_link_libraries})

add_executable(rust_abi_test EXCLUDE_FROM_ALL abi_test.c)
add_dependencies(rust_abi_test rust_dissectors)
target_link_libraries(rust_abi_test PRIVATE ${rust_link_libraries} GLib2::GLib2)
set_target_properties(rust_abi_test PROPERTIES
	FOLDER "Tests"
	EXCLUDE_FROM_DEFAULT_BUILD True
	COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
)
add_custom_target(rust_dissector_tests
	COMMAND "${CARGO_EXECUTABLE}" test ${cargo_args}
	COMMAND rust_abi_test
	DEPENDS rust_abi_test
	WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
	VERBATIM
)

# Limit changes to the objects that actually call Rust, so switching the
# option in an existing build needn't recompile thousands of dissectors.
set_property(SOURCE ../epan.c ../tvbuff.c ../wscbor.c
	DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/.."
	APPEND PROPERTY COMPILE_DEFINITIONS HAVE_RUST_DISSECTORS)
set_property(SOURCE
	../dissectors/packet-bencode.c
	../dissectors/packet-ber.c
	../dissectors/packet-dhcp.c
	../dissectors/packet-dhcpv6.c
	../dissectors/packet-dns.c
	../dissectors/packet-ip.c
	../dissectors/packet-tcp.c
	../dissectors/packet-tls-utils.c
	DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../dissectors"
	APPEND PROPERTY COMPILE_DEFINITIONS HAVE_RUST_DISSECTORS)
