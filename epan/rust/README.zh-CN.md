# Wireshark 的 Rust 协议解析模块

这条分支把九组解析逻辑接入了 Wireshark 的 EPAN 库。默认构建保留纯 C 路径。选用 Rust 后，TShark 与图形前端都通过同一套 EPAN 接口调用解析器。本次验证环境是 Linux x86-64 上的 TShark。

## 构建与试用

先按[上游安装说明](../../INSTALL)准备 Wireshark 依赖，另需支持预设的 CMake、Ninja、Rust 和 Cargo 1.85 或更高版本。在仓库根目录执行以下命令。

```sh
cmake --preset rust-tshark
cmake --build --preset rust-tshark --parallel 4
build-rust/run/tshark -v
build-rust/run/tshark -n -r test/captures/dns_coverage.pcap.gz -c 3 -T fields -e dns.qry.name
```

版本信息中应包含 `+Rust dissectors`。预设关闭 Qt 前端，使用带调试信息的优化构建，同时编译测试程序并运行 Rust 和 C 接口测试。现有的 CMake 工程可以通过 `-DENABLE_RUST_DISSECTORS=ON` 开启，改为 `OFF` 即可切回纯 C 路径。Rust 静态库不依赖任何第三方 crate，Cargo 构建使用 `--locked --offline`。

## 迁移范围

| 模块 | 由 Rust 处理的内容 |
| --- | --- |
| IPv4 与 TCP | 选项长度、TCP 结束标记后的填充、IPv4 源路由中的有效目标地址 |
| TLS 与 DTLS | 变长向量的长度与边界、ClientHello 和 ServerHello 中的版本扩展、HelloRetryRequest 标识 |
| DNS | 报文头、压缩域名、问题和资源记录的边界、RDATA 中域名的长度约束 |
| DHCPv4 | 选项扫描、重载字段、分片计数及部分嵌套选项 |
| DHCPv6 | 客户端、服务端和中继报文头，选项和部分子选项的长度检查 |
| ASN.1 BER | 标识符、长短长度、不定长嵌套的迭代扫描 |
| Bencode | 二进制字符串、整数、列表和字典的有界解析 |
| CBOR | 数据项头部及嵌套数据项的迭代遍历 |
| 可变长整数 | Protobuf、ZigZag、QUIC、SDNV 的整数解码 |

C 代码负责字段注册、协议树展示、专家提示、重组、会话状态、分派和 Wireshark 异常。QUIC 和 HTTP/3 等协议会使用改写后的公共解码函数，其余状态机仍在 C 中。DNS 的 Rust 路径额外检查 RDATA 内编码域名的长度边界。

分支中还有两处原生兼容性修正。DTLS 版本扫描会跳过非空 Cookie，避免遗漏在它之后的版本扩展。BER 的可选 CHOICE 只有匹配到标签才计算内容结束位置，未匹配的内容不消耗字节。实际选中的内容仍检查长度溢出。

代码将 `unsafe` 限定在 [ffi.rs](src/ffi.rs)。Rust 解析器临时借用抓包数据，不保留指向包的引用。数据区实际可读、输出区可写且相互不重叠仍由 C 保证。Wireshark 的异常只在 Rust 调用返回后抛出。复合 TVB 可能由 C 层转成连续内存，复杂 CBOR 遍历可能需要分配栈空间。尚未验证跨平台、交叉编译和 Qt 界面。

## 复核

独立单测可以直接执行 `cargo test --manifest-path epan/rust/Cargo.toml --offline --locked`。对照测试需要两份具有相同可选依赖的 TShark 构建。

```sh
cmake -S . -B build-c -G Ninja -DBUILD_wireshark=OFF \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_RUST_DISSECTORS=OFF
cmake --build build-c --parallel 4
python3 tools/compare-rust-dissectors.py \
    --baseline build-c/run/tshark --candidate build-rust/run/tshark
```

脚本先检查版本标记，再逐个读取仓库中的测试样本。它分别比较单遍与双遍模式的 PDML，跳过带构建目录和生成时间的文档头，逐字节比对所有包的解析树。可以在命令末尾指定其他合成样本。详见[英文说明和测试方法](README.md)。
