# Dependencies

Everything that is compiled into the tool, with its licence. Made with
`cargo tree -e normal --prefix none -f '{p} | {l}'`.

| Package | Licence |
| --- | --- |
| adler2 v2.0.1 | 0BSD OR MIT OR Apache-2.0 |
| aho-corasick v1.1.5 | Unlicense OR MIT |
| autocfg v1.5.2 | Apache-2.0 OR MIT |
| block-buffer v0.12.3 | MIT OR Apache-2.0 |
| bzip2 v0.6.1 | MIT OR Apache-2.0 |
| cfg-if v1.0.5 | MIT OR Apache-2.0 |
| const-oid v0.10.3 | Apache-2.0 OR MIT |
| constant_time_eq v0.6.2 | CC0-1.0 OR MIT-0 OR Apache-2.0 |
| cpufeatures v0.3.2 | MIT OR Apache-2.0 |
| crc32fast v1.5.6 | MIT OR Apache-2.0 |
| crypto-common v0.2.2 | MIT OR Apache-2.0 |
| digest v0.11.3 | MIT OR Apache-2.0 |
| equivalent v1.0.3 | Apache-2.0 OR MIT |
| flate2 v1.1.11 | MIT OR Apache-2.0 |
| getrandom v0.4.4 | MIT OR Apache-2.0 |
| gimli v0.34.1 | MIT OR Apache-2.0 |
| hashbrown v0.17.2 | MIT OR Apache-2.0 |
| hybrid-array v0.4.16 | MIT OR Apache-2.0 |
| indexmap v2.15.0 | Apache-2.0 OR MIT |
| itoa v1.0.19 | MIT OR Apache-2.0 |
| libbz2-rs-sys v0.2.8 | bzip2-1.0.6 |
| libc v0.2.192 | MIT OR Apache-2.0 |
| lz4_flex v0.14.2 | MIT |
| lzma-rust2 v0.27.0 | Apache-2.0 |
| memchr v2.8.4 | Unlicense OR MIT |
| miniz_oxide v0.9.1 | MIT OR Zlib OR Apache-2.0 |
| num-bigint v0.4.8 | MIT OR Apache-2.0 |
| num-integer v0.1.47 | MIT OR Apache-2.0 |
| num-traits v0.2.19 | MIT OR Apache-2.0 |
| object v0.41.1 | Apache-2.0 OR MIT |
| proc-macro2 v1.0.107 | MIT OR Apache-2.0 |
| quote v1.0.47 | MIT OR Apache-2.0 |
| rustc-demangle v0.1.28 | MIT/Apache-2.0 |
| ruzstd v0.9.1 | MIT |
| serde_core v1.0.230 | MIT OR Apache-2.0 |
| serde_json v1.0.157 | MIT OR Apache-2.0 |
| sha2 v0.11.3 | MIT OR Apache-2.0 |
| simd-adler32 v0.3.10 | MIT |
| syn v2.0.119 | MIT OR Apache-2.0 |
| tinyvec v1.13.3 | Zlib OR Apache-2.0 OR MIT |
| twox-hash v2.1.5 | MIT |
| typed-path v0.13.0 | MIT OR Apache-2.0 |
| typenum v1.20.1 | MIT OR Apache-2.0 |
| unicode-ident v1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| unicode-normalization v0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| zeroize v1.9.2 | Apache-2.0 OR MIT |
| zeroize_derive v1.5.0 | Apache-2.0 OR MIT |
| zip v9.10.1 | MIT |
| zmij v1.0.23 | MIT |

Only the tests use the schemas in `tests/schemas`: those of CycloneDX (Apache-2.0)
and of SARIF (OASIS, which allows copies with its notice).
