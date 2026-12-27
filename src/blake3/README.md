# vendored blake3

来源：BLAKE3 官方仓库 https://github.com/BLAKE3-team/BLAKE3 （c/ 目录，x86-64 unix 汇编路线）。

许可：BLAKE3 为 CC0 1.0 / Apache-2.0 双许可，本仓库按 CC0 采用（见上游 LICENSE_CC0）。

文件清单（9 个）：blake3.c / blake3_dispatch.c / blake3_portable.c / blake3.h /
blake3_impl.h + 四个 x86-64 unix 汇编（sse2 / sse41 / avx2 / avx512）。
blake3_dispatch.c 运行时按 CPUID 分派 SIMD 实现，老 CPU 自动回落 portable。

以静态方式编进 mod_ratshield.so（meson.build 源列表），消除对系统
libblake3.so.0 的动态依赖——openSUSE Leap 16.1 无此包。
