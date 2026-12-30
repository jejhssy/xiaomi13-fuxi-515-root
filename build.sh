#!/usr/bin/env bash
# 构建 mi_xiaomi13_root（CVE-2026-99235 引擎，5.15.167-android13-8 / Xiaomi 13 fuxi profile 由外部文件提供）
# 需要 Android NDK（默认 /data/android-ndk-r29），可用 NDK=... 或 CC=... 覆盖
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
NDK="${NDK:-/data/android-ndk-r29}"
CC="${CC:-$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang}"
if [ ! -x "$CC" ]; then echo "找不到编译器: $CC" >&2; exit 1; fi

SRC="src/engine/main.c src/engine/core.c src/engine/binding.c src/engine/builtin_bindings.c \
src/engine/exploit.c src/engine/kwtool.c src/engine/run.c \
src/schemes/profile97935.c src/schemes/profile99235.c src/schemes/builtin_99235_profiles.c \
src/schemes/cve_2026_99235.c src/schemes/cve_2026_97935.c"

cd "$HERE"
# shellcheck disable=SC2086
"$CC" -static -O2 -Wall -I src/engine -o "$HERE/mi_xiaomi13_root" $SRC
echo "[+] $HERE/mi_xiaomi13_root"

# profile 生成（换内核时用；host gcc 编译 bootsym，直接从 boot.img 解析 kallsyms）
#   gcc -O2 -o /tmp/bootsym src/helpers/bootsym.c
#   /tmp/bootsym boot.img > xiaomi13.profile   # 再补 name= / helpers=0 两行
