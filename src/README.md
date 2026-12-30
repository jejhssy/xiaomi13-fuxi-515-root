# src 目录结构

```text
src/
├── engine/                  # 共享引擎（不含具体漏洞方案的 profile 规则）
│   ├── main.c               # 命令分发与 scheme 回调调用
│   ├── binding.c            # 共享内核绑定：命名符号 / l2 / sym.* / runtime slide
│   ├── builtin_bindings.c   # 由 scripts 从 profiles/kernels 生成
│   ├── core.c               # 日志、文件、事件
│   ├── exploit.c            # 方案注册表与读写包装
│   ├── kwtool.c             # 内核工具：task、模块、门禁、守卫、ksud
│   ├── run.c                # 通用后处理流水线
│   ├── engine.h
│   ├── ksymtab.h            # 链接期导入符号表（手维护）
│   └── ksymtab_names.h      # 由 scripts 生成
├── schemes/                 # 各漏洞方案；方案自己的 profile 模块也在这里
│   ├── cve_2026_99235.c
│   ├── profile99235.c/.h    # 99235 format=2 规则、anchors、mkprofile/profile
│   ├── builtin_99235_profiles.c  # 由 scripts 从 profiles/99235 生成
│   ├── cve_2026_97935.c
│   └── profile97935.c/.h    # 97935 扁平 key=value profile 解析器
├── profiles/
│   ├── kernels/             # 共享内核级绑定（设备/内核 release）
│   ├── 99235/               # 99235 专属字段：符号 + anchor
│   └── 97935/               # 97935 专属扁平配置
├── scripts/                 # Python 生成/解析脚本
│   ├── btf_offsets.py
│   ├── gen_builtin_profiles.py
│   └── gen_bootsym_names.py
├── helpers/
│   └── bootsym.c            # 独立 bootsym 辅助程序
└── reference/
    ├── README.md
    └── linux-5.15.197/      # 内核源码参考片段，按 include/、kernel/ 原始路径（不参与编译）
```

边界约定：

- `engine/` 只放与具体漏洞链无关的共享层。它不知道 99235 的 8 个符号、anchors
  或 97935 的扁平字段；符号一律按名字从共享内核绑定取。
- `profiles/kernels/` 是设备/内核级数据（release、vermagic、共享符号、`l2.*`、
  `sym.*`、策略 flags），任何方案都可以复用。
- `profiles/99235/` 与 `schemes/profile99235.c` 是 99235 自己的规则；
  `profiles/97935/` 与 `schemes/profile97935.c` 是 97935 自己的规则。
- `schemes/*.c` 通过 `struct exploit_ops` 的 `profile_validate` / `profile_create` /
  `mkprofile` / `preflight` 回调提供方案级命令，`engine/main.c` 不再直接调用 99235
  的 profile 函数。

常用命令：

```sh
./build.sh
python3 src/scripts/gen_builtin_profiles.py
python3 src/scripts/gen_bootsym_names.py
aarch64-linux-gnu-gcc -static -O2 -Wall -o app/assets/bootsym src/helpers/bootsym.c
```

一次性调试探针（acct / forkbench / slabtest / sutest / trysu 等）已归档到
`archive/helper-probes-2026-12-25.tar.gz`，不再留在源码树中。
