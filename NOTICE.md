# 来源与致谢（NOTICE）

本仓库是 **CVE-2026-99235**（tracefs hist `field_var` UAF → tracepoint 静态调用 8 字节写）
提权链在 **vivo V2338A / 5.15.197 / arm64 / Android 17** 上的移植与工程记录。

## 许可

- 本仓库中由移植者撰写的内容（`src/` 下的引擎与工具、`vm/`、`docs/`、`README.md` 等）
  以 **Mozilla Public License 2.0 (MPL-2.0)** 分发，全文见 [LICENSE](LICENSE)。
- 上游 [Subtle-profound/CVE-2026-99235](https://github.com/Subtle-profound/CVE-2026-99235)
  （ExtractKit）同样以 MPL-2.0 分发；本移植沿用了它的链路设计、命令语法与部分常量命名。
- [Aoki-Shinshi/CVE-2026-99235](https://github.com/Aoki-Shinshi/CVE-2026-99235)：原始
  tracefs hist field-var UAF 利用思路（MPL-2.0，经 ExtractKit 的 NOTICE 转引）。
- **CVE-2026-97935 方案适配**：`src/schemes/cve_2026_97935.c`、`src/schemes/profile97935.c/.h`
  与 `src/profiles/97935/` 中的 profile 源自 2026-12-25 的 CVE-2026-97935
  V2338A / 5.15.197 研究工作区，并参考
  [AwesomeHyper/CVE-2026-97935](https://github.com/AwesomeHyper/CVE-2026-97935)；
  这些文件保留上游的 **GPL-2.0-only** 标识。对外分发包含这些文件的引擎二进制或 APK
  时需同时遵守 GPL-2.0-only 的相应义务。

## 方法贡献

- **hold-and-capture（逐核持有 + 捕获）回收机制**（`sprayer_child` / `pfast` /
  `SIGUSR1` 冻结）：由 **GLM-5.4**（`zai-org/GLM-5.4`）在 2026-12-15 优化命中率的
  会话中提出并实现初版。每核 `nice(19)` 子进程在 224↔400 深度做 `recv 8 / send 16`
  循环，贴着 SLUB LIFO 接住 `rcu_nocbs` 下晚到、跨核的 `kfree` 空槽；父进程用不分配
  htd 的 pfast 轮询，读到标记即 `SIGUSR1` 冻结子进程。该方案把单笔回收从
  15–60 s / ~91% 提升到约 1 s，并为后续完整链 3.67 s（load 57.13）打下基础。
  工程记录见 [docs/HANDOFF.md](docs/HANDOFF.md)「2026-12-15 晚：回收改为
  「逐核持有 + 捕获」」。

## APK 资产中的第三方组件（`app/assets/`）

| 组件 | 许可 | 说明 |
|---|---|---|
| `kernelsu-332.ko` | GPL-2.0 | 官方 KernelSU v3.3.2 的 GKI 构建；随 APK 一并分发，源码见 KernelSU 项目 |
| `yukisu-5.15.ko` | GPL-3.0 | YukiSU v1.9.0 的 `android13-5.15` LKM，供 YukiSU 管理器使用；源码见 YukiSU 项目 |
| `vrpatch.ko` / `hdpatch-5.15.ko` | 本地补丁模块 | 仅用于本设备 5.15.197 的守卫中和（`vr.ko` cred 规则 + `hooks_defend` 三处 store） |
| `juzi-spin`（`app/assets/juzi-spin`） | MPL-2.0 + GPL-2.0-only | 本仓库 `src/schemes/cve_2026_99235.c`（MPL-2.0）、共享引擎公共模块与 `src/schemes/cve_2026_97935.c`（GPL-2.0-only）的编译产物；对外分发时需遵守 GPL-2.0-only |

## 其它第三方组件（未包含在本仓库中）

| 组件 | 许可 | 说明 |
|---|---|---|
| `vm/rootfs/bin/busybox` | GPL-2.0 | 测试用静态 busybox；需要使用者自行放置 |
| `src/reference/linux-5.15.197/` 下的内核片段 | GPL-2.0 | 来自 5.15.197 内核源码（按 `include/linux/`、`kernel/`、`kernel/trace/` 原始路径保存：`trace_events.h`、`trace_events*.c`、`tracepoint.c`、`jump_label.*`、`static_call*`），仅作漏洞机理参考；版权归各自作者 |

## 参考

- **vivo 反 root 模块（`vrpatch.ko` / `hdpatch-5.15.0.ko` 的守卫中和）与 99491 链**（`vr.ko` 中和、
  门禁、KernelSU 装载与符号表）参考自：<https://gitee.com/xiaowan12/cve-2026-99491-kernel-elevate>
  —— `xiaowan12` 的 CVE-2026-99491 内核提权实现（`vr.vr_funcs_off=0x40`、`vr_detect_off=0x2ecc`、
  `cred_off=0x9fc`、`gate.kprobe_table/load_module/module_notify_list` 等）。
- 应用图标：OrangeRoot 橘子娘（ChatGPT 生成，`app/res/mipmap-*/orange_root*.png`、
  `app/res/mipmap-anydpi-v26/orange_root.xml`、`app/screenshots/icon-preview.jpg`）。
- 设备/内核事实、符号偏移、失败模式与全部回归数据见 [docs/HANDOFF.md](docs/HANDOFF.md)。
