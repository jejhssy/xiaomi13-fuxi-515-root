# 小米 13（fuxi）临时 root（CVE-2026-99235）

目标内核：`5.15.167-android13-8-00014-gbf0a81a7f319-ab13297889`
（boot.img 100,663,296 B，boot v4，未压缩 ARM64 Image，内核 47,372,800 B）
设备：Xiaomi 13（`2211133C` / `fuxi`，高通 SM8550），HyperOS `OS2.0.215.0.VMCCNXM`（Android 15）
漏洞：**CVE-2026-99235**（tracefs hist `field_var` UAF → static_call 8 字节写）
免解 BL、不刷机、不改分区；**临时 root，重启失效**。

## 一、先抓日志（可选，卡住/失败时用）

双击 **`xiaomi13_getlog.bat`**（只读，不触发漏洞）或 **`xiaomi13_diag.bat`**（会额外安全地跑一次
`mkprofile auto`），生成 `xiaomi13_diag\` 文件夹（device.txt / mkprofile.txt / xiaomi13_root.log 等）。

device.txt 里重点看：
- `/proc/version` 应该是 `5.15.167-android13-8-00014-gbf0a81a7f319-ab13297889`
- `slabinfo`：`task_struct 4608`(0x1200)、`cred_jar 192`、`kmalloc-2k 2048`
- `tracefs trigger perms`：shell 能否写 `trigger`（本机是 rw-rw-rw-）
- `unlocked` / `verifiedbootstate`（只是记录，本方案不需要解 BL）

## 二、提权

双击 **`xiaomi13_root.bat`**：

1. 第 1 步：`mkprofile auto` 泄漏 KASLR slide（约几秒，每次开机都会变，必须重跑）
2. 第 2 步：跑 exploit（约 15 秒，最长等 240 秒）→ 拿 uid 0 → 装 KernelSU 模块
3. 看到 `ksu: done uid=0 euid=0 fsuid=0 ...` 就是成功（进程会 park 住，属正常）
4. 之后验证：
   ```bat
   adb shell /system/bin/su -c id
   ```
   若没反应/提示未授权：打开手机上的 KernelSU → 设置 → 打开 **SuCompat** → 再试。
   管理器没装时：`adb shell /system/bin/su -c "pm install -r /data/local/tmp/ksu.apk"`

失败或想抓现场：双击 **`xiaomi13_getlog.bat`**，把生成的 `xiaomi13_diag` 文件夹发回来。

成功后进程会 park 住（占着 fake cred 页），**不要 kill**；重启后重新双击 `xiaomi13_root.bat` 即可。

## 三、实机验证记录（2026-12-30）

- 设备：`2211133C` / `fuxi`，HyperOS `OS2.0.215.0.VMCCNXM`（Android 15），SELinux Enforcing，
  `unlocked=1` / `verifiedbootstate=green`（BL 锁着）
- 成功日志关键行：
  - `ksu: done uid=0 euid=0 fsuid=0 enforce=9`
  - `insmod: vermagic tail rewritten (80 -> 44 bytes)`
  - `relink: 246/246 imports marked SHN_ABS` / `insmod: init_module=86ms rc=0`
  - `ksu: load rc=0` / `mod: kernelsu base=0xffffffe64fa47000`
  - `kernelsu 258048 0 - Live`（/proc/modules）
  - `/data/adb/ksud deployed by direct copy size=4990848`
- 可忽略：`ksu: ksu_cred unresolved (... off=0x25d38)`（sucompat 仍正常）、`enforce=9`
  （引擎读原始字节，实际 `getenforce` 是 Enforcing）

## 四、boot.img 核对结果

- 配置（IKCONFIG 解出）：`CONFIG_HIST_TRIGGERS=y`、`CONFIG_KALLSYMS_ALL=y`、
  `CONFIG_DEBUG_INFO_BTF=y`、`CONFIG_SECURITY_SELINUX_DEVELOP=y`、
  `CONFIG_MODULE_SIG_FORCE` **未开**、`CONFIG_USER_NS` 未开（本方案不需要）
- **CVE-2026-99235 仍在**：修复在 5.15.224，本机 5.15.167 未修；BTF 里
  `struct field_var_hist` 还是旧布局 `{hist_data@0x0, cmd@0x8}`（16 字节）
- 关键结构体偏移（BTF 实测，与 5.15.197 移植版一致）：
  - `hist_trigger_data` 0x7e8、`event_file` +0xe0、`field_var_hists` +0x3d8、`n_field_var_hists` +0x5d8
  - `task_struct`：`real_cred` +0x790、`cred` +0x798（`task_struct` 大小 0x1200）
  - `cred` 0xb0：uid +0x4、security +0x78、cap_* 0x80/0x88/0x90/0x98
  - `trace_event_file` 0x58：event_call +0x10、triggers +0x38、flags +0x48、sm_ref/tm_ref +0x50/+0x54
  - `trace_event_call` 0x90：event +0x20、class +0x10、data +0x68、flags +0x70
  - `tracepoint` 0x48：key +0x8、static_call_key +0x18、iterator +0x28、funcs +0x40
  - `selinux_state.enforcing` 在结构体首字节
- 内核 kallsyms 158,262 个符号，`bootsym` 正常生成 profile（8 符号 / 14 锚点 / 6 L2 / 286 导入符号全齐）

## 五、文件与 md5

| 文件 | 说明 |
|---|---|
| `mi_xiaomi13_root` | exploit 引擎（juzi-spin，aarch64 静态，CVE-2026-99235 方案） |
| `xiaomi13.profile` | 本机 profile（bootsym 从本机 boot.img 推出） |
| `kernelsu-332.ko` | KernelSU 3.3.2 内核模块（GKI android13-5.15） |
| `ksud` / `ksu.apk` | KernelSU 用户态 / 管理器 APK（v3.3.1） |
| `xiaomi13_root.bat` | Windows 一键提权（实时显示日志、进程退出检测、内核校验） |
| `xiaomi13_getlog.bat` | **只读抓日志**：不改系统不触发漏洞（卡住时跑这个） |
| `xiaomi13_diag.bat` | 诊断抓日志（只跑安全的 `mkprofile auto`，不触发 UAF） |

```
acc3ecde16b5c49f502410b18afe7ac5  mi_xiaomi13_root
1ffdb2c85aac3954912fc7dffe4ae388  xiaomi13.profile
28832c5aafdfaeb0beae240d1c80b3ff  kernelsu-332.ko
b7b87ee9dc0e57a393a28d88055e06fa  ksud
c8d438ea5948522bfb5911da6ff3d91e  ksu.apk
```
