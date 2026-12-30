# Xiaomi 13 (fuxi) temporary root (CVE-2026-99235)

Target kernel: `5.15.167-android13-8-00014-gbf0a81a7f319-ab13297889`
(boot.img 100,663,296 B, boot v4, uncompressed ARM64 Image, kernel 47,372,800 B)
Device: Xiaomi 13 (`2211133C` / `fuxi`, Qualcomm SM8550), HyperOS `OS2.0.215.0.VMCCNXM` (Android 15)
CVE: **CVE-2026-99235** (tracefs hist `field_var` UAF → static_call 8-byte write)
No bootloader unlock, no flashing, no partition changes; **temporary root, gone after reboot**.

## 1. Collect logs (optional, for troubleshooting)

Double-click **`xiaomi13_getlog.bat`** (read-only, does not trigger the bug) or
**`xiaomi13_diag.bat`** (also runs the safe `mkprofile auto`). It creates `xiaomi13_diag\`
(`device.txt`, `mkprofile.txt`, `xiaomi13_root.log`, ...).

What to check in `device.txt`:
- `/proc/version` should be `5.15.167-android13-8-00014-gbf0a81a7f319-ab13297889`
- `slabinfo`: `task_struct 4608` (0x1200), `cred_jar 192`, `kmalloc-2k 2048`
- `tracefs trigger perms`: trigger files are world-writable on this ROM
- `unlocked` / `verifiedbootstate` (informational only; no unlock needed)

## 2. Root

Double-click **`xiaomi13_root.bat`**:

1. Step 1: `mkprofile auto` leaks the KASLR slide (a few seconds; changes every boot, always rerun)
2. Step 2: exploit runs (~15 s, waits up to 240 s) → uid 0 → loads KernelSU module
3. Success line: `ksu: done uid=0 euid=0 fsuid=0 ...` (the process then parks forever — normal)
4. Verify:
   ```bat
   adb shell /system/bin/su -c id
   ```
   If `su` is not authorized: open KernelSU → Settings → enable **SuCompat**, then retry.
   If the manager is not installed:
   `adb shell /system/bin/su -c "pm install -r /data/local/tmp/ksu.apk"`

If it fails or you need logs: double-click **`xiaomi13_getlog.bat`** and send back the
`xiaomi13_diag` folder.

After success the exploit process parks (holding the fake cred page) — **do not kill it**;
after a reboot, simply run `xiaomi13_root.bat` again.

## 3. Verified on device (2026-12-30)

- Device: `2211133C` / `fuxi`, HyperOS `OS2.0.215.0.VMCCNXM` (Android 15), SELinux Enforcing,
  `unlocked=1` / `verifiedbootstate=green` (bootloader locked)
- Key success lines:
  - `ksu: done uid=0 euid=0 fsuid=0 enforce=9`
  - `insmod: vermagic tail rewritten (80 -> 44 bytes)`
  - `relink: 246/246 imports marked SHN_ABS` / `insmod: init_module=86ms rc=0`
  - `ksu: load rc=0` / `mod: kernelsu base=0xffffffe64fa47000`
  - `kernelsu 258048 0 - Live` (/proc/modules)
  - `/data/adb/ksud deployed by direct copy size=4990848`
- Harmless: `ksu: ksu_cred unresolved (... off=0x25d38)` (sucompat works), `enforce=9`
  (raw byte read by the engine; actual `getenforce` is Enforcing).

## 4. boot.img verification

- Config (extracted from IKCONFIG): `CONFIG_HIST_TRIGGERS=y`, `CONFIG_KALLSYMS_ALL=y`,
  `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_SECURITY_SELINUX_DEVELOP=y`,
  `CONFIG_MODULE_SIG_FORCE` **not set**, `CONFIG_USER_NS` not set (not needed)
- **CVE-2026-99235 is present**: upstream fix is in 5.15.224, this kernel is 5.15.167;
  BTF still shows the old `struct field_var_hist { hist_data@0x0; cmd@0x8; }` (16 bytes)
- Struct offsets (BTF, identical to the 5.15.197 port):
  - `hist_trigger_data` 0x7e8, `event_file` +0xe0, `field_var_hists` +0x3d8, `n_field_var_hists` +0x5d8
  - `task_struct`: `real_cred` +0x790, `cred` +0x798 (size 0x1200)
  - `cred` 0xb0: uid +0x4, security +0x78, cap_* 0x80/0x88/0x90/0x98
  - `trace_event_file` 0x58: event_call +0x10, triggers +0x38, flags +0x48, sm_ref/tm_ref +0x50/+0x54
  - `trace_event_call` 0x90: event +0x20, class +0x10, data +0x68, flags +0x70
  - `tracepoint` 0x48: key +0x8, static_call_key +0x18, iterator +0x28, funcs +0x40
  - `selinux_state.enforcing` is the first byte
- 158,262 kallsyms symbols; `bootsym` generated the profile (8 syms / 14 anchors / 6 L2 / 286 imports)

## 5. Files and md5

| File | Description |
|---|---|
| `mi_xiaomi13_root` | exploit engine (juzi-spin, static aarch64, CVE-2026-99235) |
| `xiaomi13.profile` | device profile (bootsym from boot.img) |
| `kernelsu-332.ko` | KernelSU 3.3.2 LKM (GKI android13-5.15) |
| `ksud` / `ksu.apk` | KernelSU userspace / manager APK (v3.3.1) |
| `xiaomi13_root.bat` | Windows one-click root (live logs, exit detection, kernel check) |
| `xiaomi13_getlog.bat` | read-only log collector (does not trigger the bug) |
| `xiaomi13_diag.bat` | safe diagnostics (`mkprofile auto` only) |

```
acc3ecde16b5c49f502410b18afe7ac5  mi_xiaomi13_root
1ffdb2c85aac3954912fc7dffe4ae388  xiaomi13.profile
28832c5aafdfaeb0beae240d1c80b3ff  kernelsu-332.ko
b7b87ee9dc0e57a393a28d88055e06fa  ksud
c8d438ea5948522bfb5911da6ff3d91e  ksu.apk
```
