# profile 数据归属

所有 profile 的头部注释由 `src/scripts/gen_builtin_profiles.py` 的固定模板统一
重写（含 App 合并 profile）；源文件只保留数据主体和内部说明，不要手改固定头。

- `kernels/<release>.profile`：**共享内核绑定**。只包含设备/内核级字段：
  `format=2`、`kind=link`、`release`、`name`、`vermagic`、`helpers`、
  `fsuid_only`、`caps_only`、共享符号（`init_task`、`selinux_state`）、`l2.*`、
  `sym.*`。由 `gen_builtin_profiles.py` 生成 `src/engine/builtin_bindings.c`。
- `99235/<release>.profile`：**CVE-2026-99235 专属**：6 个 exploit 符号和 14 个
  slide anchor。生成 `src/schemes/builtin_99235_profiles.c`。
- `97935/<release>.profile`：**CVE-2026-97935 专属**的扁平 `key=value` 配置。
- App 内置的完整 99235 profile 由 kernel binding + 99235 scheme profile 合并生成，
  输出到 `app/assets/profiles/`；97935 profile 原样同步。
