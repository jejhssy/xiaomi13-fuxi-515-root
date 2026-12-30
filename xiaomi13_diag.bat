@echo off
setlocal EnableExtensions
cd /d "%~dp0"
chcp 936 >nul 2>nul
title 小米 13 (fuxi) 诊断抓日志

set "ADB="
if exist "%~dp0adb.exe" set "ADB=adb.exe"
if not defined ADB (
  where adb >nul 2>nul
  if not errorlevel 1 set "ADB=adb"
)
if not defined ADB if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe" set "ADB=%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe"
if not defined ADB (
  echo [-] 没找到 adb
  pause
  exit /b 1
)

"%ADB%" start-server >nul 2>nul
set "SERIAL="
for /f "skip=1 tokens=1,2" %%a in ('"%ADB%" devices 2^>nul') do (
  if "%%b"=="device" if not defined SERIAL set "SERIAL=%%a"
)
if not defined SERIAL (
  echo [-] 没有已授权的 ADB 设备，请先连好手机再运行
  "%ADB%" devices
  pause
  exit /b 1
)

set "OUT=%~dp0xiaomi13_diag"
if not exist "%OUT%" mkdir "%OUT%"
echo [*] 设备: %SERIAL%
echo [*] 日志目录: %OUT%

rem ---------- 1) 设备信息 ----------
(
  echo --- model ---
  "%ADB%" -s %SERIAL% shell getprop ro.product.model
  echo --- device ---
  "%ADB%" -s %SERIAL% shell getprop ro.product.device
  echo --- release ---
  "%ADB%" -s %SERIAL% shell getprop ro.build.version.release
  echo --- display ---
  "%ADB%" -s %SERIAL% shell getprop ro.build.display.id
  echo --- incremental ---
  "%ADB%" -s %SERIAL% shell getprop ro.build.version.incremental
  echo --- fingerprint ---
  "%ADB%" -s %SERIAL% shell getprop ro.build.fingerprint
  echo --- /proc/version ---
  "%ADB%" -s %SERIAL% shell cat /proc/version
  echo --- cmdline ---
  "%ADB%" -s %SERIAL% shell cat /proc/cmdline
  echo --- selinux ---
  "%ADB%" -s %SERIAL% shell getenforce
  echo --- unlocked ---
  "%ADB%" -s %SERIAL% shell getprop ro.boot.flash.locked
  "%ADB%" -s %SERIAL% shell getprop ro.boot.verifiedbootstate
  echo --- perf_paranoid ---
  "%ADB%" -s %SERIAL% shell cat /proc/sys/kernel/perf_event_paranoid
  echo --- kptr_restrict ---
  "%ADB%" -s %SERIAL% shell cat /proc/sys/kernel/kptr_restrict
  echo --- tracefs ls ---
  "%ADB%" -s %SERIAL% shell "ls -lZ /sys/kernel/tracing/ 2>&1 | head -40"
  echo --- tracefs trigger perms ---
  "%ADB%" -s %SERIAL% shell "ls -lZ /sys/kernel/tracing/events/kmem/rss_stat/trigger /sys/kernel/tracing/events/power/suspend_resume/trigger /sys/kernel/tracing/synthetic_events /sys/kernel/tracing/tracing_on 2>&1"
  echo --- slabinfo ---
  "%ADB%" -s %SERIAL% shell "grep -E '^(task_struct|cred_jar|kmalloc-2k|kmalloc-2048) ' /proc/slabinfo"
  echo --- modules ---
  "%ADB%" -s %SERIAL% shell cat /proc/modules
  echo --- /data/local/tmp ---
  "%ADB%" -s %SERIAL% shell ls -l /data/local/tmp/
  echo --- dmesg tail ---
  "%ADB%" -s %SERIAL% shell "dmesg | tail -n 80"
  echo --- pstore ---
  "%ADB%" -s %SERIAL% shell "ls -l /sys/fs/pstore/ 2>&1"
  echo --- bootreason ---
  "%ADB%" -s %SERIAL% shell "getprop ro.boot.bootreason; getprop sys.boot.reason"
) > "%OUT%\device.txt" 2>&1

rem ---------- 2) 已有日志 ----------
"%ADB%" -s %SERIAL% shell "cat /data/local/tmp/xiaomi13_mk.log" > "%OUT%\xiaomi13_mk.log" 2>&1
"%ADB%" -s %SERIAL% shell "cat /data/local/tmp/xiaomi13_root.log" > "%OUT%\xiaomi13_root.log" 2>&1

rem ---------- 3) 推工具 + 只跑安全的 mkprofile（不触发 UAF） ----------
if exist "%~dp0mi_xiaomi13_root" (
  "%ADB%" -s %SERIAL% push "%~dp0mi_xiaomi13_root" /data/local/tmp/mi_xiaomi13_root > "%OUT%\push.txt" 2>&1
  "%ADB%" -s %SERIAL% push "%~dp0xiaomi13.profile" /data/local/tmp/xiaomi13.profile >> "%OUT%\push.txt" 2>&1
  "%ADB%" -s %SERIAL% shell "chmod 755 /data/local/tmp/mi_xiaomi13_root; chmod 644 /data/local/tmp/xiaomi13.profile"
  echo [*] 运行 mkprofile auto（只泄漏 slide，安全）...
  "%ADB%" -s %SERIAL% shell "cd /data/local/tmp && EK_SCHEME=cve-2026-99235 EK_PROFILE=/data/local/tmp/xiaomi13.profile EK_RUNTIME=/data/local/tmp/xiaomi13.runtime EK_WAITLOAD=5 EK_MAXLOAD=30 ./mi_xiaomi13_root mkprofile auto; echo MKPROFILE_RC=$?" > "%OUT%\mkprofile.txt" 2>&1
)

echo.
echo ===== mkprofile.txt =====
type "%OUT%\mkprofile.txt" 2>nul
echo ===== xiaomi13_root.log (若无内容说明还没运行过 root) =====
type "%OUT%\xiaomi13_root.log" 2>nul
echo.
echo [+] 完成。把整个 xiaomi13_diag 文件夹发回来即可。
echo     %OUT%
pause
exit /b 0
