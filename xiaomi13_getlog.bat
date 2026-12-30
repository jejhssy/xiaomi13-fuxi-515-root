@echo off
setlocal EnableExtensions
cd /d "%~dp0"
chcp 936 >nul 2>nul
title 小米 13 (fuxi) 抓日志（只看现场，不触发提权）

set "ADB="
if exist "%~dp0adb.exe" set "ADB=adb.exe"
if not defined ADB (
  where adb >nul 2>nul
  if not errorlevel 1 set "ADB=adb"
)
if not defined ADB if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe" set "ADB=%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe"
if not defined ADB (
  echo [-] 没找到 adb，请把 adb.exe 放到本目录或装 platform-tools
  pause
  exit /b 1
)

"%ADB%" start-server >nul 2>nul
set "SERIAL="
for /f "skip=1 tokens=1,2" %%a in ('"%ADB%" devices 2^>nul') do (
  if "%%b"=="device" if not defined SERIAL set "SERIAL=%%a"
)
if not defined SERIAL (
  echo [-] 没找到已授权 ADB 设备
  "%ADB%" devices
  echo     请插好手机并允许 USB 调试
  pause
  exit /b 1
)

set "OUT=%~dp0xiaomi13_diag"
if not exist "%OUT%" mkdir "%OUT%"
echo [*] 设备: %SERIAL%
echo [*] 日志目录: %OUT%
echo [*] 正在抓取（只读，不会触发漏洞）...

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
  echo --- tracefs trigger perms ---
  "%ADB%" -s %SERIAL% shell "ls -lZ /sys/kernel/tracing/events/kmem/rss_stat/trigger /sys/kernel/tracing/events/power/suspend_resume/trigger /sys/kernel/tracing/synthetic_events /sys/kernel/tracing/tracing_on 2>&1"
  echo --- slabinfo ---
  "%ADB%" -s %SERIAL% shell "grep -E '^(task_struct|cred_jar|kmalloc-2k|kmalloc-2048) ' /proc/slabinfo"
  echo --- processes ---
  "%ADB%" -s %SERIAL% shell "ps -A 2>/dev/null | grep -Ei 'xiaomi13|ksu|ksud|redmi15'"
  echo --- /data/local/tmp ---
  "%ADB%" -s %SERIAL% shell ls -l /data/local/tmp/
  echo --- dmesg tail ---
  "%ADB%" -s %SERIAL% shell "dmesg | tail -n 120"
  echo --- pstore ---
  "%ADB%" -s %SERIAL% shell "ls -l /sys/fs/pstore/ 2>&1"
  echo --- bootreason ---
  "%ADB%" -s %SERIAL% shell "getprop ro.boot.bootreason; getprop sys.boot.reason"
  echo --- logcat tail ---
  "%ADB%" -s %SERIAL% shell "logcat -d -t 200 2>&1"
) > "%OUT%\device.txt" 2>&1

"%ADB%" -s %SERIAL% shell "cat /data/local/tmp/xiaomi13_mk.log" > "%OUT%\xiaomi13_mk.log" 2>&1
"%ADB%" -s %SERIAL% shell "cat /data/local/tmp/xiaomi13_root.log" > "%OUT%\xiaomi13_root.log" 2>&1
"%ADB%" -s %SERIAL% shell "cat /data/local/tmp/xiaomi13.runtime" > "%OUT%\xiaomi13.runtime.txt" 2>&1

echo.
echo ===== xiaomi13_root.log（最新现场）=====
type "%OUT%\xiaomi13_root.log" 2>nul
echo.
echo ===== xiaomi13_mk.log =====
type "%OUT%\xiaomi13_mk.log" 2>nul
echo.
echo [+] 完成。把整个 xiaomi13_diag 文件夹发回来即可。
echo     %OUT%
pause
exit /b 0
