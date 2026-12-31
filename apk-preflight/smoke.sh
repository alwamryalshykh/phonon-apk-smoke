#!/usr/bin/env bash
# smoke.sh - install an APK on a real device/emulator, open it, and keep the
# evidence: install result, crash log, logcat for the package, screenshot.
#
#   ./smoke.sh <apk> [adb-serial] [package]
#
# Works against anything adb can see: a USB phone, a CI emulator, a cloud device
# exposed over adb. Exits non-zero when the app crashed, failed to load a native
# library, or never came to the foreground.
set -uo pipefail
APK="${1:?usage: smoke.sh <apk> [adb-serial] [package]}"
SERIAL="${2:-}"
PKG_ARG="${3:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-/tmp/apk-smoke-$(date +%Y%m%d-%H%M%S)}"
WAIT="${WAIT:-12}"
mkdir -p "$OUT"
ADB=(adb)
[ -n "$SERIAL" ] && ADB+=(-s "$SERIAL")
say() { printf '%s\n' "$*"; }
die() { printf 'SMOKE FAIL: %s\n' "$*" >&2; exit 1; }

command -v adb >/dev/null || die "adb is not on PATH"
"${ADB[@]}" wait-for-device || die "no device/emulator visible to adb"
MODEL=$("${ADB[@]}" shell getprop ro.product.model | tr -d '\r')
ABI=$("${ADB[@]}" shell getprop ro.product.cpu.abilist | tr -d '\r')
API=$("${ADB[@]}" shell getprop ro.build.version.sdk | tr -d '\r')
REL=$("${ADB[@]}" shell getprop ro.build.version.release | tr -d '\r')
say "device: $MODEL  android $REL (API $API)  abi $ABI"

if [ -z "$PKG_ARG" ] || [ -z "${LAUNCH:-}" ]; then
  FACTS=$(python3 "$HERE/preflight.py" --json "$APK") || say "warning: preflight said FAIL, continuing to the device"
  PKG_ARG=${PKG_ARG:-$(printf '%s' "$FACTS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["facts"].get("package") or "")')}
  LAUNCH=${LAUNCH:-$(printf '%s' "$FACTS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["facts"].get("launcher_activity") or "")')}
fi
[ -n "$PKG_ARG" ] || die "could not read the package name from the APK"
say "package: $PKG_ARG   launcher: ${LAUNCH:-<none>}"

say "== install =="
"${ADB[@]}" uninstall "$PKG_ARG" >/dev/null 2>&1
INSTALL=$("${ADB[@]}" install -r -g "$APK" 2>&1)
printf '%s\n' "$INSTALL" | tee "$OUT/install.txt"
case "$INSTALL" in
  *Success*) : ;;
  *) die "install failed: $(printf '%s' "$INSTALL" | tr '\n' ' ')" ;;
esac

"${ADB[@]}" logcat -c
[ -n "$LAUNCH" ] || die "no launcher activity in the manifest: nothing to open"
say "== launch =="
START=$("${ADB[@]}" shell am start -W -n "$LAUNCH" 2>&1)
printf '%s\n' "$START" | tee "$OUT/start.txt"
case "$START" in
  *"Status: ok"*) : ;;
  *) say "warning: am start did not report Status: ok" ;;
esac
sleep "$WAIT"

PID=$("${ADB[@]}" shell pidof -s "$PKG_ARG" | tr -d '\r')
say "pid after ${WAIT}s: ${PID:-<none: the app is not running>}"
"${ADB[@]}" logcat -d -v threadtime > "$OUT/logcat-full.txt" 2>&1
if [ -n "$PID" ]; then
  "${ADB[@]}" logcat -d -v threadtime --pid="$PID" > "$OUT/logcat-app.txt" 2>&1
else
  grep -F "$PKG_ARG" "$OUT/logcat-full.txt" > "$OUT/logcat-app.txt" 2>&1
fi
"${ADB[@]}" exec-out screencap -p > "$OUT/screen.png" 2>"$OUT/screencap.err"
"${ADB[@]}" shell dumpsys window 2>/dev/null | grep -iE 'mCurrentFocus|mFocusedApp' | head -3 > "$OUT/focus.txt"
# what a screen reader would read: the live accessibility tree
"${ADB[@]}" shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
"${ADB[@]}" pull /sdcard/ui.xml "$OUT/ui.xml" >/dev/null 2>&1
[ -s "$OUT/ui.xml" ] && python3 - "$OUT/ui.xml" > "$OUT/screen-text.txt" <<'PYX'
import re, sys
xml = open(sys.argv[1], encoding="utf-8", errors="replace").read()
for m in re.finditer(r'text="([^"]*)"|content-desc="([^"]*)"', xml):
    t = (m.group(1) or m.group(2) or "").strip()
    if t:
        print(t)
PYX
"${ADB[@]}" shell dumpsys package "$PKG_ARG" 2>/dev/null | grep -E 'versionName|versionCode' | head -2 > "$OUT/installed-version.txt"
"${ADB[@]}" shell dumpsys activity activities 2>/dev/null | grep -iE 'ResumedActivity|topResumedActivity' | head -3 >> "$OUT/focus.txt"
say "== foreground =="; cat "$OUT/focus.txt"
[ -s "$OUT/installed-version.txt" ] && { say "== installed =="; cat "$OUT/installed-version.txt"; }
[ -s "$OUT/screen-text.txt" ] && { say "== screen text (accessibility tree) =="; head -25 "$OUT/screen-text.txt"; }

MARKERS='FATAL EXCEPTION|UnsatisfiedLinkError|dlopen failed|libc\+\+_shared|ANR in|has died|Process .* has died|signal 11|SIGSEGV|java.lang.RuntimeException'
CRASH=$( { grep -E "$MARKERS" "$OUT/logcat-app.txt" 2>/dev/null
           grep -E "$MARKERS" "$OUT/logcat-full.txt" 2>/dev/null | grep -F "$PKG_ARG"; } | head -20)
say "== summary =="
say "evidence in $OUT (logcat-app.txt, logcat-full.txt, screen.png, screen-text.txt, focus.txt, install.txt, start.txt)"
if [ -n "$CRASH" ]; then
  printf '%s\n' "$CRASH" > "$OUT/crash.txt"
  say "CRASH MARKERS FOUND:"
  printf '%s\n' "$CRASH" | head -20
  exit 1
fi
if [ -z "$PID" ]; then
  say "the process is gone after ${WAIT}s and no marker matched: look at logcat-app.txt"
  exit 1
fi
case "$(cat "$OUT/focus.txt")" in
  *"$PKG_ARG"*) say "PASS: installed, opened, still running, our activity has focus" ;;
  *) say "WARN: app is running but the focused window is not ours: check screen.png"; exit 1 ;;
esac
