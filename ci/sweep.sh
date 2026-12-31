#!/usr/bin/env bash
# sweep.sh - run the engine on the emulator under several (chunk, prebuffer, pause) settings
# and keep the log line each run writes, so the gap between chunks can be computed.
#
#   OUT=out bash ci/sweep.sh app.apk
set -uo pipefail
APK="${1:?usage: sweep.sh <apk>}"
OUT="${OUT:-/tmp/sweep}"
PKG=ai.gradium.phonon.tts
mkdir -p "$OUT"
adb root >/dev/null 2>&1 || true
sleep 2
adb install -r -g "$APK" >/dev/null || { echo "install failed"; exit 1; }

prefs() { # chunk prebuffer pause
  adb shell "mkdir -p /data/data/$PKG/shared_prefs && cat > /data/data/$PKG/shared_prefs/engine.xml" <<XML
<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <int name="chunk_tokens" value="$1" />
    <int name="prebuffer_ms" value="$2" />
    <int name="sentence_pause_ms" value="$3" />
    <int name="rate" value="100" />
    <int name="pitch" value="100" />
    <int name="volume" value="100" />
</map>
XML
}

for combo in "8 300 100" "16 300 180" "16 600 180" "24 600 180" "16 1000 180"; do
  set -- $combo
  tag="c$1-p$2-s$3"
  echo "== $tag"
  adb shell am force-stop "$PKG"
  adb shell "rm -f /data/data/$PKG/files/engine-log.jsonl"
  prefs "$1" "$2" "$3"
  adb shell am start -W -n "$PKG/.MainActivity" >/dev/null
  sleep 25          # let the checkpoint copy/load, as a first run would
  # tap "جرّب الصوت": the first clickable node whose text is the button
  adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
  adb pull /sdcard/ui.xml "$OUT/$tag-ui.xml" >/dev/null 2>&1
  XY=$(python3 ci/tap.py "$OUT/$tag-ui.xml" "جرّب الصوت" --clickable 2>/dev/null)
  if [ -n "$XY" ]; then adb shell input tap $XY; else echo "  button not found"; fi
  sleep 20
  adb shell "cat /data/data/$PKG/files/engine-log.jsonl" > "$OUT/$tag.jsonl" 2>/dev/null
  echo "  log lines: $(wc -l < "$OUT/$tag.jsonl")"
done
