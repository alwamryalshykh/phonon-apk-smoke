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

prefs() { # rate threads prebuffer chunk pause
  adb shell "mkdir -p /data/data/$PKG/shared_prefs && cat > /data/data/$PKG/shared_prefs/engine.xml" <<XML
<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <int name="chunk_tokens" value="$4" />
    <int name="prebuffer_ms" value="$3" />
    <int name="sentence_pause_ms" value="$5" />
    <int name="threads" value="$2" />
    <int name="rate" value="$1" />
    <int name="pitch" value="100" />
    <int name="volume" value="100" />
</map>
XML
}

# rate threads prebuffer chunk pause
for combo in "100 4 250 16 180" "110 4 250 16 180" "120 4 250 16 180" "130 4 250 16 180" "140 4 250 16 180" "150 4 250 16 180" "120 6 250 16 180" "120 8 250 16 180" "120 4 600 16 180"; do
  set -- $combo
  tag="r$1-t$2-p$3-c$4"
  echo "== $tag"
  adb shell am force-stop "$PKG"
  adb logcat -c
  prefs "$1" "$2" "$3" "$4" "$5"
  adb shell am start -W -n "$PKG/.MainActivity" >/dev/null
  sleep 75          # the checkpoint is copied out of the APK and loaded on the emulator
  # tap "جرّب الصوت": the first clickable node whose text is the button
  adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
  adb pull /sdcard/ui.xml "$OUT/$tag-ui.xml" >/dev/null 2>&1
  XY=$(python3 ci/tap.py "$OUT/$tag-ui.xml" "جرّب الصوت" --clickable 2>/dev/null)
  if [ -n "$XY" ]; then echo "  tap $XY"; adb shell input tap $XY; else echo "  button not found"; fi
  sleep 60
  adb logcat -d -s PhononLog:I | grep -o '{.*}' > "$OUT/$tag.jsonl" 2>/dev/null
  echo "  log lines: $(wc -l < "$OUT/$tag.jsonl")"
done
