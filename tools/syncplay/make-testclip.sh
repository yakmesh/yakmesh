#!/usr/bin/env bash
# make-testclip.sh — generate yakmesh-sync-test.mp4, the mesh sync probe clip.
# Visual: timecode burned into every frame + a white flash each second.
# Audio: a 432 Hz pulse each second, phase-locked to the flash — if two nodes
# are truly synchronized the flashes and tones land as ONE, not a flam/echo.
set -euo pipefail
OUT="${1:-yakmesh-sync-test.mp4}"
ffmpeg -y -loglevel error \
  -f lavfi -i "testsrc2=size=640x360:rate=30:duration=24" \
  -f lavfi -i "sine=frequency=432:sample_rate=48000:duration=24" \
  -filter_complex "\
[0:v]drawtext=text='%{pts\:hms}':fontsize=52:fontcolor=white:box=1:boxcolor=black@0.6:x=(w-text_w)/2:y=h-90,\
drawtext=text='yakmesh sync test':fontsize=24:fontcolor=white:box=1:boxcolor=black@0.5:x=(w-text_w)/2:y=24,\
drawtext=text='frame %{n}':fontsize=20:fontcolor=gray:x=12:y=12,\
eq=brightness='if(lt(mod(t\,1)\,0.08)\,0.55\,0)':eval=frame[v];\
[1:a]volume='if(lt(mod(t\,1)\,0.15)\,1\,0)':eval=frame[a]" \
  -map "[v]" -map "[a]" -c:v libx264 -preset veryfast -crf 26 -pix_fmt yuv420p \
  -c:a aac -b:a 96k -movflags +faststart "$OUT"
echo "built $OUT ($(stat -c %s "$OUT") bytes)"
