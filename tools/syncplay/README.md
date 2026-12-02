# syncplay — the mesh you can see and hear

Protocols prove a tunnel exists. **This proves it works.** Two meshed nodes
start the same video frame-locked — if the mesh is real, the flashes and the
432 Hz pulses land as one event across both screens, not an echo or a flam.

## The clip

`yakmesh-sync-test.mp4` — 24 s, 640×360: per-frame timecode burned in, a white
flash every second, a 432 Hz tone pulse phase-locked to each flash. Rebuild
with `./make-testclip.sh` (needs ffmpeg).

## The test — two meshed nodes, one minute

1. Both nodes: yakmesh node running, mesh tunnel up (VIP `10.199.x.x`).
2. Copy this directory to both machines (it ships in the release package).
3. **Node B** (the listener):
   ```
   node tools/syncplay/syncplay.mjs listen
   ```
4. **Node A** (the controller), aimed at B's mesh VIP:
   ```
   node tools/syncplay/syncplay.mjs start 10.199.x.x
   ```
5. Both machines count down four seconds, then play — together.

## What you're looking for

- **In sync**: one sound, one flash. Clap-sharp. Drift below perception.
- **Out of sync**: the flash/echo is unmistakable — you'll hear the flam and
  can measure it with the burned-in timecode (pause both, subtract).

The console reports the mesh round-trip and the measured clock offset before
the start — on a healthy LAN-mesh expect rtt of a few ms and sync within
~50 ms, far below the ~100 ms humans need to notice.

Requires `mpv` or `ffplay` on both machines. Custom clip: pass the path as
the last argument on both sides. The startup bias (350 ms) covers player
launch latency; tune in the source if your machines are unusually slow.
