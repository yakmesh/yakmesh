#!/usr/bin/env bash
# push-release.sh — build + publish release artifacts to dl.yakmesh.dev
#
# Produces the two canonical artifacts for a tagged version and uploads them:
#   yakmesh-<v>-dist.tar.gz  155-file deploy set + manifest (what nodes run)
#   yakmesh-<v>.tgz          npm-format pack (what `npm install` fetches)
# Plus SHA256SUMS, a `latest/` symlink, and a regenerated releases index.
#
# Usage: tools/push-release.sh [version]   (default: package.json version)
# Env:   DL_HOST=ssh-alias (default "yakmesh"), DRY_RUN=1 to skip upload.
#
# Runs from the repo/dist tree — no git dependency (stage-dist.mjs only).
set -euo pipefail
cd "$(dirname "$0")/.."

VER="${1:-$(node -p "require('./package.json').version")}"
VER="${VER#v}"
DL_HOST="${DL_HOST:-yakmesh}"
DL_ROOT="domains/yakmesh.dev/public_html/dl"   # dl.yakmesh.dev real docroot
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> staging v$VER"
node scripts/stage-dist.mjs "$WORK/stage" | tail -1
( cd "$WORK/stage" && tar czf "$WORK/yakmesh-$VER-dist.tar.gz" . )
npm pack --pack-destination "$WORK" >/dev/null
( cd "$WORK" && sha256sum "yakmesh-$VER-dist.tar.gz" "yakmesh-$VER.tgz" > "yakmesh-$VER.SHA256SUMS" )
cat "$WORK/yakmesh-$VER.SHA256SUMS"

if [ "${DRY_RUN:-}" = "1" ]; then echo "DRY_RUN — artifacts in $WORK (kept)"; trap - EXIT; ls -la "$WORK"; exit 0; fi

echo "==> uploading to $DL_HOST:$DL_ROOT/releases/yakmesh/v$VER"
ssh -o BatchMode=yes "$DL_HOST" "mkdir -p '$DL_ROOT/releases/yakmesh/v$VER'"
scp -o BatchMode=yes "$WORK/yakmesh-$VER-dist.tar.gz" "$WORK/yakmesh-$VER.tgz" "$WORK/yakmesh-$VER.SHA256SUMS" \
  "$DL_HOST:$DL_ROOT/releases/yakmesh/v$VER/"
ssh -o BatchMode=yes "$DL_HOST" "cd '$DL_ROOT/releases/yakmesh' && ln -sfn 'v$VER' latest"

echo "==> regenerating index"
ssh -o BatchMode=yes "$DL_HOST" 'cd '"$DL_ROOT"'/releases/yakmesh && {
  echo "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>yakmesh releases — dl.yakmesh.dev</title>"
  echo "<style>body{font-family:system-ui,monospace;max-width:720px;margin:48px auto;padding:0 20px;background:#0a0f0a;color:#d4e4d4;line-height:1.6}h1{color:#22c55e;font-weight:600}a{color:#4ade80}td,th{padding:8px 10px;border-bottom:1px solid #1e3a1e;text-align:left;font-size:.92em}table{width:100%;border-collapse:collapse}.dim{color:#7a947a;font-size:.85em}</style></head><body><h1>yakmesh releases</h1><table>"
  for d in $(ls -d v* | sort -rV); do
    v="${d#v}"
    [ "$d" = "$(readlink latest)" ] && lt=" <span class=\"dim\">(latest)</span>" || lt=""
    echo "<tr><td><b>$d</b>$lt</td>"
    for f in "$d"/*.tar.gz "$d"/*.tgz; do [ -f "$f" ] && echo "<td><a href=\"$f\">$(basename "$f")</a></td>"; done
    [ -f "$d"/*SHA256SUMS ] && echo "<td><a href=\"$d/$(basename $d/*.SHA256SUMS)\">SHA256</a></td>"
    echo "</tr>"
  done
  echo "</table><p class=\"dim\">dist.tar.gz = deploy set + manifest. .tgz = npm pack. latest/ = stable URLs.</p></body></html>"
} > index.html' && echo "==> done: https://dl.yakmesh.dev/releases/yakmesh/"
