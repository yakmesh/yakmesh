#!/usr/bin/env bash
# build-package.sh — produce a deployment zip whose contents EXACTLY match
# the oracle/manifest hashed set plus runtime assets.
#
# THE RULE that makes networks consistent: every file the manifest lists
# must be inside the zip, and no hashable (.js/.json/.ts) file may ship
# that the manifest does not list. The oracle live-scans the runtime dir
# at boot — any hashable extra or missing file forks the network
# fingerprint. `archive/` IS hashed (it is not in the oracle's exclude
# list) — do NOT exclude it from the package.
#
# Usage: scripts/build-package.sh [out.zip]
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)

# Stamp the release version into the docs BEFORE archiving — display
# slots (data-docver spans + version.js) update to package.json's version;
# historical/changelog mentions are untouched.
#
# Canonical docs source is ../website/docs — docs/ and website/docs/ here are
# mirrors synced by build:docs (mirrorDirectory PRUNES extras, so stamping an
# internal copy directly is both wrong and reversible). Order matters:
# stamp canonical → build:docs mirrors down + rebuilds the embedded bundle.
STAMPER="../website/docs/tools/stamp-version.mjs"
if [ -f "$STAMPER" ]; then
    node "$STAMPER"
    npm run --silent build:docs || echo "warn: build:docs failed — bundle stale" >&2
elif [ -f docs/tools/stamp-version.mjs ]; then
    # canonical tree absent (shallow checkout) — stamp the internal copy
    node docs/tools/stamp-version.mjs || \
        echo "warn: stamp-version failed" >&2
else
    echo "warn: no stamp-version.mjs — docs versions not stamped" >&2
fi
OUT="${1:-/tmp/yakmesh-package.zip}"
STAGE=$(mktemp -d /tmp/yakmesh-pkg.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT

echo "== staging committed tree"
git archive HEAD | tar -x -C "$STAGE"

echo "== adding ignored runtime files"
cp yakmesh.config.js "$STAGE/"
cp -r models "$STAGE/" 2>/dev/null || true
cp -r public/c2c "$STAGE/" 2>/dev/null || true
cp -r templates "$STAGE/" 2>/dev/null || true

# Docs are oracle-invisible runtime assets, not part of the committed
# hashed source surface. `git archive HEAD` cannot see the freshly stamped
# build:docs output, so replace the archived copies with the current mirror.
rm -rf "$STAGE/website/docs" "$STAGE/website/assets"
mkdir -p "$STAGE/website"
cp -r website/docs "$STAGE/website/docs"
cp -r website/assets "$STAGE/website/assets"

# Vendor pq-bridge binaries — packaged under vendor/pq-bridge/<platform-arch>
# so ONE zip serves every target and upgrades deliver bridge updates too.
# Drop sources, in order: vendor/pq-bridge/ in the working tree (gitignored
# content — binaries never enter git), then legacy root drops.
mkdir -p "$STAGE/vendor/pq-bridge"
STAGED_BIN=0
for f in vendor/pq-bridge/*; do
  [ -f "$f" ] || continue
  cp "$f" "$STAGE/vendor/pq-bridge/" && STAGED_BIN=1
done
# Legacy root drops → normalized vendor names (only when vendor/ didn't supply)
if [ ! -f "$STAGE/vendor/pq-bridge/yakos-pq-bridge-linux-x64" ]; then
  for f in yakos-pq-bridge yakos-pq-bridge-[0-9]*; do
    [ -f "$f" ] && head -c4 "$f" | grep -q ELF && \
      cp "$f" "$STAGE/vendor/pq-bridge/yakos-pq-bridge-linux-x64" && STAGED_BIN=1 && break
  done
fi
if [ ! -f "$STAGE/vendor/pq-bridge/yakos-pq-bridge-win-x64.exe" ]; then
  for f in yakos-pq-bridge.exe yakos-pq-bridge-[0-9]*.exe; do
    [ -f "$f" ] && cp "$f" "$STAGE/vendor/pq-bridge/yakos-pq-bridge-win-x64.exe" && STAGED_BIN=1 && break
  done
fi
chmod 755 "$STAGE/vendor/pq-bridge"/* 2>/dev/null || true

# yaktls — the uTLS chrome-parrot upstream dialer. Prebuilt like pq-bridge:
# target hosts may have no Go runtime (shared hosting measured), so the
# artifact must ride the package. Missing-binary-on-abl caused the
# 2026-12-08 cloudflare login-loop incident: the systemd unit was correct
# but the artifact had never been committed to any pipeline — fix at root.
mkdir -p "$STAGE/vendor/yaktls"
YAKTLS_STAGED=0
if [ -f native/yaktls/yaktls ]; then
  cp native/yaktls/yaktls "$STAGE/vendor/yaktls/yaktls-linux-x64" && YAKTLS_STAGED=1
elif command -v go >/dev/null 2>&1; then
  (cd native/yaktls && go build -o "$STAGE/vendor/yaktls/yaktls-linux-x64" .) && YAKTLS_STAGED=1
fi
chmod 755 "$STAGE/vendor/yaktls"/* 2>/dev/null || true
[ "$YAKTLS_STAGED" = 1 ] && echo "   yaktls binary staged" \
  || echo "warn: no yaktls binary — gate uTLS leg will be absent on install" >&2
[ "$STAGED_BIN" = 1 ] && echo "   pq-bridge binaries staged: $(ls "$STAGE/vendor/pq-bridge" | tr '\n' ' ')" \
  || echo "warn: no pq-bridge binaries — package relies on external/service bridge" >&2

# Vendor production dependencies — the package must install and upgrade
# OFFLINE (2026-12-07 tester feedback: npm install ETIMEDOUT during
# dependency synchronization in an offline environment). `npm ci` builds
# the exact lockfile tree: reproducible, version-locked, and hash-safe —
# node_modules is in the oracle's scan exclusions, so the network
# fingerprint is unaffected (dep integrity rides hashed package-lock.json).
# --omit=optional drops acceleration machinery (onnxruntime-node, 548MB):
# the runtime degrades to CPU heuristics by design when it is absent.
echo "== vendoring production dependencies (npm ci --omit=dev --omit=optional)"
if ! (cd "$STAGE" && npm ci --omit=dev --omit=optional --no-audit --no-fund --loglevel=error); then
  echo "FATAL: npm ci failed — cannot vendor deps (build machine needs network)" >&2
  exit 1
fi

# Normalize modes — stale FileGuardian/codebase-lock 555s on the working tree
# must not leak into deploy packages (they break later in-place updates).
find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f ! -perm -111 -exec chmod 644 {} +
find "$STAGE" -type f -perm -111 -exec chmod 755 {} +

echo "== generating manifest over the shipped tree"
node deploy-packages/generate-manifest.js --root "$STAGE" | tail -3

echo "== zipping (excludes are non-runtime/non-hashed dirs only)"
cd "$STAGE"
rm -f "$OUT"
zip -qr "$OUT" . \
  -x '.git*' 'CONFIDENTIAL/*' 'deploy-packages/*' \
     'docs/*' 'website/*' 'copilot-memories/*' 'data/*' 'downloads/*'
# The broad website/* exclusion keeps promotional pages out of the node
# package, but the docs runtime lives below it. serveDocsFile() reads these
# files from disk, so re-add exactly the documentation and asset subtrees.
zip -qr "$OUT" website/docs website/assets
# manifest.json is build metadata that must ride the package
zip -q "$OUT" data/manifest.json

echo "== verifying embedded documentation ships in the zip"
EXPECTED_DOCS=$(find website/docs -type f | wc -l)
EXPECTED_ASSETS=$(find website/assets -type f | wc -l)
ZIP_DOCS=$(unzip -Z1 "$OUT" | awk '/^website\/docs\// && $0 !~ /\/$/{c++} END{print c+0}')
ZIP_ASSETS=$(unzip -Z1 "$OUT" | awk '/^website\/assets\// && $0 !~ /\/$/{c++} END{print c+0}')
if [ "$EXPECTED_DOCS" -eq 0 ] || [ "$ZIP_DOCS" -ne "$EXPECTED_DOCS" ] || \
   [ "$EXPECTED_ASSETS" -eq 0 ] || [ "$ZIP_ASSETS" -ne "$EXPECTED_ASSETS" ]; then
  echo "FATAL: embedded docs packaging mismatch (docs zip=$ZIP_DOCS expected=$EXPECTED_DOCS; assets zip=$ZIP_ASSETS expected=$EXPECTED_ASSETS)" >&2
  exit 1
fi
echo "OK: embedded docs assets present (docs=$ZIP_DOCS, assets=$ZIP_ASSETS)"

echo "== verifying every manifest file ships in the zip"
node - "$STAGE" "$OUT" <<'EOF'
const fs = require('fs');
const { execSync } = require('child_process');
const [stage, zip] = process.argv.slice(2);
const manifest = JSON.parse(fs.readFileSync(`${stage}/data/manifest.json`, 'utf8'));
const shipped = new Set(
  execSync(`unzip -Z1 ${zip}`).toString().trim().split('\n')
);
const missing = manifest.files.filter(f => !shipped.has(f));
if (missing.length) {
  console.error(`PACKAGE INCONSISTENT: ${missing.length} manifest files missing from zip:`);
  missing.slice(0, 10).forEach(f => console.error('  -', f));
  process.exit(1);
}
console.log(`OK: all ${manifest.files.length} manifest files present in zip`);
EOF

node --input-type=module -e "import{createHash}from'crypto';import{readFileSync}from'fs';console.log('== package: '+createHash('sha3-256').update(readFileSync(process.argv[1])).digest('hex')+'  '+process.argv[1])" "$OUT"
