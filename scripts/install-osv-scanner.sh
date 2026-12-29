#!/usr/bin/env bash
# Puts the pinned osv-scanner on PATH of a GitHub runner (linux x64). The checksum is the one in
# osv-scanner_SHA256SUMS of the release; change both lines together.
set -euo pipefail
version=2.7.1
sha256=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8

bin="$RUNNER_TEMP/osv-scanner-bin"
mkdir -p "$bin"
curl -fsSL --retry 3 -o "$bin/osv-scanner" \
  "https://github.com/google/osv-scanner/releases/download/v$version/osv-scanner_linux_amd64"
echo "$sha256  $bin/osv-scanner" | sha256sum --check --strict
chmod +x "$bin/osv-scanner"
echo "$bin" >> "$GITHUB_PATH"
