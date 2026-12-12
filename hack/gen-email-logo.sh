#!/usr/bin/env bash
# Regenerates the confirmation email's logo (a PNG: many mail clients block SVG).
# Source: the white Krateo wordmark in krateo-platformops/frontend, pinned by commit and
# blob sha. Rendered at 2x the 24px height it is shown at (48px), transparent background.
# Needs curl, git, and rsvg-convert (librsvg); the committed PNG was made with librsvg 2.62.1.
set -euo pipefail
FRONTEND_COMMIT=d1ea916924627e364faeb1b5f359682de235cff9
SVG_BLOB_SHA=f640841c68ebf38df8b1f1dfb3839b17b4d5c25b
OUT="$(cd "$(dirname "$0")/.." && pwd)/internal/controllers/accessrequest/emailassets/logo.png"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
curl -fsSL "https://raw.githubusercontent.com/krateo-platformops/frontend/${FRONTEND_COMMIT}/ui/src/assets/images/logo_big.svg" -o "$tmp/logo_big.svg"
got="$(git hash-object "$tmp/logo_big.svg")"
[ "$got" = "$SVG_BLOB_SHA" ] || { echo "logo_big.svg blob sha is $got, want $SVG_BLOB_SHA" >&2; exit 1; }
rsvg-convert --height 48 --format png "$tmp/logo_big.svg" -o "$OUT"
ls -l "$OUT"
