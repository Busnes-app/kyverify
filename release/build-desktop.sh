#!/usr/bin/env bash
# Run from a reviewed checkout. No local paths or VCS metadata in the binary.
set -euo pipefail
cd "$(dirname "$0")"
title=$(python3 -I -c 'import json; print(json.load(open("../vendor/ky-ui/brand-build.json"))["products"]["kyverify"]["title"])')
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false \
  -ldflags="-X 'main.desktopTitle=$title'" -o kyverify-release .
sha256sum kyverify-release
