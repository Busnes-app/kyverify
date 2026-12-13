#!/usr/bin/env bash
# Run from a reviewed checkout. No local paths or VCS metadata in the binary.
set -euo pipefail
cd "$(dirname "$0")"
export GOTOOLCHAIN=go1.27.4 GOEXPERIMENT=nodwarf5,runtimesecret GOAMD64=v1
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOENV=off GOFLAGS='' GOWORK=off
expected=$(printf '%s\n' "$GOTOOLCHAIN" "$GOEXPERIMENT" "$GOAMD64" "$GOOS" "$GOARCH" "$CGO_ENABLED")
if [[ $(go env GOVERSION GOEXPERIMENT GOAMD64 GOOS GOARCH CGO_ENABLED) != "$expected" ]]; then
  echo 'Unexpected signer toolchain or target' >&2
  exit 1
fi
title=$(python3 -I -c 'import json; print(json.load(open("../vendor/ky-ui/brand-build.json"))["products"]["kyverify"]["title"])')
go build -mod=readonly -trimpath -buildvcs=false \
  -ldflags="-X 'main.desktopTitle=$title'" -o kyverify-release .
sha256sum kyverify-release
