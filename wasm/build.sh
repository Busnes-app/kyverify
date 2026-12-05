#!/usr/bin/env bash
# Builds KyVerify's wasm crypto from the pinned sources in wasm/pins into wasm/out, then checks
# every output against wasm/SHA256SUMS. Any host (x64 or arm64) must produce the same bytes.
# Needs Go (it fetches GO_TOOLCHAIN), git, rustup and wasm-bindgen-cli WASM_BINDGEN on PATH.
# Usage: wasm/build.sh [--update]   (--update rewrites SHA256SUMS instead of checking it)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=/dev/null
. "$here/pins"
out=$here/out
work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
rm -rf "$out"
mkdir -p "$out"

export GOTOOLCHAIN=$GO_TOOLCHAIN GOFLAGS=-mod=readonly GOEXPERIMENT= CGO_ENABLED=0
gobuild() { # dir pkg out
  (cd "$1" && GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$3" "$2")
}
# fetch module version sum -> prints the module's directory, refusing any other hash.
fetch() {
  local json dir sum
  json=$(cd "$work" && GOFLAGS=-mod=mod go mod download -json "$1@$2")
  dir=$(printf '%s' "$json" | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p')
  sum=$(printf '%s' "$json" | sed -n 's/^\t"Sum": "\(.*\)",$/\1/p')
  [ "$sum" = "$3" ] || { echo "$1@$2: sum $sum, pinned $3" >&2; exit 1; }
  printf '%s' "$dir"
}
[ "$(go env GOVERSION)" = "$GO_TOOLCHAIN" ] || { echo "need $GO_TOOLCHAIN" >&2; exit 1; }

gobuild "$(fetch "$PQWASM_MODULE" "$PQWASM_VERSION" "$PQWASM_SUM")" ./cmd/pqwasm "$out/pqwasm.wasm"
gobuild "$(fetch "$PGPWASM_MODULE" "$PGPWASM_VERSION" "$PGPWASM_SUM")" ./cmd/pgpwasm "$out/kypost-pgp.wasm"
gobuild "$here/kyvcrypto" . "$out/kyvcrypto.wasm"
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$out/wasm_exec.js"

# vodozemac: KyMessages' crate at the pinned commit, built the way its web/crypto/build.sh does.
src=$work/kymessages
git init -q "$src"
git -C "$src" fetch -q --depth 1 "$VODOZEMAC_REPO" "$VODOZEMAC_COMMIT"
git -C "$src" -c advice.detachedHead=false checkout -q FETCH_HEAD
[ "$(git -C "$src" rev-parse HEAD)" = "$VODOZEMAC_COMMIT" ] || { echo "vodozemac: wrong commit" >&2; exit 1; }
crate=$src/web/crypto
grep -qx "channel = \"$RUST_TOOLCHAIN\"" "$crate/rust-toolchain.toml" || { echo "vodozemac: toolchain is not $RUST_TOOLCHAIN" >&2; exit 1; }
[ "$(wasm-bindgen --version)" = "wasm-bindgen $WASM_BINDGEN" ] || { echo "need wasm-bindgen-cli $WASM_BINDGEN" >&2; exit 1; }
if [ "$(uname -m)" = x86_64 ] && [ -z "${KYV_RUST_IN_DOCKER-}" ]; then
  (
    cd "$crate"
    rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --target wasm32-unknown-unknown >/dev/null
    cargo_home=${CARGO_HOME:-$HOME/.cargo}
    sysroot=$(rustc --print sysroot)
    export RUSTFLAGS="--remap-path-prefix=$PWD=/kycrypto --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rust"
    cargo build -q --release --locked --target wasm32-unknown-unknown
  )
else
  # The same build with the pinned image's x86_64 rustc (emulated on arm64). Every download
  # happens natively first (qemu-user crashes in rustup): the wasm32 std, which is the same
  # for every host, and the crates, into a throwaway CARGO_HOME. The container runs offline.
  (cd "$crate" && rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --target wasm32-unknown-unknown >/dev/null)
  cp -r "$(cd "$crate" && rustc --print sysroot)/lib/rustlib/wasm32-unknown-unknown" "$work/wasm32-std"
  (cd "$crate" && CARGO_HOME=$work/cargo cargo fetch -q --locked)
  docker run --rm --platform linux/amd64 -v "$crate:/kycrypto:z" -v "$work/cargo/registry:/usr/local/cargo/registry:z" \
    -v "$work/wasm32-std:/wasm32-std:ro,z" -w /kycrypto "$RUST_IMAGE" sh -ec '
    t=/usr/local/rustup/toolchains/'"$RUST_TOOLCHAIN"'-x86_64-unknown-linux-gnu
    ln -s /wasm32-std "$t/lib/rustlib/wasm32-unknown-unknown"
    export PATH=$t/bin:$PATH RUSTC=$t/bin/rustc
    export RUSTFLAGS="--remap-path-prefix=/kycrypto=/kycrypto --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$t=/rust"
    trap "chown -R '"$(id -u):$(id -g)"' target /usr/local/cargo/registry" EXIT
    "$t/bin/cargo" build -q --release --locked --offline --target wasm32-unknown-unknown'
fi
# Cargo hashes symbol names into the name section; the producers section names tool versions.
wasm-bindgen --target web --out-dir "$out" --out-name kycrypto --remove-name-section --remove-producers-section \
  "$crate/target/wasm32-unknown-unknown/release/kymessages_crypto.wasm"
rm -f "$out"/*.d.ts "$out/.gitignore"
# The glue must be the one KyMessages reviewed and tracks.
cmp "$out/kycrypto.js" "$src/web/src/crypto/pkg/kycrypto.js"

chmod 0644 "$out"/*
cd "$out"
if [ "${1-}" = --update ]; then
  sha256sum -- * > "$here/SHA256SUMS"
else
  sha256sum --quiet -c "$here/SHA256SUMS"
  [ "$(ls | wc -l)" = "$(wc -l < "$here/SHA256SUMS")" ] || { echo "unexpected file in wasm/out" >&2; exit 1; }
fi
sha256sum -- *
