#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build and inspect a file. Never open a USB device or mount a volume.
set -euo pipefail
cd "$(dirname "$0")"
target=thumbv8m.main-none-eabihf
revision=50c6aac5b9b3b0af18f5a7d61725cc8e4d1f7acb
base="https://raw.githubusercontent.com/embassy-rs/embassy/$revision/cyw43-firmware"
command -v picotool >/dev/null || { echo "Install picotool and put it on PATH" >&2; exit 1; }
if command -v shasum >/dev/null; then
    hash=(shasum -a 256)
else
    hash=(sha256sum)
fi
(
    cd radio
    tmp=$(mktemp -d .download.XXXXXXXX)
    trap 'rm -f "$tmp"/*.bin; rmdir "$tmp"' EXIT
    for file in 43439A0.bin 43439A0_clm.bin nvram_rp2040.bin; do
        if [[ ! -f "$file" ]]; then
            curl --fail --location --proto '=https' --silent --show-error "$base/$file" -o "$tmp/$file"
            (cd "$tmp" && grep -F "  $file" ../SHA256SUMS | "${hash[@]}" -c -)
            mv "$tmp/$file" "$file"
        fi
    done
    "${hash[@]}" -c SHA256SUMS
)
cargo test --locked --lib
cargo build --locked --release --target "$target"
out="${CARGO_TARGET_DIR:-target}"
image="$out/chinwag-pico2w.uf2"
picotool uf2 convert "$out/$target/release/chinwag-pico2w" -t elf "$image" \
    --family rp2350-arm-s --platform rp2350 --abs-block
picotool info -a "$image"
rustc --edition=2024 check.rs -o "$out/check-uf2"
"$out/check-uf2" "$image"
"${hash[@]}" "$image"
