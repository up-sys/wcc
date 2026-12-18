#!/usr/bin/env bash
set -euo pipefail

target="${1:?Missing target runtime}"
tag="${2:?Missing version tag}"
version_pattern='^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$tag" =~ $version_pattern ]]; then
    echo "Expected a version tag such as v1.2.3 or v1.2.3-rc.1." >&2
    exit 1
fi

release_name="wcc-$tag-$target"
case "$target" in
    linux-x64) rust_target=x86_64-unknown-linux-gnu ;;
    linux-arm64) rust_target=aarch64-unknown-linux-gnu ;;
    win-x64) rust_target=x86_64-pc-windows-msvc ;;
    win-arm64) rust_target=aarch64-pc-windows-msvc ;;
    osx-x64) rust_target=x86_64-apple-darwin ;;
    osx-arm64) rust_target=aarch64-apple-darwin ;;
    *) echo "Unsupported runtime: $target" >&2; exit 1 ;;
esac

cargo_target_dir="${CARGO_TARGET_DIR:-target}"
WCC_RELEASE_VERSION="${tag#v}" cargo build --locked --release --target "$rust_target" --target-dir "$cargo_target_dir"
mkdir -p "$release_name"

if [[ "$target" == win-* ]]; then
    cp "$cargo_target_dir/$rust_target/release/wcc.exe" "$release_name/"
    "./$release_name/wcc.exe" --help
    OUTPUT_DIRECTORY="$release_name" pwsh -NoProfile -Command \
        '$ErrorActionPreference = "Stop"; Compress-Archive -Path (Join-Path $env:OUTPUT_DIRECTORY "*") -DestinationPath "$env:OUTPUT_DIRECTORY.zip" -Force'
else
    cp "$cargo_target_dir/$rust_target/release/wcc" "$release_name/"
    "./$release_name/wcc" --help
    tar -czf "$release_name.tar.gz" "$release_name"
fi
