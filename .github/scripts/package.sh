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
dotnet publish WebsiteCertificateChecker/WebsiteCertificateChecker.csproj \
    --runtime "$target" --self-contained true -c Release -o "$release_name" \
    -p:Version="${tag#v}" -p:PublishAot=true -p:OptimizationPreference=Size \
    -p:DebugType=none -p:StripSymbols=true -p:CopyOutputSymbolsToPublishDirectory=false
cp LICENSE "$release_name/"

if [[ "$target" == win-* ]]; then
    "./$release_name/wcc.exe" --help
    OUTPUT_DIRECTORY="$release_name" pwsh -NoProfile -Command \
        '$ErrorActionPreference = "Stop"; Compress-Archive -Path (Join-Path $env:OUTPUT_DIRECTORY "*") -DestinationPath "$env:OUTPUT_DIRECTORY.zip" -Force'
else
    "./$release_name/wcc" --help
    tar -czf "$release_name.tar.gz" "$release_name"
fi
