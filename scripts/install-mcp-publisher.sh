#!/usr/bin/env bash
set -euo pipefail

version=v1.8.21
archive=mcp-publisher_linux_amd64.tar.gz
base_url="https://github.com/modelcontextprotocol/registry/releases/download/$version"
mkdir -p "$1"
cd "$1"
for file in "$archive" "$archive.sigstore.json"; do
  curl --fail --location --silent --show-error --retry 3 --max-time 90 --output "$file" "$base_url/$file"
done
cosign verify-blob \
  --bundle "$archive.sigstore.json" \
  --certificate-identity "https://github.com/modelcontextprotocol/registry/.github/workflows/release.yml@refs/tags/$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$archive"
tar -xzf "$archive" mcp-publisher
