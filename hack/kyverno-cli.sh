#!/usr/bin/env bash
# Install the Kyverno CLI at a pinned version, verified against a pinned checksum, and print the path of the binary.
# It is the real Kyverno engine: the group-management admission policies are run through it in CI
# (KYVERNO_CLI=$(hack/kyverno-cli.sh) go test ./internal/chartpolicy). Works on Linux and macOS, x86_64 and arm64; the
# only tools are curl or wget, tar and a sha256 tool. Set KYVERNO_CLI_DIR to keep the download between runs.
set -euo pipefail

version=1.19.2
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  asset=linux_x86_64;  sha=357eaf1df8bc24ddd5a73979fadeaae6a032e8710f11af264229756e4956bf4a ;;
  Linux-aarch64|Linux-arm64) asset=linux_arm64; sha=250f2a02f143d5c6425e686b13c130d3a3ba7372dba6a7210d599d1b0dd12e92 ;;
  Darwin-arm64)  asset=darwin_arm64;  sha=7915c03c613c22363a100adb3da8d06f2e2626d9d21a98b97f921795ffdc536f ;;
  Darwin-x86_64) asset=darwin_x86_64; sha=b645654ab8e65bd4aa64de9228e274b388bab19b3404a4e9af70174b3d5ad230 ;;
  *) echo "kyverno-cli.sh: no pinned Kyverno CLI for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

dir=${KYVERNO_CLI_DIR:-${TMPDIR:-/tmp}/kyverno-cli-$version-$asset}
bin=$dir/kyverno
if [ -x "$bin" ] && [ "$("$bin" version 2>/dev/null | sed -n 's/^Version: //p')" = "$version" ]; then
  echo "$bin"; exit 0
fi

mkdir -p "$dir"
tgz=$dir/kyverno-cli.tar.gz
url=https://github.com/kyverno/kyverno/releases/download/v$version/kyverno-cli_v${version}_$asset.tar.gz
if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$tgz" "$url"; else wget -q -O "$tgz" "$url"; fi
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tgz" | cut -d' ' -f1); else got=$(shasum -a 256 "$tgz" | cut -d' ' -f1); fi
if [ "$got" != "$sha" ]; then
  echo "kyverno-cli.sh: checksum mismatch for $url: got $got, want $sha" >&2
  rm -f "$tgz"; exit 1
fi
tar -xzf "$tgz" -C "$dir" kyverno
rm -f "$tgz"
echo "$bin"
