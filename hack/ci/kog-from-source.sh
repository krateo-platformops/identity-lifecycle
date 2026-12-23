#!/usr/bin/env bash
# Package the keycloak-config-kog chart from a checkout of its repository at an exact commit, inside CI.
# Usage: kog-from-source.sh <40-char sha> <checkout dir> <output dir>. Writes <output dir>/kog.tgz. Nothing published is used.
# The chart carries the placeholder CHART_VERSION, which the release of that repository replaces; here it becomes 0.0.0-src.<sha12>.
set -euo pipefail
sha=$1 dir=$2 out=$3
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::kog_ref must be a full 40-character lowercase commit SHA, got '$sha'"; exit 1; }
head=$(git -C "$dir" rev-parse HEAD)
[ "$head" = "$sha" ] || { echo "::error::checked out $head, not $sha"; exit 1; }
work=$(mktemp -d); cp -r "$dir/helm/keycloak-config-kog" "$work/chart"
sed -i "s/CHART_VERSION/0.0.0-src.${sha:0:12}/g" "$work/chart/Chart.yaml"
mkdir -p "$out"
helm package "$work/chart" -d "$work/pkg" > /dev/null
mv "$work"/pkg/*.tgz "$out/kog.tgz"
echo "packaged keycloak-config-kog from $sha"
