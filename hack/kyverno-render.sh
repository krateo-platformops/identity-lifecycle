#!/usr/bin/env bash
# Render the group-management policies of the chart with the test values, into a directory (one file per kind), for
# the Kyverno CLI. Usage: hack/kyverno-render.sh <outdir> [values-file]
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
vals=${2:-}
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R "$root/helm/identity-lifecycle" "$tmp/chart"
sed -i.bak 's/CHART_VERSION/0.0.0/g' "$tmp/chart/Chart.yaml" "$tmp/chart/values.yaml"
if [ -z "$vals" ]; then
  vals=$tmp/values.yaml
  sed -n '/^const gmValues = `/,/^`$/p' "$root/internal/chartpolicy/groupmgmt_test.go" | sed '1d;$d' > "$vals"
fi
helm template il "$tmp/chart" --namespace krateo-system -f "$vals" -s templates/groupmanagement.yaml > "$tmp/all.yaml"
python3 - "$tmp/all.yaml" "$out" <<'PY'
import sys, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if d:
        open(f"{sys.argv[2]}/{d['kind']}.yaml", "w").write(yaml.safe_dump(d))
PY
