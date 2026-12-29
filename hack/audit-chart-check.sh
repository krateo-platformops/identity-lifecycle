#!/usr/bin/env bash
# The chart's side of the audit trail (AUDIT-4):
#   - the controller container gets POD_NAMESPACE and POD_SERVICE_ACCOUNT from the pod's own
#     fields (downward API), from which every audit record names its actor;
#   - the controller ClusterRole may get Namespaces (the records' preview key) and nothing more;
#   - extraEnv may not set POD_NAMESPACE / POD_SERVICE_ACCOUNT (the audit actor), other names render.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R "$root/helm/identity-lifecycle" "$tmp/chart"
sed -i.bak 's/CHART_VERSION/0.0.0/g' "$tmp/chart/Chart.yaml" "$tmp/chart/values.yaml"
out=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml")

fail=0
for pair in POD_NAMESPACE=metadata.namespace POD_SERVICE_ACCOUNT=spec.serviceAccountName; do
  name=${pair%%=*} path=${pair#*=}
  if ! grep -A3 -- "- name: ${name}\$" <<<"$out" | grep -q "fieldPath: ${path}\$"; then
    echo "::error::the controller container has no ${name} from fieldRef ${path}"
    fail=1
  fi
done

rules=$(grep -B1 -A1 'resources: \["namespaces"\]' <<<"$out" || true)
if [ "$(grep -c 'resources: \["namespaces"\]' <<<"$rules")" != 1 ] || ! grep -q 'verbs: \["get"\]$' <<<"$rules"; then
  echo "::error::want exactly one rule on namespaces, verbs [get]; got:"
  echo "$rules"
  fail=1
fi
# The audit actor cannot be forged from values: extraEnv may not set the downward-API variables
# (Kubernetes takes the last duplicate env name, so an entry there would win).
for name in POD_NAMESPACE POD_SERVICE_ACCOUNT; do
  if out=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" --set-json "extraEnv=[{\"name\":\"$name\",\"value\":\"forged\"}]" 2>&1); then
    echo "::error::extraEnv ${name} rendered: the audit actor is forgeable from values"; fail=1
  elif ! grep -q "extraEnv may not set ${name}" <<<"$out"; then
    echo "::error::extraEnv ${name} refused, but not by the actor guard: $out"; fail=1
  fi
done
# Control: any other name still renders.
if ! helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" --set-json 'extraEnv=[{"name":"POD_NAME_OTHER","value":"x"}]' | grep -qF -- '- {"name":"POD_NAME_OTHER"'; then
  echo "::error::an unrelated extraEnv entry did not render"; fail=1
fi
[ "$fail" = 0 ] && echo "ok: audit actor env, actor not forgeable from extraEnv, namespaces get"
exit "$fail"
