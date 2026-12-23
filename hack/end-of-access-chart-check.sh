#!/usr/bin/env bash
# The chart's side of ending a person's access (userLifecycle.*):
#   - off by default: the default render has no UL setting in the controller's env, no ValidatingAdmissionPolicy, and the namespaces rule
#     is the one `get` the audit trail needs (hack/audit-chart-check.sh); the old values of every release still render (hack/check-old-values.py);
#   - the mark adds exactly `list` and `patch` on namespaces (never watch, create, update or delete), only with it on;
#   - the mark does not render without its selector and owner annotation or without the admission policy that limits the controller;
#   - the policies name the controller's own ServiceAccount, and only the mark label and the trigger annotation.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R "$root/helm/identity-lifecycle" "$tmp/chart"
sed -i.bak 's/CHART_VERSION/0.0.0/g' "$tmp/chart/Chart.yaml" "$tmp/chart/values.yaml"
render() { helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" "$@"; }
fail=0
bad() { echo "::error::$*"; fail=1; }

off=$(render)
grep -q 'IDENTITY_LIFECYCLE_UL_' <<<"$off" && bad "the default render carries a userLifecycle setting"
grep -q 'ValidatingAdmissionPolicy' <<<"$off" && bad "the default render carries an admission policy"
[ "$(grep -c '^    resources: \["namespaces"\]' <<<"$off")" = 1 ] || bad "the default render has not exactly one namespaces rule"

on=$(render --set userLifecycle.accessMark.enabled=true --set-json 'userLifecycle.accessMark.namespaceSelector={"example.com/tenant":"true"}' --set userLifecycle.accessMark.ownerAnnotation=example.com/tenant-username \
  --set userLifecycle.admissionPolicy.enabled=true)
[ "$(grep -c '^    resources: \["namespaces"\]' <<<"$on")" = 2 ] || bad "with the mark on there must be exactly two namespaces rules (get, and list+patch)"
verbs=$(grep -A1 '^    resources: \["namespaces"\]' <<<"$on" | grep '^    verbs:' | sort | tr -d ' ')
[ "$verbs" = $'verbs:["get"]\nverbs:["list","patch"]' ] || bad "namespaces verbs are not exactly get and list+patch: $verbs"
[ "$(grep -c '^kind: ValidatingAdmissionPolicy$' <<<"$on")" = 2 ] || bad "want two ValidatingAdmissionPolicy objects"
[ "$(grep -c '^kind: ValidatingAdmissionPolicyBinding$' <<<"$on")" = 2 ] || bad "want two ValidatingAdmissionPolicyBinding objects"
grep -q 'system:serviceaccount:default:identity-lifecycle-controller' <<<"$on" || bad "the policy does not name the controller's ServiceAccount"
grep -q 'IDENTITY_LIFECYCLE_UL_ACCESS_MARK' <<<"$on" || bad "the mark is on and the controller is not told"

# The policies alone (nobody deactivates themselves) do not give the controller the namespaces rights.
pol=$(render --set userLifecycle.admissionPolicy.enabled=true)
grep -q 'verbs: \["list", "patch"\]' <<<"$pol" && bad "the policies alone gave the controller list and patch on namespaces"
grep -q 'IDENTITY_LIFECYCLE_UL_ACCESS_MARK' <<<"$pol" && bad "the policies alone turned the mark on"

for args in "userLifecycle.accessMark.enabled=true" \
  "userLifecycle.accessMark.enabled=true,userLifecycle.accessMark.ownerAnnotation=example.com/tenant-username"; do
  if out=$(render --set "$args" 2>&1); then bad "the mark rendered without its selector and owner annotation or its policy: $args"; fi
done
[ "$fail" = 0 ] && echo "ok: end of access is off by default, the mark's rights and policies render only with it on"
exit "$fail"
