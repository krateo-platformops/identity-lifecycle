#!/usr/bin/env bash
# The chart's side of the AccessRequest feature:
#   - off by default: the default render has no AccessRequest object at all;
#   - the intake's ServiceAccount may only create accessrequests in their one namespace
#     (one Role, one rule, verbs [create]; no ClusterRole, no other binding);
#   - the controller's rights on accessrequests are namespaced, and its Secret reads are get only;
#   - the intake pods never match the controller Deployment's selector;
#   - an enabled controller without its Keycloak settings fails the render;
#   - the decided-by policies always render with the feature (no value turns them off), as Kyverno CEL policies of their own
#     (policies.kyverno.io/v1 NamespacedMutatingPolicy + NamespacedValidatingPolicy) in the
#     requests' namespace, never a kyverno.io ClusterPolicy, with read-only RBAC for Kyverno.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R "$root/helm/identity-lifecycle" "$tmp/chart"
sed -i.bak 's/CHART_VERSION/0.0.0/g' "$tmp/chart/Chart.yaml" "$tmp/chart/values.yaml"
cat > "$tmp/on.yaml" <<'VALUES'
accessRequest:
  enabled: true
  keycloak: {url: "https://kc.example.com", realm: krateo, clientId: il, clientSecretRef: {namespace: keycloak, name: kc, key: secret}}
  hubspot: {enabled: true, portalId: "1", formGuid: g, processingConsentText: x, tokenSecretRef: {namespace: hubspot, name: hs-token, key: token}}
  intake:
    enabled: true
    publicBaseUrl: https://cmp.example.com
    trustedProxies: [10.0.0.0/8]
    hubspotWebhook: {enabled: true, secretName: hs, secretKey: k}
VALUES
fail=0
err() { echo "::error::$*"; fail=1; }

default=$(helm template t "$tmp/chart")
for k in accessrequests ClusterPolicy MutatingPolicy ValidatingPolicy ResourceQuota 'name: identity-lifecycle-intake' IDENTITY_LIFECYCLE_AR_; do
  grep -q -- "$k" <<<"$default" && err "the default render has '$k': the feature must be off by default"
done

out=$(helm template t "$tmp/chart" -f "$tmp/on.yaml")
docs="$tmp/docs"; mkdir -p "$docs"
# One file per document, to inspect objects one by one.
awk -v d="$docs" '/^---/{n++; next} {print > (d "/" n ".yaml")}' <<<"$out"
by() { grep -l -- "$1" "$docs"/*.yaml | xargs grep -l -- "$2" || true; }

# The intake's Role: exactly accessrequests/create in the requests' namespace.
role=$(by '^kind: Role$' 'name: identity-lifecycle-intake$')
[ "$(wc -l <<<"$role" | tr -d ' ')" = 1 ] || err "want one intake Role, got: $role"
grep -q '^  namespace: krateo-access-requests$' "$role" || err "the intake Role is not in the requests' namespace"
[ "$(grep -c 'verbs:' "$role")" = 1 ] || err "the intake Role has more than one rule"
grep -q 'verbs: \["create"\]$' "$role" || err "the intake Role's verbs are not [create]"
grep -q 'resources: \["accessrequests"\]$' "$role" || err "the intake Role is not on accessrequests"
# The intake's ServiceAccount is bound once, to that Role.
n=$(grep -l 'name: identity-lifecycle-intake$' "$docs"/*.yaml | xargs grep -l -E '^kind: (RoleBinding|ClusterRoleBinding)$' | wc -l | tr -d ' ')
[ "$n" = 1 ] || err "the intake ServiceAccount is bound $n times, want 1"
by '^kind: ClusterRoleBinding$' 'identity-lifecycle-intake' | grep -q . && err "the intake has a ClusterRoleBinding"

# The controller: accessrequests only through the namespaced Role; Secrets get-only.
grep -q accessrequests "$(by '^kind: ClusterRole$' 'identity-lifecycle-controller')" && err "the ClusterRole grants accessrequests"
for f in $(grep -l '"secrets"' "$docs"/*.yaml); do
  grep -A2 '"secrets"' "$f" | grep 'verbs:' | grep -qv 'verbs: \["get"\]$' && err "a Secret rule is not get-only: $f"
done
named=$(by '^kind: Role$' 'resourceNames:')
grep -q '"kc"' <<<"$(cat $named)" || err "no by-name Role for the Keycloak client Secret"
grep -q '"hs-token"' <<<"$(cat $named)" || err "no by-name Role for the HubSpot token Secret"

# Selectors: the controller's selector never matches an intake pod.
ctrl=$(by '^kind: Deployment$' 'name: identity-lifecycle-controller$')
intake=$(by '^kind: Deployment$' 'name: identity-lifecycle-intake$')
grep -A3 'matchLabels:' "$intake" | grep -q 'app.kubernetes.io/name: identity-lifecycle-intake$' || err "the intake selector is not its own"
grep -A10 'template:' "$intake" | grep -q 'app.kubernetes.io/name: identity-lifecycle$' && err "intake pods carry the controller's name label"
grep -q 'args: \["intake"\]' "$intake" || err "the intake does not run the intake subcommand"
grep -q 'secretName: "hs"' "$intake" || err "the webhook secret is not mounted"
grep -q 'IDENTITY_LIFECYCLE_AR_ENABLED' "$ctrl" || err "the controller is not configured"

# The decided-by policy, on request only: Kyverno CEL policies in the requests' namespace.
grep -q '^apiVersion: kyverno.io/' <<<"$out" && err "a kyverno.io/v1 policy renders (deprecated on Kyverno 1.19: use policies.kyverno.io/v1)"
grep -q '^kind: ClusterPolicy$' <<<"$out" && err "a ClusterPolicy renders"
grep -q 'validationFailureAction' <<<"$out" && err "validationFailureAction renders"
mpol=$(by '^kind: NamespacedMutatingPolicy$' 'access-request-decided-by')
vpol=$(by '^kind: NamespacedValidatingPolicy$' 'access-request-decided-by')
for f in "$mpol" "$vpol"; do
  [ -n "$f" ] || { err "a decided-by CEL policy is missing"; continue; }
  grep -q '^apiVersion: policies.kyverno.io/v1$' "$f" || err "$f: not policies.kyverno.io/v1"
  grep -q '^  namespace: krateo-access-requests$' "$f" || err "$f: not in the requests' namespace"
  grep -q 'failurePolicy: Fail' "$f" || err "$f: fails open"
done
if [ -n "$mpol" ]; then
  grep -q '"access.krateo.io/decided-by": request.userInfo.username' "$mpol" || err "the stamp is not the requesting user"
  grep -q '"access.krateo.io/decided-value": string(object.spec.decision)' "$mpol" || err "the stamp does not bind the decision it attributes"
  grep -q 'operations: \["UPDATE"\]' "$mpol" || err "the mutation is not on UPDATE only"
fi
if [ -n "$vpol" ]; then
  grep -q 'validationActions: \[Deny\]' "$vpol" || err "the validation does not deny"
  grep -q 'operations: \["CREATE", "UPDATE"\]' "$vpol" || err "the validation is not on CREATE and UPDATE"
  [ "$(grep -c 'decided-value' "$vpol")" -ge 3 ] || err "decided-value is not guarded"
  grep -q 'expression: "\[\\"platform-admins\\"\]"' "$vpol" || err "the decider groups default is not [platform-admins]"
  grep -q "startsWith('system:serviceaccount:')" "$vpol" || err "a ServiceAccount is not refused as a decider"
  grep -q 'variables.isDecider' "$vpol" || err "the decision change is not limited to deciders"
fi
kr=$(by '^kind: ClusterRole$' 'rbac.kyverno.io/aggregate-to-admission-controller: "true"')
[ -n "$kr" ] || err "Kyverno's admission controller is not granted accessrequests"
[ -n "$kr" ] && { grep -q 'verbs: \["get", "list", "watch"\]' "$kr" || err "Kyverno's grant is not read-only"; }
grep -q 'tenant-namespace-on-login' <<<"$out" && err "the chart renders another policy"
# The policies are not optional: there is no value that turns them off.
if o=$(helm template t "$tmp/chart" -f "$tmp/on.yaml" --set accessRequest.decidedByPolicy.enabled=false 2>&1); then
  err "accessRequest.decidedByPolicy was accepted: the decided-by policies must not be switchable off"
elif ! grep -qF "'decidedByPolicy'" <<<"$o"; then
  err "refused, but not for decidedByPolicy: $o"
fi

# The intake needs the gateway's CIDRs: without them the render fails.
if o=$(helm template t "$tmp/chart" -f "$tmp/on.yaml" --set-json 'accessRequest.intake.trustedProxies=[]' 2>&1); then
  err "the intake rendered without trustedProxies"
elif ! grep -q 'trustedProxies is required with the intake' <<<"$o"; then
  err "refused, but not for trustedProxies: $o"
fi
# The intake's counters are on a Service of their own; the public Service carries only http.
ms=$(by '^kind: Service$' 'name: identity-lifecycle-intake-metrics$')
[ -n "$ms" ] || err "no intake metrics Service"
pub=$(by '^kind: Service$' '^  name: identity-lifecycle-intake$')
grep -q 'port: 9090' "$pub" && err "the public intake Service exposes the metrics port"
grep -q 'IDENTITY_LIFECYCLE_INTAKE_GLOBAL_RATE_PER_MINUTE' "$intake" || err "no global rate cap on the intake"
grep -q 'IDENTITY_LIFECYCLE_INTAKE_HUBSPOT_V2_TIMESTAMP_FIELD' "$intake" || err "no v2 freshness field on the intake"
# The controller reads the stored-request quota (get only) and knows its name.
grep -q 'IDENTITY_LIFECYCLE_AR_QUOTA_NAME' "$ctrl" || err "the controller does not know the quota name"
for f in $(grep -l '"resourcequotas"' "$docs"/*.yaml); do
  grep -A1 '"resourcequotas"' "$f" | grep -q 'verbs: \["get"\]' || err "resourcequotas is not get-only in $f"
done
[ -n "$(grep -l '"resourcequotas"' "$docs"/*.yaml)" ] || err "the controller cannot read the quota"

# A ServiceAccount cannot be listed as a decider.
if helm template t "$tmp/chart" -f "$tmp/on.yaml" --set-json 'accessRequest.deciders={"users":["system:serviceaccount:krateo-system:x"]}' >/dev/null 2>&1; then
  err "a ServiceAccount was accepted as a decider"
fi

# Required settings.
if o=$(helm template t "$tmp/chart" --set accessRequest.enabled=true 2>&1); then
  err "an enabled controller without Keycloak settings rendered"
elif ! grep -q 'accessRequest.keycloak.url is required' <<<"$o"; then
  err "refused, but not for the Keycloak url: $o"
fi
[ "$fail" = 0 ] && echo "ok: access-request chart (off by default, intake create-only, namespaced, get-only Secrets, own selector, policies always on)"
exit "$fail"
