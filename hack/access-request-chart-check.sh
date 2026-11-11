#!/usr/bin/env bash
# The chart's side of the AccessRequest feature:
#   - off by default: the default render has no AccessRequest object at all;
#   - the intake's ServiceAccount may only create accessrequests in their one namespace
#     (one Role, one rule, verbs [create]; no ClusterRole, no other binding);
#   - the controller's rights on accessrequests are namespaced, and its Secret reads are get only;
#   - the intake pods never match the controller Deployment's selector;
#   - an enabled controller without its Keycloak settings fails the render;
#   - the decided-by policy renders only on request, as a ClusterPolicy of its own.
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
  decidedByPolicy: {enabled: true}
  hubspot: {enabled: true, portalId: "1", formGuid: g, processingConsentText: x, tokenSecretRef: {namespace: hubspot, name: hs-token, key: token}}
  intake:
    enabled: true
    publicBaseUrl: https://cmp.example.com
    hubspotWebhook: {enabled: true, secretName: hs, secretKey: k}
VALUES
fail=0
err() { echo "::error::$*"; fail=1; }

default=$(helm template t "$tmp/chart")
for k in accessrequests ClusterPolicy ResourceQuota 'name: identity-lifecycle-intake' IDENTITY_LIFECYCLE_AR_; do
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

# The decided-by policy, on request only.
pol=$(by '^kind: ClusterPolicy$' 'access-request-decided-by')
[ -n "$pol" ] || err "no decided-by ClusterPolicy"
grep -q 'request.userInfo.username' "$pol" || err "the stamp is not the requesting user"
grep -q 'access.krateo.io/decided-value: "{{ request.object.spec.decision }}"' "$pol" || err "the stamp does not bind the decision it attributes"
[ "$(grep -c 'decided-value' "$pol")" -ge 4 ] || err "decided-value is not guarded on create and on update"
grep -q 'tenant-namespace-on-login' <<<"$out" && err "the chart renders another policy"
helm template t "$tmp/chart" -f "$tmp/on.yaml" --set accessRequest.decidedByPolicy.enabled=false | grep -q '^kind: ClusterPolicy$' && err "the policy renders while off"

# Required settings.
if o=$(helm template t "$tmp/chart" --set accessRequest.enabled=true 2>&1); then
  err "an enabled controller without Keycloak settings rendered"
elif ! grep -q 'accessRequest.keycloak.url is required' <<<"$o"; then
  err "refused, but not for the Keycloak url: $o"
fi
[ "$fail" = 0 ] && echo "ok: access-request chart (off by default, intake create-only, namespaced, get-only Secrets, own selector, policy on request)"
exit "$fail"
