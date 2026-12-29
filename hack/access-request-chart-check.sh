#!/usr/bin/env bash
# The chart's side of the AccessRequest feature:
#   - off by default: the default render has no AccessRequest object at all;
#   - the intake's ServiceAccount may only create submissions and create/get/delete confirmations
#     in the requests' namespace (one Role, two rules; no ClusterRole, no other binding);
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
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: "http://otel:4318"
accessRequest:
  enabled: true
  retention:
    afterDecision: 720h
  keycloak: {url: "https://kc.example.com", realm: krateo, issuer: "https://kc.example.com/realms/krateo", clientId: il, clientSecretRef: {name: kc, key: secret}}
  crm:
    enabled: true
    provider: hubspot
    hubspot: {portalId: "1", formGuid: g, formsUrl: "https://forms.example.com", processingConsentText: x, tokenSecretRef: {name: hs-token, key: token}}
  authn: {usernameCheckCRDVerified: true}
  confirmation: {linkBaseUrl: "https://cmp.example.com/request-access/confirm"}
  smtp: {mailbox: noreply@example.com, host: smtp.example.com, clientId: app, token: {url: "https://idp.example.com/oauth2/token", scope: smtp.send}}
  intake:
    enabled: true
    publicBaseUrl: https://cmp.example.com
    trustedProxies: [10.0.0.0/8]
    hubspotWebhook: {enabled: true, secretName: hs, secretKey: k}
VALUES
fail=0
err() { echo "::error::$*"; fail=1; }

default=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml")
for k in accessrequests accountinvitations ClusterPolicy MutatingPolicy ValidatingPolicy ResourceQuota 'name: identity-lifecycle-intake' IDENTITY_LIFECYCLE_AR_ agentclientrequests keycloakclientenablements IDENTITY_LIFECYCLE_ACR_; do
  grep -q -- "$k" <<<"$default" && err "the default render has '$k': the feature must be off by default"
done

out=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml")
docs="$tmp/docs"; mkdir -p "$docs"
# One file per document, to inspect objects one by one.
awk -v d="$docs" '/^---/{n++; next} {print > (d "/" n ".yaml")}' <<<"$out"
by() { grep -l -- "$1" "$docs"/*.yaml | xargs grep -l -- "$2" || true; }

# The intake's Role: exactly two rules in the requests' namespace: create submissions, and
# create, get and delete confirmations (no list or watch, no read of a submission, nothing on
# accessrequests).
role=$(by '^kind: Role$' 'name: identity-lifecycle-intake$')
[ "$(wc -l <<<"$role" | tr -d ' ')" = 1 ] || err "want one intake Role, got: $role"
grep -q '^  namespace: "krateo-access-requests"$' "$role" || err "the intake Role is not in the requests' namespace"
[ "$(grep -c 'verbs:' "$role")" = 2 ] || err "the intake Role does not have exactly two rules"
grep -A1 'resources: \["accessrequestsubmissions"\]$' "$role" | grep -q 'verbs: \["create"\]$' || err "the intake may not just create submissions"
grep -A1 'resources: \["accessrequestconfirmations"\]$' "$role" | grep -q 'verbs: \["create", "get", "delete"\]$' || err "the intake's confirmation verbs are not [create, get, delete]"
grep -E 'list|watch|update|patch|accessrequests"|status' "$role" | grep -v '^#' | grep -q 'verbs\|resources' && err "the intake Role grants more than create/get/delete on its two kinds"
# The intake's ServiceAccount is bound once, to that Role.
n=$(grep -l 'name: identity-lifecycle-intake$' "$docs"/*.yaml | xargs grep -l -E '^kind: (RoleBinding|ClusterRoleBinding)$' | wc -l | tr -d ' ')
[ "$n" = 1 ] || err "the intake ServiceAccount is bound $n times, want 1"
by '^kind: ClusterRoleBinding$' 'identity-lifecycle-intake' | grep -q . && err "the intake has a ClusterRoleBinding"

# The controller: accessrequests only through the namespaced Role; Secrets get-only.
grep -q accessrequests "$(by '^kind: ClusterRole$' 'identity-lifecycle-controller')" && err "the ClusterRole grants accessrequests"
ctrl=$(by '^kind: Deployment$' 'name: identity-lifecycle-controller$')
# Zero Secret RBAC: the credentials are mounted (the kubelet reads them), and whether a name is
# taken is authn's answer, so no rule anywhere names secrets.
grep -l '"secrets"' "$docs"/*.yaml | grep -q . && err "a rule grants secrets: $(grep -l '"secrets"' "$docs"/*.yaml)"
for v in ar-keycloak ar-smtp ar-crm-hubspot ar-authn; do
  grep -q "name: $v\$" "$ctrl" || err "the controller does not mount $v"
done
grep -A4 'serviceAccountToken:' "$ctrl" | grep -q 'audience: authn' || err "no projected token for audience authn"
# authn's mapping: exactly one, the controller's ServiceAccount, never the intake's.
maps=$(grep -l '^apiVersion: serviceaccount.authn.krateo.io/v1alpha1$' "$docs"/*.yaml || true)
[ "$(wc -w <<<"$maps" | tr -d ' ')" = 1 ] || err "want one authn mapping, got: $maps"
grep -A2 'serviceAccountRef:' $maps | grep -q 'name: "identity-lifecycle-controller"$' || err "the mapping does not name the controller's ServiceAccount"
grep -q 'identity-lifecycle-intake' $maps && err "the intake is opted in to the username check"
grep -A1 'usernameCheck:' $maps | grep -q 'allowed: true' || err "the mapping does not allow the username check"
grep -q 'groups:' $maps && err "the mapping carries groups"
# The render fails, never skips, when authn's mapping CRD cannot be verified.
if o=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml" --set accessRequest.authn.usernameCheckCRDVerified=false 2>&1); then
  err "rendered without a verified authn mapping CRD"
elif ! grep -q 'serves spec.usernameCheck' <<<"$o"; then
  err "refused, but not for the authn mapping CRD: $o"
fi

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
  grep -q '^  namespace: "krateo-access-requests"$' "$f" || err "$f: not in the requests' namespace"
  grep -q 'failurePolicy: Fail' "$f" || err "$f: fails open"
done
if [ -n "$mpol" ]; then
  grep -q '"access.krateo.io/decided-by": request.userInfo.username' "$mpol" || err "the stamp is not the requesting user"
  grep -q '"access.krateo.io/decided-value": string(object.spec.decision)' "$mpol" || err "the stamp does not bind the decision it attributes"
  grep -q 'operations: \["UPDATE"\]' "$mpol" || err "the mutation is not on UPDATE only"
fi
if [ -n "$vpol" ]; then
  grep -q 'validationActions: \[Deny\]' "$vpol" || err "the validation does not deny"
  grep -qE 'operations: \["CREATE", "UPDATE"(, "DELETE")?\]' "$vpol" || err "the validation is not on CREATE and UPDATE (and DELETE with deciders)"
  [ "$(grep -c 'decided-value' "$vpol")" -ge 3 ] || err "decided-value is not guarded"
  grep -q 'expression: "\[\\"admins\\"\]"' "$vpol" || err "the decider groups default is not [admins]"
  grep -q "startsWith('system:serviceaccount:')" "$vpol" || err "a ServiceAccount is not refused as a decider"
  grep -q 'variables.isDecider' "$vpol" || err "the decision change is not limited to deciders"
  grep -q 'variables.decisionChanged' "$vpol" || err "a spec.priorTrialChoice change is not stamped and limited to deciders like the decision"
  grep -q "an AccessRequest is filed without spec.priorTrialChoice" "$vpol" || err "a request may be filed with a prior-trial choice"
fi
# The expired-trial check: one Role, get + patch on exactly two named ConfigMaps in krateo-system,
# nothing else (no list/watch, no Secret, no wildcard), bound to the controller's ServiceAccount only; and
# the whole thing is off with accessRequest.priorTrial.enabled=false.
ptrole=$(by '^kind: Role$' 'name: identity-lifecycle-prior-trial$')
[ "$(wc -l <<<"$ptrole" | tr -d ' ')" = 1 ] || err "want one prior-trial Role, got: $ptrole"
if [ -n "$ptrole" ]; then
  grep -q '^  namespace: "krateo-system"$' "$ptrole" || err "the prior-trial Role is not in krateo-system"
  [ "$(grep -c 'apiGroups' "$ptrole")" = 1 ] || err "the prior-trial Role has more than one rule"
  grep -q 'resources: \["configmaps"\]' "$ptrole" || err "the prior-trial Role is not on configmaps only"
  grep -q 'resourceNames: \["trial-ledger", "tenant-plans"\]' "$ptrole" || err "the prior-trial Role does not name its two ConfigMaps"
  grep -q 'verbs: \["get", "patch"\]' "$ptrole" || err "the prior-trial Role is not get + patch only"
  grep -v '^ *#' "$ptrole" | grep -qE 'secrets|\*|list|watch|create|delete' && err "the prior-trial Role grants more than get + patch"
fi
grep -q 'IDENTITY_LIFECYCLE_AR_PRIOR_TRIAL_ENABLED' <<<"$out" || err "the prior-trial check is not on by default"
off=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml" --set accessRequest.priorTrial.enabled=false)
grep -qE 'name: identity-lifecycle-prior-trial|PRIOR_TRIAL_' <<<"$off" && err "accessRequest.priorTrial.enabled=false still renders the prior-trial Role or env"
kr=$(by '^kind: ClusterRole$' 'rbac.kyverno.io/aggregate-to-admission-controller: "true"')
[ -n "$kr" ] || err "Kyverno's admission controller is not granted accessrequests"
[ -n "$kr" ] && { grep -q 'verbs: \["get", "list", "watch"\]' "$kr" || err "Kyverno's grant is not read-only"; }
grep -q 'tenant-namespace-on-login' <<<"$out" && err "the chart renders another policy"
# The policies are not optional: there is no value that turns them off.
if o=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml" --set accessRequest.decidedByPolicy.enabled=false 2>&1); then
  err "accessRequest.decidedByPolicy was accepted: the decided-by policies must not be switchable off"
elif ! grep -qF "'decidedByPolicy'" <<<"$o"; then
  err "refused, but not for decidedByPolicy: $o"
fi

# The intake needs the gateway's CIDRs: without them the render fails.
if o=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml" --set-json 'accessRequest.intake.trustedProxies=[]' 2>&1); then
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
if helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml" --set-json 'accessRequest.deciders={"users":["system:serviceaccount:krateo-system:x"]}' >/dev/null 2>&1; then
  err "a ServiceAccount was accepted as a decider"
fi

# Required settings.
if o=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" --set accessRequest.enabled=true 2>&1); then
  err "an enabled controller without Keycloak settings rendered"
elif ! grep -q 'accessRequest.keycloak.url is required' <<<"$o"; then
  err "refused, but not for the Keycloak url: $o"
fi
# AgentClientRequests (on request): the controller's rights are namespaced; the deciders get the
# requests and NOTHING on keycloakclientenablements; the decided-by policies cover them with the same
# rule; the render fails without what the feature needs.
cat > "$tmp/acr.yaml" <<'VALUES'
agentClientRequests:
  enabled: true
  kog:
    crdVerified: true
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
VALUES
acr=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml" -f "$tmp/acr.yaml")
adocs="$tmp/acr-docs"; mkdir -p "$adocs"
awk -v d="$adocs" '/^---/{n++; next} {print > (d "/" n ".yaml")}' <<<"$acr"
aby() { grep -l -- "$1" "$adocs"/*.yaml | xargs grep -l -- "$2" || true; }
crole=$(aby '^kind: Role$' 'name: identity-lifecycle-agent-client-requests$')
[ -n "$crole" ] || err "no controller Role for agentclientrequests"
if [ -n "$crole" ]; then
  grep -q '^  namespace: "krateo-access-requests"$' "$crole" || err "the agentclientrequests Role is not in the requests' namespace"
  grep -A1 'resources: \["keycloakclientenablements"\]$' "$crole" | grep -q 'verbs: \["create", "get", "list", "watch", "patch"\]$' || err "keycloakclientenablements verbs are not [create get list watch patch]"
  grep -E '"(delete|update)"' "$crole" | grep -B1 -q 'keycloakclientenablements' && err "the controller may update or delete a KeycloakClientEnablement"
fi
# keycloakclientenablements is named by that one Role only: the deciders and every other rule have none.
[ "$(grep -l keycloakclientenablements "$adocs"/*.yaml | wc -l | tr -d ' ')" = 1 ] || err "keycloakclientenablements is granted outside the controller's namespaced Role"
drole=$(aby '^kind: Role$' 'name: identity-lifecycle-deciders$')
grep -q 'resources: \["accessrequests", "agentclientrequests"\]' "$drole" || err "the deciders Role has no agentclientrequests"
grep -q 'agentregistrationcleanups' "$drole" && err "the deciders Role reads agentregistrationcleanups"
grep -l 'identity-lifecycle-agent-client-requests' "$adocs"/*.yaml | xargs grep -l 'kind: ClusterRole' | grep -q . && err "the agentclientrequests rights are cluster-wide"
avpol=$(aby '^kind: NamespacedValidatingPolicy$' 'agent-client-request-decided-by')
ampol=$(aby '^kind: NamespacedMutatingPolicy$' 'agent-client-request-decided-by')
[ -n "$avpol" ] && [ -n "$ampol" ] || err "the agentclientrequests decided-by policies are missing"
if [ -n "$avpol" ]; then
  grep -q 'resources: \["agentclientrequests"\]' "$avpol" || err "the validation does not match agentclientrequests"
  grep -q "startsWith('system:serviceaccount:')" "$avpol" || err "a ServiceAccount is not refused as an agentclientrequests decider"
  grep -q 'variables.isDecider' "$avpol" || err "the agentclientrequests decision is not limited to deciders"
  grep -q 'expression: "\[\\"admins\\"\]"' "$avpol" || err "the agentclientrequests decider groups are not accessRequest.deciders"
  grep -q 'the request is not ready to decide yet: its client details are still being read' "$avpol" || err "a decision is not refused while the request is Observing"
  grep -q 'validationActions: \[Deny\]' "$avpol" || err "the agentclientrequests validation does not deny"
fi
[ -n "$ampol" ] && { grep -q 'resources: \["agentclientrequests"\]' "$ampol" || err "the mutation does not match agentclientrequests"; }
grep -q 'IDENTITY_LIFECYCLE_ACR_ENABLED' "$(aby '^kind: Deployment$' 'name: identity-lifecycle-controller$')" || err "the controller is not configured for agentclientrequests"
if o=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml" --set agentClientRequests.kog.configurationRef.name=a --set agentClientRequests.kog.configurationRef.namespace=b --set agentClientRequests.enabled=true 2>&1); then
  err "agentClientRequests rendered without the KeycloakClientEnablement CRD verified"
elif ! grep -q 'agentClientRequests.kog.crdVerified=true' <<<"$o"; then
  err "refused, but not for the unverified KeycloakClientEnablement CRD: $o"
fi
if helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" --set agentClientRequests.enabled=true >/dev/null 2>&1; then
  err "agentClientRequests rendered without accessRequest"
fi
if o=$(helm template t "$tmp/chart" -f "$root/hack/ci-values.yaml" -f "$tmp/on.yaml" --set agentClientRequests.enabled=true 2>&1); then
  err "agentClientRequests rendered without the KOG configurationRef"
elif ! grep -q 'agentClientRequests.kog.configurationRef.name is required' <<<"$o"; then
  err "refused, but not for the KOG configurationRef: $o"
fi
# accessRequest.group is the group's full path. A bare name ("tenants", the default of releases up to
# 0.12.0, stored in existing installs) is refused with a message that says how to fix an upgrade; the
# schema cannot carry that message, so the template makes the check, and it refuses exactly what the old
# schema pattern ^(/[^/]+)+$ refused. group_gate <chart> prints the failures it finds, one per line.
group_gate() {
  local chart=$1 o g
  for g in tenants / a/b /a/ //a ""; do
    if o=$(helm template t "$chart" -f "$root/hack/ci-values.yaml" --set "accessRequest.group=$g" 2>&1); then
      echo "accessRequest.group='$g' rendered: it must be refused"
    elif ! grep -qF "accessRequest.group must be the group's full path in the realm" <<<"$o" ||
         ! grep -qF 'releases up to 0.12.0 defaulted to the bare name "tenants"' <<<"$o"; then
      echo "accessRequest.group='$g' refused, but not with the explanation: $o"
    fi
  done
  for g in /tenants /a/b /parent/child; do
    helm template t "$chart" -f "$root/hack/ci-values.yaml" --set "accessRequest.group=$g" >/dev/null 2>&1 ||
      echo "accessRequest.group='$g' (a full path) is refused"
  done
  return 0
}
gf=$(group_gate "$tmp/chart")
[ -z "$gf" ] || err "accessRequest.group gate: $gf"
# Mutation control: with the template's fail disabled, the gate must find failures (else it tests nothing).
mut="$tmp/mutant"; mkdir -p "$mut"; cp -R "$tmp/chart" "$mut/chart"
sed -i.bak 's|^{{- fail (printf "accessRequest.group must be.*$|{{- /* mutated: fail disabled */ -}}|' "$mut/chart/templates/_helpers.tpl"
grep -q 'mutated: fail disabled' "$mut/chart/templates/_helpers.tpl" || err "mutation control: the fail was not found to disable"
mf=$(group_gate "$mut/chart")
if [ -z "$mf" ]; then err "mutation control: the gate passes with the group check disabled"; else echo "mutation control: with the group check disabled the gate fails, as it must:"; echo "$mf" | sed 's/^/  /'; fi
[ "$fail" = 0 ] && echo "ok: access-request chart (off by default, intake create submissions + create/get/delete confirmations, namespaced, no Secret RBAC, one authn mapping, own selector, policies always on, agentclientrequests: namespaced, nothing for deciders on keycloakclientenablements)"
exit "$fail"
