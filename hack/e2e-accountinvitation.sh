#!/usr/bin/env bash
# AccountInvitation, step 1 (kind, admission, rights), on a disposable kind cluster.
#
#   usage: KUBECONFIG=<disposable kind cluster> hack/e2e-accountinvitation.sh
#
# Every caller authenticates for real: people with client certificates the cluster signed, service
# accounts with tokens. Each refusal is checked for the rule that caused it, next to the same action
# by somebody who may do it. No Keycloak and no authn: nothing here acts on an invitation, and the
# identity-lifecycle controller of this tree does not know the kind yet, so the script plays its
# part with the controller's own token.
#
# The second-factor gate on create and delete is the installer's: hack/e2e-gated-actions.sh.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"

AUTHN_VERSION="${AUTHN_VERSION:-0.61.0}"                 # authn-crds: the mapping CRD the chart needs
KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}"  # Kyverno v1.19.2 (policies.kyverno.io/v1)

ROOT=$(cd "$(dirname "$0")/.." && pwd)
NS=krateo-access-requests
SA=identity-lifecycle-controller
OWN=identity.krateo.io/finalizer
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
trap 'rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
# ok <what> <command...>: the command succeeds. no <what> <text> <command...>: it is refused, with that text.
ok() { local w=$1 o; shift; if o=$("$@" 2>&1); then pass "$w"; else fail "$w: $o"; fi; }
no() { local w=$1 t=$2 o; shift 2; if o=$("$@" 2>&1); then fail "$w: it was ALLOWED"
  elif grep -qF -- "$t" <<<"$o"; then pass "$w"; else fail "$w: refused, but not with '$t': $o"; fi; }

person() { # person <name> <group>: a kubeconfig with a client certificate for that user and group
  openssl req -new -newkey rsa:2048 -nodes -keyout "$W/$1.key" -out "$W/$1.csr" -subj "/O=$2/CN=$1" 2>/dev/null
  kubectl apply -f - >/dev/null <<CSREOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: e2e-$1}
spec: {request: "$(base64 < "$W/$1.csr" | tr -d '\n')", signerName: kubernetes.io/kube-apiserver-client, usages: [client auth]}
CSREOF
  kubectl certificate approve "e2e-$1" >/dev/null
  waitFor 30 sh -c "[ -n \"\$(kubectl get csr e2e-$1 -o jsonpath='{.status.certificate}')\" ]"
  kubectl get csr "e2e-$1" -o jsonpath='{.status.certificate}' | base64 -d > "$W/$1.crt"
  kubeconfig "$1" --client-certificate="$W/$1.crt" --client-key="$W/$1.key" --embed-certs=true
}
kubeconfig() { # kubeconfig <name> <set-credentials flags...>
  local n=$1; shift
  kubectl config view --raw --minify --flatten > "$W/$n.kc"
  kubectl --kubeconfig "$W/$n.kc" config set-credentials "$n" "$@" >/dev/null
  kubectl --kubeconfig "$W/$n.kc" config set-context --current --user="$n" --namespace="$NS" >/dev/null
}
as() { local n=$1; shift; kubectl --kubeconfig "$W/$n.kc" "$@"; }

# invite <caller> <username> [email] [groups as a JSON list] [more metadata as JSON members] [object name]
invite() {
  as "$1" create -f - <<INVEOF
{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "AccountInvitation",
 "metadata": {"name": "${6:-$2}", "namespace": "$NS"${5:+, $5}},
 "spec": {"username": "$2", "email": "${3:-$2@example.com}", "firstName": "First", "lastName": "Last"${4:+, "groups": $4}}}
INVEOF
}
stamp() { kubectl -n "$NS" get accountinvitation "$1" -o jsonpath='{.metadata.annotations.access\.krateo\.io/invited-by}'; }
finalizers() { as "$1" patch accountinvitation "$2" --type merge -p "{\"metadata\":{\"finalizers\":$3}}"; }
gone() { ! kubectl -n "$NS" get accountinvitation "$1" >/dev/null 2>&1; }

# =====================================================================================
step "1. Kyverno $KYVERNO_CHART_VERSION, authn-crds $AUTHN_VERSION, the charts of this tree, the callers"
kubectl create ns krateo-system >/dev/null
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" \
  -n kyverno --create-namespace --wait --timeout 10m > "$W/log" 2>&1 && pass "kyverno installed" || { fail "kyverno"; tail -20 "$W/log"; exit 1; }
helm install authn-crds oci://ghcr.io/krateo-platformops/charts/authn-crds --version "$AUTHN_VERSION" -n krateo-system --wait > "$W/log" 2>&1 \
  && pass "authn-crds installed" || { fail "authn-crds"; cat "$W/log"; exit 1; }
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
helm install il-crds "$W/identity-lifecycle-crds" -n krateo-system --wait > "$W/log" 2>&1 \
  && pass "identity-lifecycle-crds installed" || { fail "CRD chart"; cat "$W/log"; exit 1; }
cat > "$W/values.yaml" <<VALEOF
groupMemberships: {kog: {configurationRef: {name: keycloak-admin, namespace: krateo-system}}}
accessRequest:
  enabled: true
  namespace: $NS
  maxStoredRequests: 0
  deciders: {groups: [admins], users: [carol]}
  keycloak:
    url: http://keycloak.invalid:8080
    realm: krateo
    issuer: http://keycloak.invalid:8080/realms/krateo
    clientId: identity-lifecycle
    clientSecretRef: {name: unused, key: secret}
  authn: {url: "http://authn.invalid:8090", namespace: krateo-system}
  confirmation: {linkBaseUrl: "https://portal.invalid/request-access/confirm"}
  smtp: {mode: plain, host: smtp.invalid, port: 1025, mailbox: noreply@example.com}
accountInvitation:
  enabled: true
  allowedGroups: [/team-a, /platform]
  protectedGroups: [/team-a/leads]
VALEOF
# No --wait: the controller has nothing to reach here and is not part of this test.
helm install il "$W/identity-lifecycle" -n krateo-system -f "$W/values.yaml" > "$W/log" 2>&1 \
  && pass "identity-lifecycle installed with accountInvitation.enabled" || { fail "chart install"; cat "$W/log"; exit 1; }
person alice admins; person carol nobody; person mallory users
# The cluster's own administrator (system:masters): no certificate can be signed for that group, so its kubeconfig is used.
kubectl config view --raw --minify --flatten > "$W/root.kc"; kubectl --kubeconfig "$W/root.kc" config set-context --current --namespace="$NS" >/dev/null
kubectl -n "$NS" create serviceaccount robot >/dev/null
kubeconfig robot --token="$(kubectl -n "$NS" create token robot)"
kubeconfig controller --token="$(kubectl -n krateo-system create token $SA)"
# mallory and robot get every right RBAC can give, so what refuses them is the policy; the
# controller gets the rights its own step will bring.
kubectl -n "$NS" apply -f - >/dev/null <<RBACEOF
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: e2e-all}
rules: [{apiGroups: [identity.krateo.io], resources: [accountinvitations, accountinvitations/status], verbs: ["*"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: e2e-all}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: e2e-all}
subjects:
  - {apiGroup: rbac.authorization.k8s.io, kind: User, name: mallory}
  - {kind: ServiceAccount, name: robot, namespace: $NS}
  - {kind: ServiceAccount, name: $SA, namespace: krateo-system}
RBACEOF
person eve users   # no rights at all
for p in namespacedmutatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation \
         namespacedvalidatingpolicy/identity-lifecycle-account-invitation-address; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get $p -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" && pass "$p ready" \
    || { fail "$p not ready"; kubectl -n "$NS" get "$p" -o jsonpath='{.status}'; echo; }
done
live() { [ "$(invite_dry)" = alice ] && ! invite mallory probe >/dev/null 2>&1; }
invite_dry() { as alice create --dry-run=server -o jsonpath='{.metadata.annotations.access\.krateo\.io/invited-by}' -f - <<INVEOF
{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "AccountInvitation", "metadata": {"name": "probe"},
 "spec": {"username": "probe", "email": "probe@example.com", "firstName": "F", "lastName": "L"}}
INVEOF
}
waitFor 90 live && pass "the policies answer" || { fail "the policies do not answer"; invite_dry; kubectl -n kyverno get pods; }
kubectl -n "$NS" delete accountinvitation probe --ignore-not-found >/dev/null 2>&1

# =====================================================================================
step "2. who may invite, and the stamp"
ok "an administrator invites" invite alice ada "" '["/team-a", "/team-a/backend"]'
ok "a person listed as a user invites" invite carol chris
no "a person without rights is refused by RBAC" 'cannot create resource' invite eve eva
no "a person with every RBAC right is refused by the policy" 'only a member of the decider groups' invite mallory max
no "a service account is refused" 'only a member of the decider groups' invite robot rob
no "the controller itself is refused" 'only a member of the decider groups' invite controller con
no "the cluster's own administrator is refused too" 'only a member of the decider groups' invite root rut
[ "$(stamp ada)" = alice ] && pass "ada is stamped with alice" || fail "ada's stamp is '$(stamp ada)'"
ok "an invitation that claims another inviting person is created" invite alice fred "" "" '"annotations": {"access.krateo.io/invited-by": "bob"}'
[ "$(stamp fred)" = alice ] && pass "and it is stamped with alice, not bob" || fail "fred's stamp is '$(stamp fred)'"

step "3. the object"
no "a name that is not the username" 'metadata.name must be the username' invite alice gus "" "" "" other
no "an address in upper case" 'lower case' invite alice gus Gus@example.com
no "a second invitation for the same username" 'already exists' invite alice ada other@example.com
no "a second open invitation for the same address, naming the first" 'EmailAlreadyUsed: the open invitation ada has' invite alice gus ada@example.com
grep -q 'ada@' <<<"$(invite alice gus ada@example.com 2>&1)" && fail "the refusal repeats the address" || pass "the refusal does not repeat the address"
no "the same group twice" 'Duplicate value' invite alice gus "" '["/team-a", "/team-a"]'
no "created with a finalizer" 'created without finalizers' invite alice gus "" "" '"finalizers": ["example.com/x"]'
no "created with a resend" 'created without finalizers' invite alice gus "" "" '"annotations": {"access.krateo.io/resend": "1"}'
no "created with a confirmation" 'created without finalizers' invite alice gus "" "" '"annotations": {"access.krateo.io/resend-confirmed": "1"}'
for i in 1 2 3 4 5 6; do invite alice race "race$i@example.com" >"$W/race$i" 2>&1 & done; wait
n=$(cat "$W"/race? | grep -c ' created$'); [ "$n" = 1 ] && pass "six creates of one username at the same moment: one wins" || fail "six creates at once: $n won"

step "4. the groups"
no "a group outside the list" 'must be one of accountInvitation.allowedGroups' invite alice gus "" '["/team-b"]'
no "a group that only begins like an allowed one" 'must be one of accountInvitation.allowedGroups' invite alice gus "" '["/team-ab"]'
no "a protected group below an allowed one" 'a group is protected' invite alice gus "" '["/team-a/leads"]'
no "a group below the protected one, in another case" 'a group is protected' invite alice gus "" '["/team-a/Leads/x"]'
no "the administrators' group below an allowed one" 'a group is protected' invite alice gus "" '["/platform/admins"]'
no "a group below the administrators' group" 'a group is protected' invite alice gus "" '["/platform/admins/x"]'
no "two groups, one of them protected" 'a group is protected' invite alice gus "" '["/team-a", "/team-a/leads"]'
no "a protected name after an escaped slash" 'a group is protected' invite alice gus "" '["/platform/x~/admins"]'
ok "a neighbour of the protected group" invite alice gus "" '["/team-a/leadsmen", "/platform/viewers"]'
want='["/team-a","/platform"]'
got=$(as alice get configmap identity-lifecycle-invitation-groups -o jsonpath='{.data.allowedGroups}' 2>&1)
[ "$got" = "$want" ] && pass "an administrator reads the list for the form" || fail "the list is '$got', want '$want'"
no "somebody else does not read it" 'cannot get resource' as mallory get configmap identity-lifecycle-invitation-groups
no "an administrator reads no other ConfigMap" 'cannot get resource' as alice get configmap kube-root-ca.crt

step "5. what may change afterwards"
no "another address" 'an invitation is immutable' as alice patch accountinvitation ada --type merge -p '{"spec":{"email":"new@example.com"}}'
no "another group" 'an invitation is immutable' as alice patch accountinvitation ada --type merge -p '{"spec":{"groups":["/platform"]}}'
no "no groups any more" 'an invitation is immutable' as alice patch accountinvitation ada --type merge -p '{"spec":{"groups":null}}'
ok "an administrator asks for the mail again" as alice annotate accountinvitation ada access.krateo.io/resend=1
ok "and once more" as alice annotate --overwrite accountinvitation ada access.krateo.io/resend=2
no "somebody else asks for the mail" 'resend is set by' as mallory annotate --overwrite accountinvitation ada access.krateo.io/resend=3
no "somebody else sets both at once" 'access.krateo.io/resend is set by' as mallory annotate --overwrite accountinvitation ada access.krateo.io/resend=3 access.krateo.io/resend-confirmed=3
ok "an administrator confirms the replacement" as alice annotate accountinvitation ada access.krateo.io/resend-confirmed=2
no "somebody else confirms it" 'resend-confirmed is set by' as mallory annotate --overwrite accountinvitation ada access.krateo.io/resend-confirmed=3
no "an administrator changes the stamp" 'invited-by never changes' as alice annotate --overwrite accountinvitation ada access.krateo.io/invited-by=bob
no "an administrator removes the stamp" 'invited-by never changes' as alice annotate accountinvitation ada access.krateo.io/invited-by-
no "the controller changes the stamp" 'invited-by never changes' as controller annotate --overwrite accountinvitation ada access.krateo.io/invited-by=bob
no "an administrator adds a label" 'the only thing that may be changed' as alice label accountinvitation ada a=b
ok "the controller adds a label" as controller label accountinvitation ada a=b
no "an administrator writes the status" 'resource "accountinvitations/status"' as alice patch accountinvitation ada --subresource status --type merge -p '{"status":{"phase":"SignedIn"}}'
no "a phase that does not exist" 'Unsupported value' as controller patch accountinvitation ada --subresource status --type merge -p '{"status":{"phase":"Done"}}'

step "6. the finalizer, withdrawing, and the same name again"
ok "the controller adds its finalizer" finalizers controller ada "[\"$OWN\"]"
no "an administrator removes it" 'only the identity-lifecycle controller changes the finalizers' finalizers alice ada '[]'
no "a service account removes it" 'only the identity-lifecycle controller changes the finalizers' finalizers robot ada '[]'
ok "an administrator deletes the invitation" as alice delete accountinvitation ada --wait=false
no "and still cannot remove the finalizer while it goes" 'only the identity-lifecycle controller changes the finalizers' finalizers alice ada '[]'
gone ada && fail "ada is gone before the controller let it go" || pass "the invitation waits for the controller"
ok "the controller removes its finalizer" finalizers controller ada '[]'
waitFor 15 gone ada && pass "the invitation is gone" || fail "ada is still there"
ok "the same username and address can be invited again" invite alice ada
no "somebody without rights deletes" 'cannot delete resource' as eve delete accountinvitation ada
ok "a service account with the right deletes" as robot delete accountinvitation chris
ok "a foreground deletion" as alice delete accountinvitation fred --cascade=foreground --timeout=60s
gone fred && pass "ends: the garbage collector may remove its own finalizer" || fail "fred is stuck: $(kubectl -n "$NS" get accountinvitation fred -o jsonpath='{.metadata.finalizers}')"
ok "after the first sign-in" as controller patch accountinvitation ada --subresource status --type merge -p '{"status":{"phase":"SignedIn"}}'
ok "the address of a finished invitation is free for another one" invite alice hal ada@example.com

step "7. the namespace goes, with invitations in it"
n=$(kubectl -n "$NS" get accountinvitations --no-headers | wc -l | tr -d ' ')
[ "$n" -ge 3 ] && pass "$n invitations are in the namespace" || fail "only $n invitations left: the next line proves little"
ok "deleting the namespace ends within two minutes" kubectl delete ns "$NS" --timeout=120s

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED"; exit 1; fi
