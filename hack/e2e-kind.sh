#!/usr/bin/env bash
# identity-lifecycle end-to-end on a disposable kind cluster: the PUBLISHED chart against a
# real Keycloak running in the cluster. Proves the release, not the source tree.
#
#   usage: KUBECONFIG=<disposable kind cluster> hack/e2e-kind.sh <chart-version>
#
# The CRD comes from the identity-lifecycle-crds chart, installed first at the same version. A
# published release older than the CRD chart (0.1.3 and earlier, whose main chart still carried
# crds/) has no identity-lifecycle-crds of its version: the script says so and relies on the main
# chart's crds/ instead.
#
# Checks:
#   - the chart installs and the controller runs with only the RBAC it declares: Secret
#     `get` in the one declared namespace, no cluster-wide Secret access;
#   - deactivating a user disables the account at Keycloak and deletes the RoleBinding
#     bound to the user, while a control binding for another user is untouched;
#   - the controller logs no Forbidden.
# Secrets are generated per run, live only in variables and in the kind cluster, and are
# never printed.
set -uo pipefail
VERSION="${1:?chart version}"
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
KC_IMAGE="quay.io/keycloak/keycloak:26.0"
# How long Keycloak may take to become ready. It is the Deployment's progressDeadlineSeconds
# too: `rollout status` gives up at the deadline (default 600s) whatever its own --timeout.
KC_READY_SECONDS="${KC_READY_SECONDS:-900}"
PF_PORT=18091
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PF=""; trap '[ -n "$PF" ] && kill $PF 2>/dev/null; rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"; UPW="$(openssl rand -hex 12)Aa1!"

# On a failed install, record why before the cluster goes away: a timeout alone says nothing.
diagnose() {
  echo "--- diagnostics (krateo-system)"
  kubectl -n krateo-system get deploy,pods -o wide 2>&1 | head -20
  kubectl -n krateo-system get events --sort-by=.lastTimestamp 2>&1 | tail -15
  for p in $(kubectl -n krateo-system get pods -o name 2>/dev/null); do
    echo "--- $p"; kubectl -n krateo-system describe "$p" 2>&1 | sed -n '/State:/,/Ready:/p;/Events:/,$p' | head -25
    kubectl -n krateo-system logs "$p" --all-containers --tail=30 2>&1 | head -30
    kubectl -n krateo-system logs "$p" --all-containers --previous --tail=30 2>/dev/null | head -30
  done
}

step "1. Keycloak ($KC_IMAGE) in namespace idp"
kubectl create ns idp >/dev/null 2>&1
kubectl -n idp create secret generic kc-admin --from-literal=password="$ADMINPW" >/dev/null
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak}
spec:
  progressDeadlineSeconds: $KC_READY_SECONDS
  selector: {matchLabels: {app: keycloak}}
  template:
    metadata: {labels: {app: keycloak}}
    spec:
      containers:
        - name: keycloak
          image: $KC_IMAGE
          args: [start-dev]
          env:
            - {name: KC_BOOTSTRAP_ADMIN_USERNAME, value: admin}
            - {name: KC_BOOTSTRAP_ADMIN_PASSWORD, valueFrom: {secretKeyRef: {name: kc-admin, key: password}}}
          ports: [{containerPort: 8080}]
          readinessProbe: {httpGet: {path: /realms/master, port: 8080}, periodSeconds: 5, failureThreshold: 120}
---
apiVersion: v1
kind: Service
metadata: {name: keycloak}
spec: {selector: {app: keycloak}, ports: [{port: 8080, targetPort: 8080}]}
EOF
kubectl -n idp rollout status deploy/keycloak --timeout="${KC_READY_SECONDS}s" >/dev/null && pass "keycloak up" || { fail "keycloak"; exit 1; }
kubectl -n idp port-forward svc/keycloak $PF_PORT:8080 >/dev/null 2>&1 & PF=$!
KC=http://localhost:$PF_PORT
waitFor 30 curl -sf -o /dev/null "$KC/realms/master" || { fail "port-forward"; exit 1; }

step "2. Fixture: realm c4, service-account client, user mario.rossi"
# A fresh admin token per call: admin-cli tokens live 60s, and the deactivation check runs
# minutes after the fixture. A token fetched once expires, the read gets a 401, and an empty
# value would look like a wrong answer instead of a failed read.
tok() { curl -sf "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password=$ADMINPW" | jq -r .access_token; }
A() { curl -sf -H "Authorization: Bearer $(tok)" -H 'Content-Type: application/json' "$@"; }
A -X POST "$KC/admin/realms" -d '{"realm":"c4","enabled":true}'
A -X POST "$KC/admin/realms/c4/clients" -d "{\"clientId\":\"identity-lifecycle\",\"publicClient\":false,\"serviceAccountsEnabled\":true,\"secret\":\"$CS\"}"
CID=$(A "$KC/admin/realms/c4/clients?clientId=identity-lifecycle" | jq -r '.[0].id')
SA=$(A "$KC/admin/realms/c4/clients/$CID/service-account-user" | jq -r .id)
RM=$(A "$KC/admin/realms/c4/clients?clientId=realm-management" | jq -r '.[0].id')
ROLES=$(for r in manage-users view-users; do A "$KC/admin/realms/c4/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/c4/users/$SA/role-mappings/clients/$RM" -d "$ROLES"
A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"mario.rossi\",\"enabled\":true,\"email\":\"mario.rossi@example.invalid\",\"emailVerified\":true,\"firstName\":\"Mario\",\"lastName\":\"Rossi\",\"credentials\":[{\"type\":\"password\",\"value\":\"$UPW\",\"temporary\":false}]}"
enabled() { local v; v=$(A "$KC/admin/realms/c4/users?username=mario.rossi&exact=true" | jq -r '.[0].enabled'); echo "${v:-<read failed>}"; }
expect "$(enabled)" "true" "mario.rossi exists and is enabled"

step "3. Grants to de-provision (and a control)"
kubectl create ns tenant-a >/dev/null 2>&1
for u in mario.rossi luigi.verdi; do
  kubectl -n tenant-a create rolebinding "view-${u%%.*}" --clusterrole=view --user="$u" >/dev/null
done
kubectl create ns krateo-system >/dev/null 2>&1
kubectl -n krateo-system create secret generic identity-lifecycle-idp --from-literal=clientSecret="$CS" >/dev/null

step "4. The published chart ($VERSION), Secret read scoped to krateo-system"
CRDS_REF=(oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds --version "$VERSION")
if helm show chart "${CRDS_REF[@]}" >/dev/null 2>&1; then
  helm install il-crds "${CRDS_REF[@]}" -n krateo-system --wait --timeout 2m > "$W/hc.log" 2>&1 \
    && pass "identity-lifecycle-crds $VERSION installed first" || { fail "CRD chart install"; cat "$W/hc.log"; diagnose; exit 1; }
else
  echo "NOTE  no identity-lifecycle-crds $VERSION published (a release before the CRD chart): the CRD comes from the main chart's crds/"
fi
helm install il oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$VERSION" -n krateo-system \
  --set 'identityProvider.secretNamespaces={krateo-system}' --set controller.pollInterval=15s --wait --timeout 5m > "$W/h.log" 2>&1 \
  && pass "chart $VERSION installed" || { fail "chart install"; cat "$W/h.log"; diagnose; exit 1; }
SAU=system:serviceaccount:krateo-system:identity-lifecycle-controller
expect "$(kubectl auth can-i get secrets -n krateo-system --as $SAU)" "yes" "controller may get secrets in krateo-system"
expect "$(kubectl auth can-i get secrets -n idp --as $SAU)" "no" "controller may NOT get secrets elsewhere"
expect "$(kubectl auth can-i list secrets -A --as $SAU)" "no" "controller has no cluster-wide Secret access"

step "5. Deactivate mario.rossi"
kubectl apply -f - >/dev/null <<EOF
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata: {name: mario-rossi}
spec:
  username: mario.rossi
  state: Deactivated
  targetNamespaces: [tenant-a]
  identityProvider:
    type: keycloak
    baseURL: http://keycloak.idp.svc:8080
    realm: c4
    clientID: identity-lifecycle
    clientSecretRef: {name: identity-lifecycle-idp, namespace: krateo-system, key: clientSecret}
EOF
waitFor 120 sh -c '[ "$(kubectl get userlifecycle mario-rossi -o jsonpath={.status.phase})" = Deprovisioned ]' \
  && pass "UserLifecycle reached Deprovisioned" \
  || fail "UserLifecycle phase: $(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.phase} {.status.conditions[*].message}')"
expect "$(enabled)" "false" "Keycloak account disabled"
expect "$(kubectl -n tenant-a get rolebinding view-mario -o name 2>/dev/null)" "" "mario's RoleBinding deleted"
expect "$(kubectl -n tenant-a get rolebinding view-luigi -o name 2>/dev/null)" "rolebinding.rbac.authorization.k8s.io/view-luigi" "control RoleBinding (luigi) untouched"
expect "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.sessionsRevocation}')" "Revoked" "sessions revocation reported Revoked"
# The chart names the Deployment identity-lifecycle-controller, whatever the release name.
# A missing Deployment or unreadable logs fail the check rather than count as zero.
if CTRL_LOGS="$(kubectl -n krateo-system logs deploy/identity-lifecycle-controller --all-containers --tail=-1 2>&1)" && [ -n "$CTRL_LOGS" ]; then
  expect "$(printf '%s\n' "$CTRL_LOGS" | grep -ci forbidden)" "0" "no Forbidden in the controller logs ($(printf '%s\n' "$CTRL_LOGS" | wc -l | tr -d ' ') lines)"
else
  fail "no Forbidden in the controller logs: logs of deploy/identity-lifecycle-controller unreadable: ${CTRL_LOGS:-<empty>}"
fi

echo
[ "$FAILS" -gt 0 ] && { echo "$FAILS check(s) failed"; exit 1; }
echo "all identity-lifecycle e2e checks passed"
