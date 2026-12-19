#!/usr/bin/env bash
# AgentClientRequests enabled while keycloak-config-kog is NOT installed, end to end on a disposable
# cluster: the charts from this tree and a locally built image against a real Keycloak and a real
# Kyverno. A sibling of e2e-agentclientrequest.sh (which installs the KOG and proves the feature
# itself).
#
#   usage: KUBECONFIG=<disposable cluster> EXPECT_CONTEXT=<its context> \
#          IMAGE=<image already loaded into the cluster, e.g. identity-lifecycle:e2e-acr> \
#          REALM_RENDERED=<file, as for e2e-agentclientrequest.sh> hack/e2e-acr-kog-absent.sh
#
# Optional: KOG_VERSION (default 0.17.0), OASGEN_VERSION (default 0.91.1), AUTHN_CRDS_VERSION (default 0.61.0).
# The KeycloakClientEnablement CRD is not in the keycloak-config-kog chart: oasgen-provider generates it
# from the chart's RestDefinitions. Arm 3 therefore installs oasgen-provider and the chart, which is also
# how the kind really arrives.
#
# Proves, with the CRD keycloakclientenablements.keycloak.ogen.krateo.io absent:
#   control  ACR disabled: the controller reconciles an AccessRequest (status set).
#   arm 1    (chart) helm upgrade with agentClientRequests.enabled and no crdVerified FAILS with the named
#            message; the revision and the pod are untouched.
#   arm 2    (controller) with agentClientRequests.kog.crdVerified=true the pod becomes Ready, stays Ready
#            with 0 restarts for 11 minutes (past progressDeadlineSeconds 600), a NEW AccessRequest is
#            reconciled at ~2m and at ~11m, the log carries the waiting ERROR, and the AgentClientRequest
#            controller never starts (the AccessRequest controller's start line is the grep's positive
#            control).
#   arm 3    (late arrival) once the CRD is served, the AgentClientRequest controller starts in-process
#            within 90s, its workers start (the namespaced KOG cache synced), restarts still 0.
# (A just-installed CRD's ResourceQuota has no usage for up to the quota controller's resync, 5m; the control waits for it.)
# Secrets are generated per run, live only in shell variables and in the cluster, and are never printed.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable cluster}"
: "${EXPECT_CONTEXT:?the context this run may write to}"
: "${IMAGE:?an image present on the nodes}"
: "${REALM_RENDERED:?helm template output of krateo-keycloak-realm}"
KOG_VERSION="${KOG_VERSION:-0.17.0}"
OASGEN_VERSION="${OASGEN_VERSION:-0.91.1}"
AUTHN_CRDS_VERSION="${AUTHN_CRDS_VERSION:-0.61.0}"
ctx=$(kubectl config current-context 2>/dev/null || true)
[ "$ctx" = "$EXPECT_CONTEXT" ] || { echo "refusing: current context '$ctx' is not '$EXPECT_CONTEXT'"; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
KC_IMAGE="quay.io/keycloak/keycloak:26.6.3@sha256:9b0330756022422149aa6502eb2def8cd47c6e1b000c7c65cdb13e7c0133e992"
KYVERNO_CHART_VERSION=3.9.2
NS=krateo-access-requests
KNS=krateo-system
KCHOST=keycloak.idp.svc.cluster.local:8080
CRD=keycloakclientenablements.keycloak.ogen.krateo.io
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PFS=()
cleanup() { for p in "${PFS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; }
trap cleanup EXIT
FAILS=0; PASSES=0
pass() { echo "PASS  $*"; PASSES=$((PASSES+1)); }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
pf() {
  ( trap 'kill "$c" 2>/dev/null; exit 0' TERM
    while :; do kubectl -n "$1" port-forward "$2" "$3:$4" >/dev/null 2>&1 & c=$!; wait "$c"; sleep 1; done ) & PFS+=($!)
}
ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"
ILSEL=app.kubernetes.io/name=identity-lifecycle

diagnose() {
  echo "--- diagnostics"
  for n in "$KNS" "$NS" kyverno idp; do
    kubectl -n "$n" get pods -o wide 2>&1 | head -20
    kubectl -n "$n" get events --sort-by=.lastTimestamp 2>&1 | tail -8
  done
  kubectl -n "$KNS" logs deploy/identity-lifecycle-controller --tail=60 2>&1 | cut -c1-400 | tail -60
}

# The controller pod (the newest not terminating), its restarts, its log.
pod() { kubectl -n "$KNS" get pods -l "$ILSEL" --sort-by=.metadata.creationTimestamp \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.metadata.deletionTimestamp}{"\n"}{end}' | awk 'NF==1{p=$1} END{print p}'; }
restarts() { kubectl -n "$KNS" get pod "$1" -o jsonpath='{.status.containerStatuses[0].restartCount}'; }
ready() { kubectl -n "$KNS" get pod "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}'; }
plog() { kubectl -n "$KNS" logs "$1" 2>&1; }
# The ACR controller's own lines (never the AccessRequest ones).
acr_starts() { grep '"msg":"Starting Controller"' | grep -c '"controller":"agentclientrequest"'; }
acr_workers() { grep '"msg":"Starting workers"' | grep -c '"controller":"agentclientrequest"'; }
ar_starts() { grep '"msg":"Starting Controller"' | grep -c 'accessrequest'; }
quota_ready() { kubectl -n "$NS" get resourcequota identity-lifecycle-access-requests -o json | jq -e '(.spec.hard|keys) - ((.status.used // {})|keys) | length == 0' >/dev/null; }
# arreconciled <name> <label>: a NEW AccessRequest gets its status from the controller.
arreconciled() {
  waitFor 60 quota_ready || echo "      (the quota's status was not computed)"
  kubectl create -f - >/dev/null 2>"$W/ar-$1.err" <<EOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata:
  name: $1
  namespace: $NS
spec:
  firstName: Ex
  lastName: Why
  email: $1@e2e.example.invalid
  company: C
  country: IT
  username: ${1//-/}
  useCase: u
  consentProcessing: true
  source: portal
  decision: Pending
EOF
  [ $? = 0 ] || { fail "$2: cannot create AccessRequest $1: $(cat "$W/ar-$1.err")"; return; }
  local p=""
  for _ in $(seq 1 40); do p=$(kubectl -n "$NS" get accessrequest "$1" -o jsonpath='{.status.phase}' 2>/dev/null); [ -n "$p" ] && break; sleep 3; done
  expect "$p" Pending "$2: the controller set AccessRequest $1's status"
}

step "0. cluster $ctx"
kubectl get nodes -o wide | sed 's/^/      /'

step "1. Keycloak in namespace idp"
kubectl create ns idp >/dev/null 2>&1
kubectl -n idp create secret generic kc-admin --from-literal=password="$ADMINPW" >/dev/null
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: keycloak
spec:
  progressDeadlineSeconds: 900
  selector:
    matchLabels:
      app: keycloak
  template:
    metadata:
      labels:
        app: keycloak
    spec:
      containers:
        - name: keycloak
          image: $KC_IMAGE
          args:
            - start-dev
          env:
            - name: KC_BOOTSTRAP_ADMIN_USERNAME
              value: admin
            - name: KC_BOOTSTRAP_ADMIN_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: kc-admin
                  key: password
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /realms/master
              port: 8080
            periodSeconds: 5
            failureThreshold: 120
          resources:
            requests:
              cpu: 500m
              memory: 768Mi
---
apiVersion: v1
kind: Service
metadata:
  name: keycloak
spec:
  selector:
    app: keycloak
  ports:
    - port: 8080
      targetPort: 8080
EOF
kubectl -n idp rollout status deploy/keycloak --timeout=900s >/dev/null && pass "keycloak up" || { fail "keycloak"; diagnose; exit 1; }
pf idp svc/keycloak 18180 8080
KC=http://localhost:18180
waitFor 30 curl -sf -o /dev/null "$KC/realms/master" || { fail "keycloak port-forward"; exit 1; }
A() {
  local tok
  tok=$(printf %s "$ADMINPW" | curl -sf "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password \
    -d client_id=admin-cli -d username=admin --data-urlencode "password@-" | jq -r .access_token)
  printf 'Authorization: Bearer %s\n' "$tok" | curl -sf -H @- -H 'Content-Type: application/json' "$@"
}

step "2. the realm and identity-lifecycle's client, through the admin API (no KOG exists yet)"
kubectl create ns "$KNS" >/dev/null 2>&1
python3 -I - "$REALM_RENDERED" "$W" <<'PY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
realm = dict([d for d in docs if d.get("kind")=="KeycloakRealm"][0]["spec"]); realm.pop("configurationRef",None)
realm["smtpServer"]={"host":"smtp.e2e.invalid","port":"1025","from":"noreply@example.invalid","ssl":"false","starttls":"false","auth":"false"}
up = dict([d for d in docs if d.get("kind")=="KeycloakUserProfile"][0]["spec"]); up.pop("configurationRef",None); up.pop("realm",None)
cl = [d["spec"] for d in docs if d.get("kind")=="KeycloakClient" and d["spec"].get("clientId")=="identity-lifecycle"][0]
rm = [d["spec"] for d in docs if d.get("kind")=="KeycloakServiceAccountRoleMapping" and d["spec"].get("clientId")=="identity-lifecycle"][0]
c = {k:v for k,v in cl.items() if k not in ("configurationRef","realm","clientSecretRef")}
w=sys.argv[2]
json.dump(realm,open(w+"/realm.json","w")); json.dump(up,open(w+"/up.json","w"))
json.dump(c,open(w+"/client0.json","w"))
json.dump({"secretName":cl["clientSecretRef"]["name"],"secretKey":cl["clientSecretRef"]["key"],"roleClientId":rm["roleClientId"],"roles":rm["roles"]},open(w+"/ilc.json","w"))
open(w+"/groups.txt","w").write("\n".join(d["spec"]["name"] for d in docs if d.get("kind")=="KeycloakGroup"))
PY
[ $? = 0 ] || { fail "cannot read the rendered realm"; exit 1; }
A -X POST $KC/admin/realms -d @"$W/realm.json" && pass "realm created"
while read -r g; do [ -n "$g" ] && A -X POST $KC/admin/realms/krateo/groups -d "{\"name\":\"$g\"}"; done < "$W/groups.txt"
A -X PUT $KC/admin/realms/krateo/users/profile -d @"$W/up.json" >/dev/null && pass "user profile applied"
jq --arg cs "$CS" '. + {secret:$cs}' "$W/client0.json" > "$W/client.json"
A -X POST $KC/admin/realms/krateo/clients -d @"$W/client.json" -o /dev/null && pass "identity-lifecycle's client created"
CID=$(A "$KC/admin/realms/krateo/clients?clientId=identity-lifecycle" | jq -r '.[0].id')
SA=$(A "$KC/admin/realms/krateo/clients/$CID/service-account-user" | jq -r .id)
RM=$(A "$KC/admin/realms/krateo/clients?clientId=$(jq -r .roleClientId "$W/ilc.json")" | jq -r '.[0].id')
ROLES=$(for r in $(jq -r '.roles[]' "$W/ilc.json"); do A "$KC/admin/realms/krateo/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/krateo/users/$SA/role-mappings/clients/$RM" -d "$ROLES" && pass "roles mapped"
SN=$(jq -r .secretName "$W/ilc.json"); SK=$(jq -r .secretKey "$W/ilc.json")
printf %s "$CS" | kubectl -n "$KNS" create secret generic "$SN" --from-file="$SK"=/dev/stdin >/dev/null && pass "client secret"

step "3. Kyverno $KYVERNO_CHART_VERSION, authn's CRDs, the identity-lifecycle charts from this tree"
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" \
  -n kyverno --create-namespace --wait --timeout 10m > "$W/kyverno.log" 2>&1 \
  && pass "kyverno installed" || { fail "kyverno"; tail -20 "$W/kyverno.log"; exit 1; }
helm install authn-crds oci://ghcr.io/krateo-platformops/charts/authn-crds --version "$AUTHN_CRDS_VERSION" -n "$KNS" --wait > "$W/authn.log" 2>&1 \
  && pass "authn-crds $AUTHN_CRDS_VERSION" || { fail "authn-crds"; tail -20 "$W/authn.log"; exit 1; }
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"; sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
helm install il-crds "$W/identity-lifecycle-crds" -n "$KNS" --wait > "$W/crds.log" 2>&1 \
  && pass "CRD chart installed" || { fail "CRD chart"; cat "$W/crds.log"; exit 1; }
cat > "$W/base.yaml" <<EOF
# This run does not join anyone: an AccessRequest approved against the identity provider joins its group through a
# GroupMembership, which needs the KOG configurationRef to render. keycloak-config-kog is not installed here (the
# GroupMembership controller waits for its kind), and nothing here is approved against a membership.
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
image:
  repository: "${IMAGE%%:*}"
  tag: "${IMAGE#*:}"
  pullPolicy: Never
accessRequest:
  enabled: true
  namespace: $NS
  keycloak:
    url: http://$KCHOST
    realm: krateo
    issuer: http://$KCHOST/realms/krateo
    clientId: identity-lifecycle
    clientSecretRef:
      name: $SN
      key: $SK
  authn:
    url: http://authn-internal.$KNS.svc.cluster.local:8090
    namespace: $KNS
  confirmation:
    linkBaseUrl: https://cmp.e2e.invalid/request-access/confirm
  smtp:
    mode: plain
    host: smtp.e2e.invalid
    port: 1025
    mailbox: noreply@e2e.example.invalid
EOF
cat > "$W/acr.yaml" <<EOF
agentClientRequests:
  enabled: true
  interval: 1m
  kog:
    configurationRef:
      name: keycloak-admin
      namespace: $KNS
EOF
cp "$W/acr.yaml" "$W/acr-verified.yaml"
sed -i.bak 's/^  kog:$/  kog:\n    crdVerified: true/' "$W/acr-verified.yaml"
expect "$(kubectl get crd "$CRD" 2>&1 | grep -c 'not found')" 1 "the KeycloakClientEnablement CRD is absent"
expect "$(kubectl get crd -o name | grep -c 'keycloak.ogen.krateo.io')" 0 "no keycloak.ogen.krateo.io CRD at all"

step "control. ACR disabled: the controller reconciles an AccessRequest"
helm install il "$W/identity-lifecycle" -n "$KNS" -f "$W/base.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 \
  && pass "chart installed (agentClientRequests disabled)" || { fail "chart install"; cat "$W/il.log"; diagnose; exit 1; }
waitFor 240 quota_ready && pass "the AccessRequest quota's status is computed: $(kubectl -n $NS get resourcequota identity-lifecycle-access-requests -o jsonpath='{.status.used}')" \
  || fail "the quota's status was not computed"
P0=$(pod)
arreconciled ctl-1 "control"
echo "      pod $P0 restarts=$(restarts "$P0")"

step "arm 1 (chart). helm upgrade with agentClientRequests.enabled and crdVerified unset"
REV0=$(helm history il -n "$KNS" -o json | jq -r 'map(.revision)|max')
helm upgrade il "$W/identity-lifecycle" -n "$KNS" -f "$W/base.yaml" -f "$W/acr.yaml" > "$W/up1.log" 2>&1; RC=$?
[ "$RC" != 0 ] && pass "the upgrade FAILED (rc=$RC)" || fail "the upgrade succeeded without the CRD"
sed 's/^/      /' "$W/up1.log" | cut -c1-600
for want in "$CRD" "v1" "keycloak-config-kog >= 0.17.0" "agentClientRequests.kog.crdVerified=true"; do
  grep -qF -- "$want" "$W/up1.log" && pass "the message names '$want'" || fail "the message lacks '$want'"
done
expect "$(helm history il -n "$KNS" -o json | jq -r 'map(.revision)|max')" "$REV0" "the release revision is unchanged ($REV0)"
expect "$(helm status il -n "$KNS" -o json | jq -r .info.status)" deployed "the release is still deployed"
expect "$(pod)" "$P0" "the pod is the same ($P0)"
expect "$(restarts "$P0")" 0 "the pod has 0 restarts"

step "arm 2 (controller). helm upgrade with crdVerified=true, the CRD still absent"
helm upgrade il "$W/identity-lifecycle" -n "$KNS" -f "$W/base.yaml" -f "$W/acr-verified.yaml" --wait --timeout 5m > "$W/up2.log" 2>&1 \
  && pass "the upgrade succeeded (the chart's gate is overridden)" || { fail "the upgrade"; cat "$W/up2.log"; diagnose; }
kubectl -n "$KNS" get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].env}' | grep -q IDENTITY_LIFECYCLE_ACR_ENABLED \
  && pass "the controller runs with agentClientRequests enabled" || fail "agentClientRequests is not enabled in the Deployment"
P2=$(pod)
kubectl -n "$KNS" wait --for=condition=Ready "pod/$P2" --timeout=180s >/dev/null && pass "pod $P2 Ready" || fail "pod $P2 not Ready"
T0=$(date +%s); echo "      T0 $(date -u +%H:%M:%SZ)"
wait_to() { local t=$(( T0 + $1 )); local n; n=$(date +%s); [ "$t" -gt "$n" ] && sleep $((t-n)); }
for pt in 120 660; do
  wait_to $pt
  echo "--- T+${pt}s $(date -u +%H:%M:%SZ)"
  expect "$(pod)" "$P2" "T+${pt}s: still pod $P2"
  expect "$(restarts "$P2")" 0 "T+${pt}s: 0 restarts"
  expect "$(ready "$P2")" True "T+${pt}s: Ready"
  arreconciled "t$pt" "T+${pt}s"
done
wait_to 700
plog "$P2" | cut -c1-500 > "$W/log2.txt"
echo "--- the waiting line, last of $(grep -c 'AgentClientRequest controller waiting' "$W/log2.txt"):"; grep 'AgentClientRequest controller waiting' "$W/log2.txt" | tail -1
[ "$(grep 'AgentClientRequest controller waiting' "$W/log2.txt" | grep -c '"level":"ERROR"')" -ge 20 ] \
  && pass "the log carries the waiting ERROR, repeated every 30s ($(grep -c 'AgentClientRequest controller waiting' "$W/log2.txt") lines in ~12m)" \
  || fail "the waiting ERROR is missing or not repeated"
grep -q 'keycloak-config-kog >= 0.17.0' "$W/log2.txt" && pass "the ERROR says what to install" || fail "no install hint"
expect "$(acr_starts < "$W/log2.txt")" 0 "the AgentClientRequest controller never started"
expect "$(acr_workers < "$W/log2.txt")" 0 "no AgentClientRequest workers"
[ "$(ar_starts < "$W/log2.txt")" -ge 1 ] && pass "grep positive control: the AccessRequest controller's start line is found ($(ar_starts < "$W/log2.txt"))" || fail "grep positive control: no AccessRequest start line"
grep -q 'Cannot create controller manager' "$W/log2.txt" && fail "the manager failed to build" || pass "no manager construction failure"
expect "$(kubectl -n "$KNS" get deploy identity-lifecycle-controller -o jsonpath='{.status.conditions[?(@.type=="Progressing")].reason}')" NewReplicaSetAvailable "the Deployment is not past its progress deadline"
expect "$(kubectl -n "$KNS" get deploy identity-lifecycle-controller -o jsonpath='{.status.readyReplicas}')" 1 "1 ready replica after 11 minutes"

step "arm 3 (late arrival). keycloak-config-kog $KOG_VERSION installed: oasgen generates the CRD"
mint() { printf %s "$ADMINPW" | curl -sf --connect-to "$KCHOST:127.0.0.1:18180" "http://$KCHOST/realms/master/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password@-" | jq -j .access_token; }
A -X PUT "$KC/admin/realms/master" -d '{"accessTokenLifespan":86400}' >/dev/null
mint | kubectl -n "$KNS" create secret generic keycloak-admin-token --from-file=token=/dev/stdin >/dev/null && pass "keycloak-admin-token" || fail "keycloak-admin-token"
helm install oasgen-provider-crds oci://ghcr.io/krateo-platformops/charts/oasgen-provider-crds --version "$OASGEN_VERSION" -n "$KNS" --wait > "$W/oasgen-crds.log" 2>&1 \
  && pass "oasgen-provider-crds $OASGEN_VERSION" || { fail "oasgen-provider-crds"; tail -20 "$W/oasgen-crds.log"; exit 1; }
helm install oasgen-provider oci://ghcr.io/krateo-platformops/charts/oasgen-provider --version "$OASGEN_VERSION" -n "$KNS" \
  --set-string rdc.env.REST_CONTROLLER_RESYNC_INTERVAL=40s --wait --timeout 10m > "$W/oasgen.log" 2>&1 \
  && pass "oasgen-provider $OASGEN_VERSION" || { fail "oasgen-provider"; tail -20 "$W/oasgen.log"; exit 1; }
expect "$(kubectl get crd "$CRD" 2>&1 | grep -c 'not found')" 1 "the CRD is still absent before the KOG chart"
helm install keycloak-config-kog oci://ghcr.io/krateo-blueprints/charts/keycloak-config-kog --version "$KOG_VERSION" -n "$KNS" \
  --set "keycloak.baseUrl=http://$KCHOST" \
  --set auth.externalSecret.enabled=false \
  --set executionIdentity.enabled=false \
  --set restDefinitions.authenticationexecution.enabled=false \
  --set restDefinitions.serviceaccountrolemapping.enabled=false \
  --set restDefinitions.clientoptionalclientscope.enabled=false > "$W/kog.log" 2>&1 \
  && pass "keycloak-config-kog $KOG_VERSION installed" || { fail "keycloak-config-kog"; tail -20 "$W/kog.log"; exit 1; }
waitFor 300 kubectl get crd "$CRD" && pass "the KeycloakClientEnablement CRD is served" || { fail "no CRD"; diagnose; exit 1; }
T3=$(date +%s); echo "      CRD seen at $(date -u +%H:%M:%SZ)"
S3=0
for _ in $(seq 1 30); do
  [ "$(plog "$P2" | acr_starts)" -ge 1 ] && { S3=1; break; }; sleep 3
done
D3=$(( $(date +%s) - T3 ))
[ "$S3" = 1 ] && [ "$D3" -le 90 ] && pass "the AgentClientRequest controller started ${D3}s after the CRD appeared (<= 90s)" || fail "the AgentClientRequest controller did not start within 90s (${D3}s)"
waitFor 30 sh -c "kubectl -n $KNS logs $P2 2>&1 | grep '\"msg\":\"Starting workers\"' | grep -q '\"controller\":\"agentclientrequest\"'" \
  && pass "its workers started (the namespaced KOG cache synced)" || fail "no AgentClientRequest workers"
plog "$P2" | cut -c1-500 > "$W/log3.txt"
grep 'AgentClientRequest controller starting' "$W/log3.txt" | head -1
expect "$(grep -c '"msg":"AgentClientRequest controller starting' "$W/log3.txt")" 1 "the start is logged once at INFO"
expect "$(restarts "$P2")" 0 "restarts still 0"
expect "$(ready "$P2")" True "still Ready"
expect "$(pod)" "$P2" "still pod $P2"
grep -i 'forbidden\|failed to wait for caches\|Could not wait for Cache' "$W/log3.txt" | grep -i 'keycloakclientenablement\|agentclientrequest' | head -3 | sed 's/^/      /'
expect "$(grep -i 'forbidden\|failed to wait for caches\|Could not wait for Cache' "$W/log3.txt" | grep -ci 'keycloakclientenablement\|agentclientrequest')" 0 "no RBAC or cache-sync error on the kind"
arreconciled late-1 "after the start"

echo; echo "RESULT: $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
