#!/usr/bin/env bash
# Reactivation end to end on a disposable kind cluster: a UserLifecycle moved from Deactivated back to
# Active enables the account at a real Keycloak, and ONLY an account that UserLifecycle disabled.
#
#   usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> hack/e2e-reactivate.sh
#
# The controller is the image built from THIS tree, with this tree's chart and CRDs. Keycloak is real, the audit
# plane is real (OTLP/HTTP to an OpenTelemetry Collector that writes a file this script reads).
#
# Proves (PASS/FAIL lines):
#   1. Deactivated: the account is disabled, its session ended, the RoleBinding and the identity resource deleted,
#      and status.accountDisabledAt records the disable this UserLifecycle sent.
#   2. Set Active: the account is enabled again and the user signs in; the event IdentityProviderUserEnabled and
#      one reactivate.user audit record (success, put, the affected user) exist; status.accountDisabledAt is
#      cleared; further reconciles send nothing more (still one event, one record).
#   3. NOT restored: the RoleBinding and the identity resource that the deactivation deleted stay deleted, and the
#      session is not brought back. They come back from whoever owns them (e.g. the realm chart), not from here.
#   4. Controls: a user disabled by hand in Keycloak with an Active UserLifecycle that never disabled it stays
#      disabled; a user whose UserLifecycle was Active from creation is never touched.
#   5. UPGRADE: a UserLifecycle deactivated by the published release PRIOR_VERSION (which wrote no
#      status.accountDisabledAt), then the release upgraded to this tree, then set Active: nothing proves that
#      lifecycle disabled the account, so the account stays disabled, with AccountEnabled=False reason
#      NoDisableRecord, and no event or record.
#   6. No Forbidden in the controller logs.
#   7. A person with a password AND a code app (TOTP), one online and one offline session (the runbook of new
#      administrators: Deactivated then Active ends ALL the person's sessions): Deactivated reaches Revoked; then
#      Active: the account is enabled, the SAME code app credential is still there, the old online and offline
#      refresh tokens are refused (before and after), the same password with a code from the same app signs in, the
#      password alone does not, no group membership is left (none before), and the deactivate.user and
#      reactivate.user audit records exist.
# Secrets are generated per run, live only in variables and in the kind cluster, and are never printed.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
: "${IL_IMAGE:?the controller image loaded into the cluster (repository:tag)}"
KC_IMAGE="${KC_IMAGE:-quay.io/keycloak/keycloak:26.6.3}"
KC_READY_SECONDS="${KC_READY_SECONDS:-900}"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
PF_PORT=18091
# The release that predates status.accountDisabledAt: a UserLifecycle it deactivated is upgraded below.
PRIOR_VERSION="${PRIOR_VERSION:-0.16.0}"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/hack/audit-lines.sh"
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PF=""; trap '[ -n "$PF" ] && kill $PF 2>/dev/null; rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"; UPW="$(openssl rand -hex 12)Aa1!"

diagnose() {
  echo "--- diagnostics (krateo-system)"
  kubectl -n krateo-system get deploy,pods -o wide 2>&1 | head -20
  kubectl -n krateo-system get events --sort-by=.lastTimestamp 2>&1 | tail -15
  kubectl -n krateo-system logs deploy/identity-lifecycle-controller --tail=60 2>&1 | tail -60
  kubectl get userlifecycles -o yaml 2>&1 | head -120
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
A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"luigi.verdi\",\"enabled\":true,\"email\":\"luigi.verdi@example.invalid\",\"emailVerified\":true,\"firstName\":\"Luigi\",\"lastName\":\"Verdi\",\"credentials\":[{\"type\":\"password\",\"value\":\"$UPW\",\"temporary\":false}]}"
for u in anna.bianchi carla.neri sara.gialli; do
  A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"$u\",\"enabled\":true,\"email\":\"$u@example.invalid\",\"emailVerified\":true,\"credentials\":[{\"type\":\"password\",\"value\":\"$UPW\",\"temporary\":false}]}"
done
# A public client that may sign users in with the password grant: the way the fixture opens a session.
A -X POST "$KC/admin/realms/c4/clients" -d '{"clientId":"e2e-app","publicClient":true,"directAccessGrantsEnabled":true}'
# A failed read prints <read failed>, never an empty string that would pass as "0".
enabled() { local v; v=$(A "$KC/admin/realms/c4/users?username=$1&exact=true" | jq -r '.[0].enabled'); echo "${v:-<read failed>}"; }
sessions() { local id n; id=$(A "$KC/admin/realms/c4/users?username=$1&exact=true" | jq -r '.[0].id') || { echo "<read failed>"; return; }
  n=$(A "$KC/admin/realms/c4/users/$id/sessions" | jq 'length') && echo "$n" || echo "<read failed>"; }
login() { curl -sf -o /dev/null "$KC/realms/c4/protocol/openid-connect/token" -d grant_type=password -d client_id=e2e-app -d "username=$1" --data-urlencode "password=$UPW"; }
expect "$(enabled mario.rossi)" "true" "mario.rossi exists and is enabled"
expect "$(enabled luigi.verdi)" "true" "luigi.verdi (control) exists and is enabled"
login mario.rossi && login luigi.verdi
expect "$(sessions mario.rossi)" "1" "mario.rossi has a session before deactivation"
expect "$(sessions luigi.verdi)" "1" "luigi.verdi (control) has a session before deactivation"

step "3. Grants to de-provision (and a control)"
kubectl create ns tenant-a >/dev/null 2>&1
for u in mario.rossi luigi.verdi; do
  kubectl -n tenant-a create rolebinding "view-${u%%.*}" --clusterrole=view --user="$u" >/dev/null
done
# An identity custom resource per user, the shape a service adapter owns: matched by the
# identity.krateo.io/user label and deleted on deactivation.
kubectl apply -f - >/dev/null <<EOF
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: grants.e2e.krateo.io}
spec:
  group: e2e.krateo.io
  scope: Namespaced
  names: {kind: Grant, listKind: GrantList, plural: grants, singular: grant}
  versions:
    - name: v1alpha1
      served: true
      storage: true
      schema:
        openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}
EOF
kubectl wait --for=condition=Established crd/grants.e2e.krateo.io --timeout=60s >/dev/null
for u in mario.rossi luigi.verdi; do
  kubectl -n tenant-a apply -f - >/dev/null <<EOF
apiVersion: e2e.krateo.io/v1alpha1
kind: Grant
metadata:
  name: ${u%%.*}
  labels: {identity.krateo.io/user: $u}
EOF
done
kubectl create ns krateo-system >/dev/null 2>&1
kubectl -n krateo-system create secret generic identity-lifecycle-idp --from-literal=clientSecret="$CS" >/dev/null

step "3b. OTLP sink: an OpenTelemetry Collector (OTLP/HTTP in, file out) in namespace idp"
# The reader container shares the volume and only cats the file: the collector image has no shell.
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ConfigMap
metadata: {name: otel-config}
data:
  config.yaml: |
    receivers:
      otlp:
        protocols:
          http:
            endpoint: 0.0.0.0:4318
    exporters:
      file/logs:
        path: /data/logs.json
        flush_interval: 1s
      debug:
        verbosity: basic
    service:
      pipelines:
        logs:
          receivers: [otlp]
          exporters: [file/logs]
        traces:
          receivers: [otlp]
          exporters: [debug]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: otel}
spec:
  selector: {matchLabels: {app: otel}}
  template:
    metadata: {labels: {app: otel}}
    spec:
      volumes:
        - {name: data, emptyDir: {}}
        - {name: config, configMap: {name: otel-config}}
      containers:
        - name: collector
          image: $OTEL_IMAGE
          args: [--config=/etc/otel/config.yaml]
          ports: [{containerPort: 4318}]
          volumeMounts:
            - {name: data, mountPath: /data}
            - {name: config, mountPath: /etc/otel}
        - name: reader
          image: $READER_IMAGE
          command: [sleep, "86400"]
          volumeMounts:
            - {name: data, mountPath: /data}
---
apiVersion: v1
kind: Service
metadata: {name: otel}
spec: {selector: {app: otel}, ports: [{port: 4318, targetPort: 4318}]}
EOF
kubectl -n idp rollout status deploy/otel --timeout=300s >/dev/null && pass "OTLP collector up" || { fail "OTLP collector"; kubectl -n idp describe pods -l app=otel 2>&1 | tail -20; exit 1; }

step "4. The prior release $PRIOR_VERSION (published charts), then this tree's chart, CRDs and image $IL_IMAGE"
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
REPO=${IL_IMAGE%:*}; TAG=${IL_IMAGE##*:}
common_values() { cat <<VALEOF
# The chart requires the KOG's configuration for GroupMemberships; this run writes none (it tests UserLifecycle).
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
identityProvider:
  secretNamespaces:
    - krateo-system
controller:
  pollInterval: 10s
identityResources:
  - apiGroup: e2e.krateo.io
    resources:
      - grants
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.idp.svc:4318
VALEOF
}
common_values > "$W/prior-values.yaml"
{ common_values; cat <<VALEOF
image:
  repository: $REPO
  tag: "$TAG"
  pullPolicy: Never
VALEOF
} > "$W/values.yaml"
helm install il-crds oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds --version "$PRIOR_VERSION" -n krateo-system --wait --timeout 2m > "$W/hc.log" 2>&1 \
  && pass "identity-lifecycle-crds $PRIOR_VERSION installed" || { fail "prior CRD chart install"; cat "$W/hc.log"; diagnose; exit 1; }
helm install il oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$PRIOR_VERSION" -n krateo-system -f "$W/prior-values.yaml" --wait --timeout 5m > "$W/h.log" 2>&1 \
  && pass "identity-lifecycle $PRIOR_VERSION installed" || { fail "prior chart install"; cat "$W/h.log"; diagnose; exit 1; }

ul() { # ul <name> <username> <state>
  cat <<ULEOF
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata: {name: $1}
spec:
  username: $2
  state: $3
  targetNamespaces: [tenant-a]
  identityResources:
    - {group: e2e.krateo.io, version: v1alpha1, resource: grants, namespace: tenant-a}
  identityProvider:
    type: keycloak
    baseURL: http://keycloak.idp.svc:8080
    realm: c4
    clientID: identity-lifecycle
    clientSecretRef: {name: identity-lifecycle-idp, namespace: krateo-system, key: clientSecret}
ULEOF
}
phase() { kubectl get userlifecycle "$1" -o jsonpath='{.status.phase}'; }
disabledAt() { kubectl get userlifecycle "$1" -o jsonpath='{.status.accountDisabledAt}'; }
setstate() { kubectl patch userlifecycle "$1" --type merge -p "{\"spec\":{\"state\":\"$2\"}}" >/dev/null; }
ev_count() { kubectl get events -A --field-selector "involvedObject.kind=UserLifecycle,involvedObject.name=$1" -o jsonpath='{range .items[*]}{.reason}{"\n"}{end}' 2>/dev/null | grep -cx "$2" | tr -d ' '; }
audit_records() {
  kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}), body: (.body.stringValue // "")}]'
}
nrec() { audit_records | jq --arg act "$1" --arg u "$2" '[.[] | select(.a["krateo.action"] == $act and .a["krateo.audit.affected_user.name"] == $u)] | length'; }

step "4b. sara.gialli is deactivated by $PRIOR_VERSION (no status.accountDisabledAt exists there), then the release is upgraded to this tree"
ul sara-gialli sara.gialli Deactivated | kubectl apply -f - >/dev/null
waitFor 120 sh -c '[ "$(kubectl get userlifecycle sara-gialli -o jsonpath={.status.phase})" = Deprovisioned ]' && pass "$PRIOR_VERSION: sara-gialli Deprovisioned" || fail "sara phase: $(phase sara-gialli)"
expect "$(enabled sara.gialli)" "false" "$PRIOR_VERSION disabled sara's account"
expect "$(disabledAt sara-gialli)" "" "no accountDisabledAt on a lifecycle $PRIOR_VERSION deactivated"
helm upgrade il-crds "$W/identity-lifecycle-crds" -n krateo-system --wait --timeout 2m > "$W/hc-up.log" 2>&1 \
  && pass "identity-lifecycle-crds upgraded to this tree" || { fail "CRD chart upgrade"; cat "$W/hc-up.log"; diagnose; exit 1; }
helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/values.yaml" --wait --timeout 5m > "$W/h-up.log" 2>&1 \
  && pass "identity-lifecycle upgraded to this tree" || { fail "chart upgrade"; cat "$W/h-up.log"; diagnose; exit 1; }
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "$IL_IMAGE" "the controller runs this tree's image"
sleep 30
expect "$(enabled sara.gialli)" "false" "after the upgrade sara is still disabled (Deactivated: nothing enabled)"
setstate sara-gialli Active
waitFor 60 sh -c '[ "$(kubectl get userlifecycle sara-gialli -o jsonpath={.status.phase})" = Active ]' && pass "sara-gialli is Active" || fail "sara phase: $(phase sara-gialli)"
waitFor 30 sh -c '[ "$(kubectl get userlifecycle sara-gialli -o jsonpath="{.status.conditions[?(@.type==\"AccountEnabled\")].reason}")" = NoDisableRecord ]' && pass "sara: AccountEnabled=False reason NoDisableRecord (nothing proves this lifecycle disabled the account)" || fail "sara conditions: $(kubectl get userlifecycle sara-gialli -o jsonpath='{.status.conditions[*].type}/{.status.conditions[*].reason}')"
expect "$(kubectl get userlifecycle sara-gialli -o jsonpath='{.status.conditions[?(@.type=="AccountEnabled")].status}')" "False" "sara: the condition is False"
sleep 30
expect "$(enabled sara.gialli)" "false" "sara's account, disabled by $PRIOR_VERSION, stays disabled (it is not guessed to be ours)"
expect "$(ev_count sara-gialli IdentityProviderUserEnabled)" "0" "no IdentityProviderUserEnabled for sara"

step "5. Controls: carla is Active from creation; anna is disabled by hand, with an Active UserLifecycle"
ANNA_ID="$(A "$KC/admin/realms/c4/users?username=anna.bianchi&exact=true" | jq -r '.[0].id')"
A -X PUT "$KC/admin/realms/c4/users/$ANNA_ID" -d '{"enabled":false}'
expect "$(enabled anna.bianchi)" "false" "anna.bianchi disabled by hand in Keycloak (not by a UserLifecycle)"
ul anna-bianchi anna.bianchi Active | kubectl apply -f - >/dev/null
ul carla-neri carla.neri Active | kubectl apply -f - >/dev/null
waitFor 60 sh -c '[ "$(kubectl get userlifecycle carla-neri -o jsonpath={.status.phase})" = Active ]' && pass "the Active UserLifecycles are reconciled" || fail "carla phase: $(phase carla-neri)"

step "6. Deactivate mario.rossi"
ul mario-rossi mario.rossi Deactivated | kubectl apply -f - >/dev/null
waitFor 120 sh -c '[ "$(kubectl get userlifecycle mario-rossi -o jsonpath={.status.phase})" = Deprovisioned ]' \
  && pass "UserLifecycle reached Deprovisioned" || fail "UserLifecycle phase: $(phase mario-rossi)"
expect "$(enabled mario.rossi)" "false" "mario's account disabled"
expect "$(sessions mario.rossi)" "0" "mario's sessions ended (1 -> 0)"
expect "$(kubectl -n tenant-a get rolebinding view-mario -o name 2>/dev/null)" "" "mario's RoleBinding deleted"
expect "$(kubectl -n tenant-a get grants.e2e.krateo.io mario -o name 2>/dev/null)" "" "mario's identity resource deleted"
expect "$(disabledAt mario-rossi | grep -c 'Z$' | tr -d ' ')" "1" "status.accountDisabledAt records the disable this UserLifecycle sent"
login mario.rossi && fail "a disabled account signs in" || pass "a disabled account does not sign in"
expect "$(ev_count mario-rossi IdentityProviderUserEnabled)" "0" "no IdentityProviderUserEnabled while Deactivated"

step "7. Set mario.rossi Active"
setstate mario-rossi Active
waitFor 60 sh -c '[ "$(kubectl get userlifecycle mario-rossi -o jsonpath={.status.phase})" = Active ]' && pass "UserLifecycle is Active" || fail "phase: $(phase mario-rossi)"
waitFor 60 sh -c '[ -z "$(kubectl get userlifecycle mario-rossi -o jsonpath={.status.accountDisabledAt})" ]' && pass "status.accountDisabledAt cleared" || fail "status.accountDisabledAt still set"
expect "$(enabled mario.rossi)" "true" "mario's account enabled again"
login mario.rossi && pass "mario signs in again" || fail "mario cannot sign in"
expect "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.conditions[?(@.type=="AccountEnabled")].status}')" "True" "condition AccountEnabled is True"
# repeated reconciles of Active do nothing more: wait several poll intervals
sleep 45
expect "$(ev_count mario-rossi IdentityProviderUserEnabled)" "1" "event IdentityProviderUserEnabled emitted exactly once"
for _ in $(seq 1 30); do [ "$(nrec reactivate.user mario.rossi)" -ge 1 ] && break; sleep 2; done
expect "$(nrec reactivate.user mario.rossi)" "1" "OTLP: exactly one reactivate.user AuditEvent for mario.rossi after repeated reconciles"
REC="$(audit_records | jq -c '[.[] | select(.a["krateo.action"] == "reactivate.user")][0]')"
expect "$(printf '%s' "$REC" | jq -r '.a["krateo.audit.outcome"] + " " + .a["krateo.audit.verb"] + " " + .a["http.request.method"] + " " + .body')" "success put PUT account enabled" "OTLP: the record is success / put / PUT / account enabled"
expect "$(printf '%s' "$REC" | jq -r '.a["krateo.audit.cause_ref.uid"]')" "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.metadata.uid}')" "OTLP: cause_ref.uid is the UserLifecycle's uid"

step "8. Not restored"
expect "$(kubectl -n tenant-a get rolebinding view-mario -o name 2>/dev/null)" "" "mario's RoleBinding stays deleted (not restored)"
expect "$(kubectl -n tenant-a get grants.e2e.krateo.io mario -o name 2>/dev/null)" "" "mario's identity resource stays deleted (not restored)"
expect "$(sessions mario.rossi)" "1" "mario has one session: the one his sign-in just opened (the old one is not brought back)"

step "9. Controls"
expect "$(enabled anna.bianchi)" "false" "anna, disabled by someone else, with an Active UserLifecycle, stays disabled"
expect "$(disabledAt anna-bianchi)" "" "anna's UserLifecycle never recorded a disable"
expect "$(enabled carla.neri)" "true" "carla (Active from creation) untouched"
expect "$(enabled luigi.verdi)" "true" "luigi (no UserLifecycle) untouched"
expect "$(kubectl -n tenant-a get rolebinding view-luigi -o name 2>/dev/null)" "rolebinding.rbac.authorization.k8s.io/view-luigi" "luigi's RoleBinding untouched"
expect "$(nrec reactivate.user anna.bianchi)$(nrec reactivate.user carla.neri)$(nrec reactivate.user luigi.verdi)$(nrec reactivate.user sara.gialli)" "0000" "OTLP: no reactivate.user record for the controls"
expect "$(ev_count anna-bianchi IdentityProviderUserEnabled)$(ev_count carla-neri IdentityProviderUserEnabled)" "00" "no IdentityProviderUserEnabled event for the controls"
expect "$(audit_records | jq '[.[] | select(.a["krateo.audit.incomplete"] != null)] | length')" "0" "OTLP: no record is marked incomplete"

step "10. Deactivate again: the second deactivation records its own disable"
setstate mario-rossi Deactivated
waitFor 60 sh -c '[ "$(kubectl get userlifecycle mario-rossi -o jsonpath={.status.phase})" = Deprovisioned ]' && pass "Deprovisioned again" || fail "phase: $(phase mario-rossi)"
expect "$(enabled mario.rossi)" "false" "mario's account disabled again"
expect "$(disabledAt mario-rossi | grep -c 'Z$' | tr -d ' ')" "1" "status.accountDisabledAt recorded again"


step "11. A person with a password AND a code app, an online and an offline session: Deactivated, then Active"
# TOTP (RFC 6238, SHA1, 6 digits, 30 s), the key being the raw bytes of the seed as Keycloak stores them. Keycloak
# refuses a code reused in its window, so every sign-in gets a code from a window not used before.
LAST_STEP=0
totp_code() { # <seed> <time step>
  local key mac off
  key=$(printf '%s' "$1" | od -An -tx1 | tr -d ' \n')
  mac=$(printf "$(printf '%016x' "$2" | sed 's/../\\x&/g')" | openssl dgst -sha1 -mac HMAC -macopt "hexkey:$key" | awk '{print $NF}')
  off=$(( 16#${mac:39:1} ))
  printf '%06d' $(( (16#${mac:off*2:8} & 0x7fffffff) % 1000000 ))
}
next_otp() { # sets OTP
  local now st; now=$(date +%s); st=$(( now / 30 ))
  if (( st <= LAST_STEP )); then sleep $(( (LAST_STEP + 1) * 30 - now + 1 )); st=$(( $(date +%s) / 30 )); fi
  LAST_STEP=$st; OTP=$(totp_code "$SEED" "$st")
}
SEED="$(openssl rand -hex 10)"
A -X POST "$KC/admin/realms/c4/users" -d "$(jq -nc --arg p "$UPW" --arg seed "$SEED" '{username:"giulia.blu",enabled:true,email:"giulia.blu@example.invalid",emailVerified:true,firstName:"Giulia",lastName:"Blu",credentials:[{type:"password",value:$p,temporary:false},{type:"otp",userLabel:"e2e",secretData:({value:$seed}|tojson),credentialData:({subType:"totp",digits:6,counter:0,period:30,algorithm:"HmacSHA1"}|tojson)}]}')"
GID="$(A "$KC/admin/realms/c4/users?username=giulia.blu&exact=true" | jq -r '.[0].id')"
APPID="$(A "$KC/admin/realms/c4/clients?clientId=e2e-app" | jq -r '.[0].id')"
otp_id() { A "$KC/admin/realms/c4/users/$GID/credentials" | jq -r '[.[] | select(.type=="otp")][0].id // "<none>"'; }
ngroups() { A "$KC/admin/realms/c4/users/$GID/groups" | jq 'length'; }
# tokens ARGS...: calls the token endpoint; the status is in $TOKSTATUS and the body in $TOKBODY (no command
# substitution: the OTP window bookkeeping in next_otp must survive the call).
tokens() { local out; out=$(curl -s -w '\n%{http_code}' "$KC/realms/c4/protocol/openid-connect/token" -d client_id=e2e-app "$@"); TOKSTATUS=${out##*$'\n'}; TOKBODY=${out%$'\n'*}; }
signin() { next_otp; tokens -d grant_type=password -d username=giulia.blu --data-urlencode "password=$UPW" -d "totp=$OTP" "$@"; }
refresh() { tokens -d grant_type=refresh_token --data-urlencode "refresh_token=$1"; REFRESHSTATUS=$TOKSTATUS; }

CODEAPP_BEFORE="$(otp_id)"
[ "$CODEAPP_BEFORE" != "<none>" ] && pass "giulia has a code app credential" || fail "no code app credential was created"
tokens -d grant_type=password -d username=giulia.blu --data-urlencode "password=$UPW" >/dev/null
[ "$TOKSTATUS" != 200 ] && pass "the password alone does not sign her in (the code app is required)" || fail "the password alone signed her in: the fixture proves nothing about the code app"
signin; ONLINE_RT="$(printf '%s' "$TOKBODY" | jq -r '.refresh_token // empty')"
expect "$TOKSTATUS" "200" "giulia signs in with her password and a code (an online session)"
signin -d scope=offline_access; OFFLINE_RT="$(printf '%s' "$TOKBODY" | jq -r '.refresh_token // empty')"
expect "$TOKSTATUS" "200" "giulia signs in again with scope offline_access (an offline session)"
[ -n "$ONLINE_RT" ] && [ -n "$OFFLINE_RT" ] && [ "$ONLINE_RT" != "$OFFLINE_RT" ] && pass "two different refresh tokens" || fail "refresh tokens: online '${ONLINE_RT:+set}', offline '${OFFLINE_RT:+set}'"
refresh "$ONLINE_RT"; expect "$REFRESHSTATUS" "200" "the online refresh token works before"
refresh "$OFFLINE_RT"; expect "$REFRESHSTATUS" "200" "the offline refresh token works before"
expect "$(A "$KC/admin/realms/c4/users/$GID/offline-sessions/$APPID" | jq 'length')" "1" "giulia has one offline session"
expect "$(ngroups)" "0" "giulia is in no group before"

ul giulia-blu giulia.blu Active | kubectl apply -f - >/dev/null
waitFor 60 sh -c '[ "$(kubectl get userlifecycle giulia-blu -o jsonpath={.status.phase})" = Active ]' && pass "giulia's UserLifecycle is Active" || fail "giulia phase: $(phase giulia-blu)"
setstate giulia-blu Deactivated
waitFor 120 sh -c '[ "$(kubectl get userlifecycle giulia-blu -o jsonpath={.status.sessionsRevocation})" = Revoked ]' \
  && pass "giulia: sessionsRevocation is Revoked" || fail "giulia sessionsRevocation: '$(kubectl get userlifecycle giulia-blu -o jsonpath='{.status.sessionsRevocation}')'"
expect "$(phase giulia-blu)" "Deprovisioned" "giulia's UserLifecycle is Deprovisioned"
expect "$(enabled giulia.blu)" "false" "giulia's account is disabled"
expect "$(sessions giulia.blu)" "0" "giulia has no online session"
expect "$(A "$KC/admin/realms/c4/users/$GID/offline-sessions/$APPID" | jq 'length')" "0" "giulia has no offline session"
{ refresh "$ONLINE_RT"; [ "$REFRESHSTATUS" != 200 ]; } && pass "the old online refresh token is refused while Deactivated" || fail "the old online refresh token still works"
{ refresh "$OFFLINE_RT"; [ "$REFRESHSTATUS" != 200 ]; } && pass "the old offline refresh token is refused while Deactivated" || fail "the old offline refresh token still works"

setstate giulia-blu Active
waitFor 60 sh -c '[ "$(kubectl get userlifecycle giulia-blu -o jsonpath={.status.phase})" = Active ]' && pass "giulia is Active again" || fail "giulia phase: $(phase giulia-blu)"
expect "$(enabled giulia.blu)" "true" "giulia's account is enabled again"
expect "$(otp_id)" "$CODEAPP_BEFORE" "the same code app credential is still there (same id)"
{ refresh "$ONLINE_RT"; [ "$REFRESHSTATUS" != 200 ]; } && pass "the old online refresh token stays refused after Active" || fail "the old online refresh token works after Active"
{ refresh "$OFFLINE_RT"; [ "$REFRESHSTATUS" != 200 ]; } && pass "the old offline refresh token stays refused after Active" || fail "the old offline refresh token works after Active"
tokens -d grant_type=password -d username=giulia.blu --data-urlencode "password=$UPW" >/dev/null
[ "$TOKSTATUS" != 200 ] && pass "after Active the password alone still does not sign her in" || fail "after Active the password alone signs her in"
signin
expect "$TOKSTATUS" "200" "the same password with a code from the same app signs her in"
expect "$(ngroups)" "0" "no group membership is left (none before)"
for _ in $(seq 1 30); do [ "$(nrec deactivate.user giulia.blu)" -ge 1 ] && [ "$(nrec reactivate.user giulia.blu)" -ge 1 ] && break; sleep 2; done
expect "$(nrec deactivate.user giulia.blu)" "1" "OTLP: one deactivate.user record for giulia"
expect "$(nrec reactivate.user giulia.blu)" "1" "OTLP: one reactivate.user record for giulia"

if CTRL_LOGS="$(kubectl -n krateo-system logs deploy/identity-lifecycle-controller --all-containers --tail=-1 2>&1)" && [ -n "$CTRL_LOGS" ]; then
  expect "$(printf '%s\n' "$CTRL_LOGS" | grep -ci forbidden)" "0" "no Forbidden in the controller logs"
else
  fail "controller logs unreadable"
fi

echo
[ "$FAILS" -gt 0 ] && { echo "$FAILS check(s) failed"; diagnose; exit 1; }
echo "ALL PASS"
