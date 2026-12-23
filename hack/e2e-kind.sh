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
#   - deactivating a user disables the account at Keycloak, ends the user's sessions (one is
#     opened first, so the count goes 1 -> 0), deletes the RoleBinding and the identity custom
#     resource bound to the user, and records the Kubernetes Events of the audit trail
#     (IdentityProviderUserDisabled, BackChannelLogoutFired, GrantRevoked, IdentityDeprovisioned);
#     a control user (account, session, RoleBinding, identity resource) is untouched and has no event;
#   - the durable audit trail: the controller runs with OTEL_ENABLED and exports to an in-cluster
#     OpenTelemetry Collector (OTLP/HTTP in, file out); exactly one AuditEvent per write for the
#     deactivated user (4: account disabled, sessions revoked, grant revoked, identity deleted),
#     none for the control, each with the attributes the audit store joins on;
#   - the controller logs no Forbidden.
# Secrets are generated per run, live only in variables and in the kind cluster, and are
# never printed.
set -uo pipefail
. "$(cd "$(dirname "$0")" && pwd)/audit-lines.sh"
VERSION="${1:?chart version}"
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
# Overridable: run it with the Keycloak version the target environment runs.
KC_IMAGE="${KC_IMAGE:-quay.io/keycloak/keycloak:26.0}"
# How long Keycloak may take to become ready. It is the Deployment's progressDeadlineSeconds
# too: `rollout status` gives up at the deadline (default 600s) whatever its own --timeout.
KC_READY_SECONDS="${KC_READY_SECONDS:-900}"
# The OTLP sink for the audit trail. Overridable like KC_IMAGE.
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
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
A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"luigi.verdi\",\"enabled\":true,\"email\":\"luigi.verdi@example.invalid\",\"emailVerified\":true,\"firstName\":\"Luigi\",\"lastName\":\"Verdi\",\"credentials\":[{\"type\":\"password\",\"value\":\"$UPW\",\"temporary\":false}]}"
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

step "4. The published chart ($VERSION), Secret read scoped to krateo-system"
CRDS_REF=(oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds --version "$VERSION")
if helm show chart "${CRDS_REF[@]}" >/dev/null 2>&1; then
  helm install il-crds "${CRDS_REF[@]}" -n krateo-system --wait --timeout 2m > "$W/hc.log" 2>&1 \
    && pass "identity-lifecycle-crds $VERSION installed first" || { fail "CRD chart install"; cat "$W/hc.log"; diagnose; exit 1; }
else
  echo "NOTE  no identity-lifecycle-crds $VERSION published (a release before the CRD chart): the CRD comes from the main chart's crds/"
fi
# groupMemberships off: this run has no keycloak-config-kog, and the chart refuses to render without its configurationRef.
cat > "$W/values.yaml" <<EOF
groupMemberships:
  enabled: false
identityProvider:
  secretNamespaces:
    - krateo-system
controller:
  pollInterval: 15s
identityResources:
  - apiGroup: e2e.krateo.io
    resources:
      - grants
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.idp.svc:4318
EOF
helm install il oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$VERSION" -n krateo-system \
  -f "$W/values.yaml" --wait --timeout 5m > "$W/h.log" 2>&1 \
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
  identityResources:
    - {group: e2e.krateo.io, version: v1alpha1, resource: grants, namespace: tenant-a}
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
expect "$(enabled mario.rossi)" "false" "Keycloak account disabled"
expect "$(enabled luigi.verdi)" "true" "control account (luigi) still enabled"
expect "$(sessions mario.rossi)" "0" "mario's sessions ended (1 -> 0)"
expect "$(sessions luigi.verdi)" "1" "control session (luigi) still present"
expect "$(kubectl -n tenant-a get rolebinding view-mario -o name 2>/dev/null)" "" "mario's RoleBinding deleted"
expect "$(kubectl -n tenant-a get rolebinding view-luigi -o name 2>/dev/null)" "rolebinding.rbac.authorization.k8s.io/view-luigi" "control RoleBinding (luigi) untouched"
expect "$(kubectl -n tenant-a get grants.e2e.krateo.io mario -o name 2>/dev/null)" "" "mario's identity resource deleted"
expect "$(kubectl -n tenant-a get grants.e2e.krateo.io luigi -o name 2>/dev/null)" "grant.e2e.krateo.io/luigi" "control identity resource (luigi) untouched"
# The audit trail the controller keeps in the cluster: one Kubernetes Event per step, on the
# UserLifecycle (userlifecycle.go reason constants). Its OTLP AuditEvent plane is off unless
# OTEL_ENABLED is set, so it is not checked here.
EV="$(kubectl get events -A --field-selector involvedObject.kind=UserLifecycle,involvedObject.name=mario-rossi -o jsonpath='{range .items[*]}{.reason}{"\t"}{.message}{"\n"}{end}' 2>&1)"
for r in IdentityProviderUserDisabled BackChannelLogoutFired GrantRevoked IdentityDeprovisioned; do
  expect "$(printf '%s\n' "$EV" | cut -f1 | grep -cx "$r" | tr -d ' ')" "1" "audit event $r emitted for mario-rossi"
done
expect "$(printf '%s\n' "$EV" | grep -c luigi)" "0" "no audit event names the control user (luigi)"

# The durable trail: the AuditEvent LogRecords the collector received. One jq program flattens
# each record to {trace id, attributes by key, raw text}. Only keys and non-sensitive values are
# printed: no tokens, no emails.
audit_records() {
  kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {t: (.traceId // ""), en: (.eventName // ""), raw: tostring, a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})}]'
}
AUD="[]"
for _ in $(seq 1 30); do
  AUD="$(audit_records)"
  [ "$(printf '%s' "$AUD" | jq '[.[] | select(.a["krateo.audit.affected_user.name"] == "mario.rossi")] | length' 2>/dev/null)" = 4 ] && break
  sleep 2
done
echo "records received: $(printf '%s' "$AUD" | jq length)"
printf '%s' "$AUD" | jq -r '.[] | "  action=\(.a["krateo.action"]) outcome=\(.a["krateo.audit.outcome"]) verb=\(.a["krateo.audit.verb"]) keys=\(.a | keys | join(","))"'
expect "$(printf '%s' "$AUD" | jq '[.[] | select(.a["krateo.audit.affected_user.name"] == "mario.rossi")] | length')" "4" "OTLP: 4 AuditEvents for mario.rossi"
expect "$(printf '%s' "$AUD" | jq -r '[.[] | select(.a["krateo.audit.affected_user.name"] == "mario.rossi") | .a["krateo.action"]] | sort | join(" ")')" \
  "deactivate.user revoke.binding revoke.identity session.logout" "OTLP: the four actions (deactivate.user, session.logout, revoke.binding, revoke.identity), one each"
# The resource the records are emitted under (the audit store's service name), and each record's
# attributes with their values (none is a secret: names, verbs, outcome, object references).
SVC="$(kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -rs '[.[] | .resourceLogs[]? | .resource.attributes[]? | select(.key == "service.name") | .value.stringValue] | unique | join(",")')"
expect "$SVC" "krateo-identity-lifecycle" "OTLP: resource service.name"
printf '%s' "$AUD" | jq -r '.[] | "  " + (.a["krateo.action"]) + ": " + (.a | del(.["krateo.action"]) | to_entries | map("\(.key)=\(.value)") | join(" "))'
# The pipeline keeps a record only when its log-record attribute event.name is exactly "audit"
# (and the LogRecord's own EventName, where the exporter output carries it, is "audit" too).
echo "  event.name values: $(printf '%s' "$AUD" | jq -r '[.[] | .a["event.name"]] | join(",")'); LogRecord EventName values: $(printf '%s' "$AUD" | jq -r '[.[] | (if .en == "" then "<not exposed>" else .en end)] | join(",")')"
expect "$(printf '%s' "$AUD" | jq '[.[] | select(.a["event.name"] == "audit")] | length')" "4" "OTLP: event.name attribute is exactly \"audit\" on all 4 records"
expect "$(printf '%s' "$AUD" | jq '[.[] | select(.en != "" and .en != "audit")] | length')" "0" "OTLP: no LogRecord EventName other than \"audit\""
expect "$(printf '%s' "$AUD" | jq '[.[] | select(.raw | contains("luigi"))] | length')" "0" "OTLP: zero AuditEvents name the control user (luigi)"
expect "$(printf '%s' "$AUD" | jq length)" "4" "OTLP: no other record (4 in all)"
# The attributes the audit store joins on (audit schema v1, writer class controller), on EVERY
# record: schema and event name, the actor (the controller's ServiceAccount) and its class, the
# affected user, the action and verb, the reconciled UserLifecycle (cause_ref, which joins the
# row to the request that wrote it), the HTTP method and status, the outcome; and the trace id.
# Per target: an external write names server.address and the status the IdP answered; a Kubernetes
# delete names its object (and carries no status code in 0.6.3).
UL_UID="$(kubectl get userlifecycle mario-rossi -o jsonpath='{.metadata.uid}')"
COMMON='["event.name","krateo.audit.schema_version","user.name","krateo.audit.actor_class","krateo.audit.affected_user.name","krateo.action","krateo.audit.verb","krateo.audit.outcome","http.request.method","krateo.audit.cause_ref.api_group","krateo.audit.cause_ref.api_version","krateo.audit.cause_ref.resource","krateo.audit.cause_ref.name","krateo.audit.cause_ref.uid","krateo.audit.cause_ref.generation"]'
IDP='["server.address","http.response.status_code"]'
KUBE='["krateo.audit.object_ref.api_version","krateo.audit.object_ref.resource","krateo.audit.object_ref.name","krateo.audit.object_ref.uid","k8s.namespace.name","krateo.audit.preview"]'
MISSING="$(printf '%s' "$AUD" | jq -r --argjson c "$COMMON" --argjson i "$IDP" --argjson k "$KUBE" '
  .[] | select(.a["krateo.audit.affected_user.name"] == "mario.rossi") as $r
  | ($r.a["krateo.action"]) as $act
  | ($c + (if ($act | startswith("revoke.")) then $k else $i end)) as $want
  | ($want | map(select(($r.a[.] // "") == "" and ($r.a[.] != false))) + (if $r.t == "" then ["traceId"] else [] end))
  | select(length > 0) | "\($act): \(join(","))"')"
expect "$MISSING" "" "OTLP: every record carries the join attributes (common + per-target) and a trace id"
expect "$(printf '%s' "$AUD" | jq -r '[.[] | .a["user.name"]] | unique | join(",")')" "system:serviceaccount:krateo-system:identity-lifecycle-controller" "OTLP: the actor is the controller's ServiceAccount"
expect "$(printf '%s' "$AUD" | jq -r '[.[] | .a["krateo.audit.cause_ref.uid"]] | unique | join(",")')" "$UL_UID" "OTLP: cause_ref.uid is the UserLifecycle's uid ($UL_UID)"
expect "$(printf '%s' "$AUD" | jq '[.[] | select(.a | has("krateo.audit.incomplete"))] | length')" "0" "OTLP: no record is marked incomplete"
expect "$(printf '%s' "$AUD" | jq '[.[] | select(.a["krateo.audit.outcome"] != "success")] | length')" "0" "OTLP: every record's outcome is success"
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
