#!/usr/bin/env bash
# The identity provider events reader end to end on a disposable kind cluster: every sign-in the provider stored
# is found in the audit trail, once, with its true time.
#
#   usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> hack/e2e-events.sh
#
# The reader is the image built from THIS tree, with this tree's chart. Keycloak is real, the audit plane is real
# (OTLP/HTTP to an OpenTelemetry Collector that writes a file on a volume this script reads). Two clients of one realm
# are signed in to, so that the realm's own events, not the controller's, are what is counted.
#
# Proves (PASS/FAIL lines), each as a count of DISTINCT event ids in Keycloak against the ids found in the received records:
#   1. BACKFILL: sign-ins made BEFORE the reader exists (two clients, successes and failures) are all in the records after
#      the first start, each with the time Keycloak stored (not the time of reading), and the reader said "backfill from".
#   2. LIVE: sign-ins made after it runs arrive, and no id is twice.
#   3. RESTART in the middle: sign-ins before, during and after a graceful restart of the reader: nothing missing, no id twice.
#   4. COLLECTOR AWAY: the collector is switched off, sign-ins are made, the reader is NOT restarted by its liveness probe, says
#      it is behind (metric), and when the collector is back every id is there.
#   5. CRASH: the reader pod is killed without grace in the middle of sign-ins: nothing missing (a duplicate is allowed
#      there and is only counted and printed, as the docs say).
#   5b. HELM: a `helm upgrade` in the middle and an uninstall + reinstall (same release name; the position object is kept) go on where
#      they were: nothing missing, no id twice, no backfill the second time.
#   5c. SESSION ID: the session id of a stored LOGIN equals the `sid` of the token of that sign-in (first sign-in, and a silent
#      sign-in to a second client); printed as equal / different, never the values. Brokered and step-up sign-ins are not covered here.
#   5d. OUTSIDE PROVIDER (a second realm of the same Keycloak): a person who signs in through it for the first time gets an account
#      (REGISTER with register_method broker), an existing person is linked (FEDERATED_IDENTITY_LINK), and removes the link
#      through the account API (REMOVE_FEDERATED_IDENTITY): each is in Keycloak and in the records, once, with the provider's alias,
#      the person's account, and never the person's id at the outside provider. The hash of a LOGIN's session id in the record is
#      compared with one computed here from the event's own session id.
#   6. PRIVACY: nothing typed by a person or secret-looking (the wrong password, the user names, the redirect address, the
#      client secret) appears in a record or in the reader's log.
#   7. No Forbidden in the reader's log.
#   12. TLS for internal connections, an option (identityProvider.caBundle): the realm over https with a private CA. COUNTER-CHECK first: without the
#      bundle nothing arrives and the log says the certificate is not trusted; with it the reader catches up, nothing missing, no id twice.
# Secrets are generated per run, live only in variables and in the kind cluster, and are never printed.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
: "${IL_IMAGE:?the reader image loaded into the cluster (repository:tag)}"
KC_IMAGE="${KC_IMAGE:-quay.io/keycloak/keycloak:26.8.3}"
KC_READY_SECONDS="${KC_READY_SECONDS:-900}"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
REALM=ev
NS=krateo-system
PF_PORT=18092
PM_PORT=19092
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/hack/audit-lines.sh"
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PIDS=()
trap 'for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"; UPW="$(openssl rand -hex 12)Aa1!"
# A value a person types that must never be written anywhere: the wrong password.
WRONGPW="TYPED-$(openssl rand -hex 8)-Zz9!"
# A name nobody has, typed at a sign-in: it must be in no record and no log. People are typed in upper case (Keycloak finds the account all
# the same): the record names the ACCOUNT, in its own spelling, so the typed spelling must be in no record.
NOBODY="TYPED-NOBODY-$(openssl rand -hex 4)"
typed() { printf '%s' "$1" | tr 'a-z' 'A-Z'; }

diagnose() {
  echo "--- diagnostics ($NS)"
  kubectl -n $NS get deploy,pods -o wide 2>&1 | head -20
  kubectl -n $NS get events --sort-by=.lastTimestamp 2>&1 | tail -15
  kubectl -n $NS logs deploy/identity-lifecycle-events --tail=60 2>&1 | tail -60
  kubectl -n idp get pods 2>&1 | head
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
kubectl -n idp rollout status deploy/keycloak --timeout="${KC_READY_SECONDS}s" >/dev/null && pass "keycloak up" || { fail "keycloak"; diagnose; exit 1; }
kubectl -n idp port-forward svc/keycloak $PF_PORT:8080 >/dev/null 2>&1 & PIDS+=($!)
KC=http://localhost:$PF_PORT
waitFor 30 curl -sf -o /dev/null "$KC/realms/master" || { fail "port-forward"; exit 1; }

step "2. Fixture: realm $REALM with stored events, two clients, three people, the reader's client"
# A fresh admin token per call: admin-cli tokens live 60s and this run lasts minutes.
tok() { curl -sf "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password=$ADMINPW" | jq -r .access_token; }
A() { curl -sf -H "Authorization: Bearer $(tok)" -H 'Content-Type: application/json' "$@"; }
# The realm is made through the admin API on purpose: no realm chart runs here that could put the stored event types back to its list.
A -X POST "$KC/admin/realms" -d '{"realm":"'$REALM'","enabled":true,"eventsEnabled":true,"eventsExpiration":86400,"enabledEventTypes":["LOGIN","LOGIN_ERROR","LOGOUT","LOGOUT_ERROR","CODE_TO_TOKEN_ERROR","UPDATE_CREDENTIAL","UPDATE_CREDENTIAL_ERROR","REGISTER","REGISTER_ERROR","FEDERATED_IDENTITY_LINK","FEDERATED_IDENTITY_LINK_ERROR","FEDERATED_IDENTITY_OVERRIDE_LINK","REMOVE_FEDERATED_IDENTITY"]}' || { fail "realm"; exit 1; }
for c in app-a app-b; do
  A -X POST "$KC/admin/realms/$REALM/clients" -d '{"clientId":"'$c'","publicClient":true,"directAccessGrantsEnabled":true,"redirectUris":["https://'$c'.example.com/cb"]}' || { fail "client $c"; exit 1; }
done
for u in ada bob cyd; do
  A -X POST "$KC/admin/realms/$REALM/users" -d '{"username":"'$u'.e2e","enabled":true,"email":"'$u'.e2e@example.com","emailVerified":true,"firstName":"'$u'","lastName":"E2e","credentials":[{"type":"password","value":"'$UPW'","temporary":false}]}' || { fail "user $u"; exit 1; }
done
# The reader's client: a service account holding exactly view-events and view-users, and the kc-admin-api scope.
A -X POST "$KC/admin/realms/$REALM/clients" -d '{"clientId":"identity-lifecycle-events","publicClient":false,"serviceAccountsEnabled":true,"standardFlowEnabled":false,"directAccessGrantsEnabled":false,"secret":"'$CS'"}' || { fail "reader client"; exit 1; }
CID=$(A "$KC/admin/realms/$REALM/clients?clientId=identity-lifecycle-events" | jq -r '.[0].id')
SA=$(A "$KC/admin/realms/$REALM/clients/$CID/service-account-user" | jq -r .id)
RM=$(A "$KC/admin/realms/$REALM/clients?clientId=realm-management" | jq -r '.[0].id')
ROLES=$(for r in view-events view-users; do A "$KC/admin/realms/$REALM/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/$REALM/users/$SA/role-mappings/clients/$RM" -d "$ROLES" && pass "the reader's service account holds view-events and view-users" || fail "role mapping"
SCOPE=$(A "$KC/admin/realms/$REALM/client-scopes" | jq -r '.[] | select(.name=="kc-admin-api") | .id')
if [ -n "$SCOPE" ]; then A -X PUT "$KC/admin/realms/$REALM/clients/$CID/default-client-scopes/$SCOPE" && pass "kc-admin-api is a default scope of the reader's client" || fail "default scope"; else echo "NOTE  no kc-admin-api scope in this Keycloak: the version does not need it"; fi

# signin <user> <client> [password]: a password-grant sign-in (a failure when the password is wrong). Returns nothing, the events are read back from Keycloak.
signin() { curl -s -o /dev/null "$KC/realms/$REALM/protocol/openid-connect/token" -d grant_type=password -d client_id="$2" -d "username=$(typed "$1").E2E" --data-urlencode "password=${3:-$UPW}"; }
signin_nobody() { curl -s -o /dev/null "$KC/realms/$REALM/protocol/openid-connect/token" -d grant_type=password -d client_id=app-a -d "username=$NOBODY" --data-urlencode "password=$UPW"; }
# kc_ids: the distinct ids of the realm's user events of the types this run makes, from Keycloak itself (the truth the records are counted against).
kc_json() { A "$KC/admin/realms/$REALM/events?max=100000&type=LOGIN&type=LOGIN_ERROR&type=REGISTER&type=FEDERATED_IDENTITY_LINK&type=REMOVE_FEDERATED_IDENTITY"; }
kc_ids() { kc_json | jq -r '.[].id' | sort -u; }
kc_n() { kc_ids | grep -c .; }
# badredirect: an authorization request whose redirect address is not registered: Keycloak stores a failed sign-in with
# no person and with the address (and a code in it) among its details. The address must never reach a record.
badredirect() { curl -s -o /dev/null -G "$KC/realms/$REALM/protocol/openid-connect/auth" --data-urlencode "client_id=app-a" -d response_type=code --data-urlencode "redirect_uri=https://evil.example.com/cb?code=PLANTED-REDIRECT"; }
batch() { # batch <n>: n sign-ins alternating people and clients, a wrong password on every fourth
  local i
  for i in $(seq 1 "$1"); do
    local u; u=$(echo ada bob cyd | tr ' ' '\n' | sed -n "$(( (i % 3) + 1 ))p")
    local c; c=$([ $((i % 2)) = 0 ] && echo app-a || echo app-b)
    if [ $((i % 4)) = 0 ]; then signin "$u" "$c" "$WRONGPW"; else signin "$u" "$c"; fi
    sleep 0.3
  done
  badredirect
  signin_nobody
}

step "3. Sign-ins BEFORE the reader exists (two clients, successes and failures, spread over time)"
batch 8; sleep 2; batch 8
BEFORE=$(kc_n)
[ "$BEFORE" -ge 16 ] && pass "Keycloak stored $BEFORE sign-in events before the reader exists" || { fail "Keycloak stored $BEFORE events, want >= 16"; exit 1; }

step "4. The audit plane: an OpenTelemetry Collector (OTLP/HTTP in, file out, on a volume that survives a stop)"
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: otel-data}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 1Gi}}
---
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
        append: true
    service:
      pipelines:
        logs:
          receivers: [otlp]
          exporters: [file/logs]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: otel}
spec:
  strategy: {type: Recreate}
  selector: {matchLabels: {app: otel}}
  template:
    metadata: {labels: {app: otel}}
    spec:
      volumes:
        - {name: data, persistentVolumeClaim: {claimName: otel-data}}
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

# The records the reader wrote: one JSON object per line of the collector's file, read line by line (audit_lines).
raw() { kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines; }
records() {
  raw | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {t: ((.timeUnixNano // "0") | tonumber), a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}), body: (.body.stringValue // "")}]'
}
# The idp.signin records of this realm.
rec_ids() { records | jq -r '[.[] | select(.a["krateo.audit.source_event.id"] != null)] | .[].a["krateo.audit.source_event.id"]'; }
rec_distinct() { rec_ids | sort -u | grep -c .; }
rec_total() { rec_ids | grep -c .; }
# wait until the distinct ids of the records equal Keycloak's (or the time is up); prints the last two counts.
settle() { local t=$1 i=0 k r; while :; do k=$(kc_n); r=$(rec_distinct); [ "$k" = "$r" ] && [ "$k" -gt 0 ] && break; [ "$i" -ge "$t" ] && break; sleep 3; i=$((i+3)); done; echo "$k $r"; }
missing() { comm -23 <(kc_ids) <(rec_ids | sort -u) | grep -c .; }
dups() { rec_ids | sort | uniq -d | grep -c .; }

step "5. Install the reader (this tree's chart and image), AFTER the sign-ins above"
kubectl create ns $NS >/dev/null 2>&1
kubectl -n $NS create secret generic events-idp --from-literal=clientSecret="$CS" >/dev/null
rm -rf "$W/chart" "$W/crds"; cp -R "$ROOT/helm/identity-lifecycle" "$W/chart"; cp -R "$ROOT/helm/identity-lifecycle-crds" "$W/crds"
sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g; s/APP_VERSION/0.0.0-e2e/g' "$W/chart/Chart.yaml" "$W/chart/values.yaml" "$W/crds/Chart.yaml" "$W/crds/values.yaml" 2>/dev/null
cat > "$W/values.yaml" <<YAML
image:
  repository: ${IL_IMAGE%:*}
  tag: "${IL_IMAGE##*:}"
  pullPolicy: Never
groupMemberships:
  enabled: false
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.idp.svc:4318
eventsReader:
  enabled: true
  poll: 5s
  overlap: 1m
  behindAfter: 1m
  maxAgeDays: 3
  realms:
    - realm: $REALM
      url: http://keycloak.idp.svc:8080
      clientId: identity-lifecycle-events
      clientSecretRef:
        name: events-idp
        key: clientSecret
YAML
helm install il-crds "$W/crds" -n $NS --wait > "$W/crds.log" 2>&1 && pass "identity-lifecycle-crds" || { fail "crds chart: $(tail -3 "$W/crds.log")"; exit 1; }
helm install il "$W/chart" -n $NS -f "$W/values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 && pass "identity-lifecycle (eventsReader.enabled)" || { fail "app chart: $(tail -5 "$W/il.log")"; diagnose; exit 1; }
kubectl -n $NS rollout status deploy/identity-lifecycle-events --timeout=180s >/dev/null && pass "the reader is Ready" || { fail "the reader is not Ready"; diagnose; exit 1; }
START_TS=$(date +%s)

step "6. BACKFILL: the sign-ins from before are in the records, with Keycloak's time"
read -r K R <<<"$(settle 120)"
expect "$R" "$K" "backfill: distinct ids in the records ($R) equal the distinct ids in Keycloak ($K)"
expect "$(dups)" "0" "backfill: no id twice"
RLOG=$(kubectl -n $NS logs deploy/identity-lifecycle-events 2>&1)
[ -n "$RLOG" ] || fail "the reader's log could not be read"
grep -q "backfill from" <<<"$RLOG" && pass "the reader logged 'backfill from ... to ...'" || fail "no 'backfill from' line in the reader's log"
# true time: each record carries the time Keycloak stored, to the millisecond, not the time it was read
kc_json | jq -c '.[] | {id, time}' > "$W/kc-times.json"
records | jq -c '.[] | select(.a["krateo.audit.source_event.id"] != null) | {id: .a["krateo.audit.source_event.id"], t: (.t / 1000000 | floor)}' > "$W/rec-times.json"
BAD=$(jq -s --slurpfile r <(jq -s . "$W/rec-times.json") '[.[] | . as $k | ($r[0][] | select(.id == $k.id)) as $x | select(($x.t - $k.time) | fabs > 1)] | length' "$W/kc-times.json")
expect "$BAD" "0" "every record's time is the time Keycloak stored (within 1 ms)"
OLDEST=$(jq -s 'map(.t) | min' "$W/rec-times.json")
[ -n "$OLDEST" ] && [ "$OLDEST" -lt $(( START_TS * 1000 - 10000 )) ] && pass "the oldest record is older than the reader's start (backfilled, not stamped with the read time)" || fail "oldest record time $OLDEST is not before the start $START_TS"
expect "$(records | jq '[.[] | select(.a["krateo.audit.source_event.type"] == "LOGIN_ERROR" or .a["krateo.audit.outcome"] == "failure" or .a["krateo.audit.outcome"] == "denied")] | length > 0')" "true" "failed sign-ins are recorded as such"

step "7. LIVE: sign-ins while it runs"
batch 8
read -r K R <<<"$(settle 90)"
expect "$R" "$K" "live: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(dups)" "0" "live: no id twice"

step "8. RESTART in the middle of sign-ins (graceful)"
batch 4
kubectl -n $NS rollout restart deploy/identity-lifecycle-events >/dev/null
batch 6
kubectl -n $NS rollout status deploy/identity-lifecycle-events --timeout=180s >/dev/null && pass "the reader restarted and is Ready" || { fail "restart"; diagnose; }
batch 4
read -r K R <<<"$(settle 120)"
expect "$R" "$K" "restart: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(missing)" "0" "restart: no id of Keycloak is missing"
expect "$(dups)" "0" "restart: no id twice"

step "8b. HELM UPGRADE in the middle: the position stays"
cm_t() { kubectl -n $NS get cm il-events-position -o jsonpath="{.data.$REALM}" 2>/dev/null | jq -r '.t // 0'; }
T0=$(cm_t)
batch 3
helm upgrade il "$W/chart" -n $NS -f "$W/values.yaml" --wait --timeout 5m > "$W/il-up.log" 2>&1 && pass "helm upgrade with the reader on" || { fail "helm upgrade: $(tail -5 "$W/il-up.log")"; diagnose; }
kubectl -n $NS rollout status deploy/identity-lifecycle-events --timeout=180s >/dev/null || true
batch 3
read -r K R <<<"$(settle 120)"
expect "$R" "$K" "upgrade: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(dups)" "0" "upgrade: no id twice"
[ "$(cm_t)" -ge "$T0" ] && pass "upgrade: the position did not go back" || fail "upgrade: the position went back ($(cm_t) < $T0)"

step "8c. UNINSTALL and REINSTALL (same release name): the kept position object is taken up again"
T1=$(cm_t)
helm uninstall il -n $NS --wait > "$W/il-un.log" 2>&1 && pass "helm uninstall" || fail "helm uninstall: $(tail -3 "$W/il-un.log")"
[ -n "$(kubectl -n $NS get cm il-events-position -o jsonpath="{.data.$REALM}" 2>/dev/null)" ] && pass "the position object and its data survive the uninstall" || fail "the position object lost its data"
batch 4
helm install il "$W/chart" -n $NS -f "$W/values.yaml" --wait --timeout 5m > "$W/il-re.log" 2>&1 && pass "helm install again" || { fail "helm reinstall: $(tail -5 "$W/il-re.log")"; diagnose; }
kubectl -n $NS rollout status deploy/identity-lifecycle-events --timeout=180s >/dev/null || true
read -r K R <<<"$(settle 120)"
expect "$R" "$K" "reinstall: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(dups)" "0" "reinstall: no id twice"
RLOG=$(kubectl -n $NS logs deploy/identity-lifecycle-events 2>&1)
# Control first: a log that could not be read has no "backfill" line either, and must not pass for "found its position".
if grep -q "Starting the identity provider events reader" <<<"$RLOG"; then
  expect "$(grep -c 'backfill from' <<<"$RLOG")" "0" "reinstall: no backfill (the reader found its position)"
else
  fail "reinstall: the reader's log is empty or has no start line, so 'no backfill' proves nothing"
fi
[ "$(cm_t)" -ge "$T1" ] && pass "reinstall: the position did not go back" || fail "reinstall: the position went back"

step "8d. SWITCH OFF by helm upgrade, sign-ins while it is off, ON again; then the published chart without the key, and forward again"
OLD_CHART_REF="${OLD_CHART_REF:-oci://ghcr.io/krateo-platformops/charts/identity-lifecycle}"
evobjs() { # the objects the reader's part of the chart makes, by kind and name (the label of the part)
  kubectl -n $NS get deploy,svc,sa,role,rolebinding,cm,lease -l app.kubernetes.io/component=events -o json 2>/dev/null | jq -r '.items[] | "\(.kind)/\(.metadata.name)"' | sort | tr '\n' ' '
}
ctrl_state() { # the main controller: its pods (name, uid, restarts), the Deployment's generation and a hash of its pod template
  local sel; sel=$(kubectl -n $NS get deploy identity-lifecycle-controller -o json 2>/dev/null | jq -r '.spec.selector.matchLabels | to_entries | map("\(.key)=\(.value)") | join(",")')
  [ -n "$sel" ] || { echo "none"; return; }
  echo "$(kubectl -n $NS get pods -l "$sel" -o json | jq -c '[.items[] | {n: .metadata.name, u: .metadata.uid, r: ([.status.containerStatuses[]?.restartCount] | add)}]') gen=$(kubectl -n $NS get deploy identity-lifecycle-controller -o jsonpath='{.metadata.generation}') tpl=$(kubectl -n $NS get deploy identity-lifecycle-controller -o json | jq -S -c .spec.template | shasum -a 256 | cut -c1-12)"
}
pos_data() { kubectl -n $NS get cm il-events-position -o json 2>/dev/null | jq -S -c .data; }
# values without the key: this file up to the eventsReader block (it is the last block of values.yaml)
awk '/^eventsReader:/{exit} {print}' "$W/values.yaml" > "$W/values-nokey.yaml"
grep -q '^eventsReader' "$W/values-nokey.yaml" && fail "the values without the key still hold it"
sed 's/enabled: true/enabled: false/' <(awk '/^eventsReader:/{f=1} f{print}' "$W/values.yaml") > "$W/values-off-block.yaml"
{ cat "$W/values-nokey.yaml"; cat "$W/values-off-block.yaml"; } > "$W/values-off.yaml"
expect "$(diff "$W/values.yaml" "$W/values-off.yaml" | grep -c '^[<>]')" "2" "the values for the switch-off differ in exactly one line"
expect "$(diff "$W/values.yaml" "$W/values-off.yaml" | grep '^>' | tr -d ' >')" "enabled:false" "and that line switches the reader off"
# quiet first: the position must be still before it is compared
read -r K R <<<"$(settle 90)"; sleep 12
T0OFF=$(cm_t); C0=$(ctrl_state); OBJ0=$(evobjs); REC0=$(rec_distinct); K0=$(kc_n)
[ "$C0" != "none" ] && pass "the main controller runs ($C0)" || fail "no main controller Deployment to compare: the 'no restart' row proves nothing"
echo "INFO  objects of the reader's part before the switch-off: $OBJ0"
echo "INFO  records before: $REC0, events in Keycloak: $K0"
helm upgrade il "$W/chart" -n $NS -f "$W/values-off.yaml" --wait --timeout 5m > "$W/il-off.log" 2>&1 && pass "helm upgrade with eventsReader.enabled=false" || { fail "helm upgrade (off): $(tail -5 "$W/il-off.log")"; diagnose; }
sleep 5
for o in deploy/identity-lifecycle-events svc/identity-lifecycle-events-metrics sa/identity-lifecycle-events role/identity-lifecycle-events rolebinding/identity-lifecycle-events; do
  [ -z "$(kubectl -n $NS get "$o" --ignore-not-found -o name 2>/dev/null)" ] && pass "switched off: $o is gone" || fail "switched off: $o is still there"
done
[ -n "$(kubectl -n $NS get pods -l app.kubernetes.io/component=events -o name 2>/dev/null)" ] && fail "a pod of the reader is still there" || pass "switched off: no pod of the reader"
expect "$(kubectl -n $NS get cm il-events-position --ignore-not-found -o name)" "configmap/il-events-position" "switched off: the position ConfigMap stays"
expect "$(kubectl -n $NS get lease il-events-lease --ignore-not-found -o name)" "lease.coordination.k8s.io/il-events-lease" "switched off: the Lease stays"
# the reader may have written its position once more while it stopped: from here on nobody may touch it
[ "$(cm_t)" -ge "$T0OFF" ] && pass "switched off: the position did not go back" || fail "switched off: the position went back"
P0=$(pos_data); [ -n "$P0" ] && [ "$P0" != "null" ] && pass "control: the position holds data" || fail "control: the position holds no data"
expect "$(ctrl_state)" "$C0" "the main controller was not restarted (same pods, uids, restart counts, Deployment generation and pod template: the upgrade changed nothing in its pod template, which holds only controller.*, image and extraEnv)"
OBJ1=$(evobjs); echo "INFO  objects of the reader's part after the switch-off: $OBJ1"
expect "$OBJ1" "ConfigMap/il-events-position Lease/il-events-lease " "switched off: of the reader's part exactly the ConfigMap and the Lease are left"
# While it is off: a sign-in and a wrong password. Keycloak stores them; nothing is written.
signin ada app-a; signin ada app-a "$WRONGPW"; sleep 20
K1=$(kc_n)
expect "$((K1 - K0))" "2" "while it is off Keycloak stored the two new events (the check sees what the reader does not read)"
expect "$(rec_distinct)" "$REC0" "while it is off nothing is written (records still $REC0)"
expect "$(pos_data)" "$P0" "while it is off the position's data stays byte for byte the same"
[ "$REC0" -gt 0 ] && pass "control: the same check finds the $REC0 records of before" || fail "control: the check found no records of before, so 'nothing is written' proves nothing"
# On again
helm upgrade il "$W/chart" -n $NS -f "$W/values.yaml" --wait --timeout 5m > "$W/il-on.log" 2>&1 && pass "helm upgrade with eventsReader.enabled=true again" || { fail "helm upgrade (on): $(tail -5 "$W/il-on.log")"; diagnose; }
kubectl -n $NS rollout status deploy/identity-lifecycle-events --timeout=180s >/dev/null && pass "the reader is back and Ready" || { fail "the reader did not come back"; diagnose; }
read -r K R <<<"$(settle 120)"
expect "$R" "$K" "switched on again: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(missing)" "0" "switched on again: nothing missing (the two events of the time it was off are written)"
expect "$(dups)" "0" "switched on again: no id twice (nothing from before is written a second time)"
RLOG=$(kubectl -n $NS logs deploy/identity-lifecycle-events 2>&1)
if grep -q "Starting the identity provider events reader" <<<"$RLOG"; then
  expect "$(grep -c 'backfill from' <<<"$RLOG")" "0" "switched on again: no backfill (it went on at its position)"
else fail "switched on again: the reader's log has no start line, so 'no backfill' proves nothing"; fi
# The published chart, which has no eventsReader key at all: the key is out of the values.
rm -rf "$W/old" && mkdir -p "$W/old" && helm pull "$OLD_CHART_REF" ${OLD_CHART_VERSION:+--version "$OLD_CHART_VERSION"} -d "$W/old" > "$W/old.log" 2>&1 && pass "the last published chart is pulled ($(ls "$W/old" | head -1))" || { fail "the published chart could not be pulled: $(tail -3 "$W/old.log")"; }
OLDTGZ=$(ls "$W"/old/*.tgz 2>/dev/null | head -1)
if [ -n "$OLDTGZ" ]; then
  helm show values "$OLDTGZ" | grep '^eventsReader' >/dev/null && fail "control: the published chart already has an eventsReader key, so it is not 'the version without the key'" || pass "control: the published chart has no eventsReader key"
  helm upgrade il "$OLDTGZ" -n $NS -f "$W/values-nokey.yaml" --wait --timeout 5m > "$W/il-old.log" 2>&1 && pass "helm upgrade to the published chart, key out of the values: succeeds" || { fail "helm upgrade to the published chart: $(tail -5 "$W/il-old.log")"; }
  sleep 5
  P2=$(pos_data)
  batch 2; sleep 20
  OBJ2=$(evobjs); echo "INFO  objects of the reader's part under the published chart: $OBJ2"
  expect "$OBJ2" "ConfigMap/il-events-position Lease/il-events-lease " "under the published chart: of the reader's part exactly the ConfigMap and the Lease are left"
  expect "$(pos_data)" "$P2" "under the published chart: the position's data is untouched"
  # forward again: the kept objects have no release owner now (a finding if helm refuses them)
  helm upgrade il "$W/chart" -n $NS -f "$W/values.yaml" --wait --timeout 5m > "$W/il-fwd.log" 2>&1 && pass "forward again to this chart with the reader on: helm takes the kept objects up" || { fail "FINDING: forward again is refused: $(tail -5 "$W/il-fwd.log")"; diagnose; }
  kubectl -n $NS rollout status deploy/identity-lifecycle-events --timeout=180s >/dev/null && pass "the reader is Ready after the way forward" || fail "no reader after the way forward"
  read -r K R <<<"$(settle 120)"
  expect "$R" "$K" "forward again: distinct ids in the records ($R) equal Keycloak's ($K)"
  expect "$(missing)" "0" "forward again: nothing missing (the sign-ins made under the published chart are written)"
  expect "$(dups)" "0" "forward again: no id twice"
  RLOG=$(kubectl -n $NS logs deploy/identity-lifecycle-events 2>&1)
  if grep -q "Starting the identity provider events reader" <<<"$RLOG"; then
    expect "$(grep -c 'backfill from' <<<"$RLOG")" "0" "forward again: no backfill (it goes on at the position)"
  else fail "forward again: no start line in the reader's log"; fi
fi

step "9. COLLECTOR AWAY: switched off, sign-ins made, then switched on"
PRE_AWAY=$(rec_distinct)
RESTARTS_BEFORE=$(kubectl -n $NS get pods -l app.kubernetes.io/component=events -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')
kubectl -n idp scale deploy/otel --replicas=0 >/dev/null
kubectl -n idp wait --for=delete pod -l app=otel --timeout=120s >/dev/null 2>&1
batch 6
sleep 100
kubectl -n $NS port-forward deploy/identity-lifecycle-events $PM_PORT:9092 >/dev/null 2>&1 & PMPID=$!; PIDS+=($PMPID)
sleep 3
BEHIND=$(curl -s "http://127.0.0.1:$PM_PORT/metrics" | grep '^identity_provider_events_behind{' | head -1 | awk '{print $2}')
expect "$BEHIND" "1" "with the collector away for 100s the reader reports 'behind' (metric identity_provider_events_behind, behindAfter 1m)"
expect "$(kubectl -n $NS get pods -l app.kubernetes.io/component=events -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')" "$RESTARTS_BEFORE" "the liveness probe did not restart the reader that was only waiting"
kubectl -n idp scale deploy/otel --replicas=1 >/dev/null
kubectl -n idp rollout status deploy/otel --timeout=300s >/dev/null && pass "collector back" || fail "collector did not come back"
# Control: what the collector wrote before it was stopped is still on the volume (its file exporter must append, not start the file anew).
[ "$PRE_AWAY" -gt 0 ] && [ "$(rec_distinct)" -ge "$PRE_AWAY" ] && pass "after the collector's restart the $PRE_AWAY ids from before are still readable" || fail "after the collector's restart only $(rec_distinct) of the $PRE_AWAY ids from before are readable: the file was emptied, so the rows below prove nothing about the reader"
read -r K R <<<"$(settle 180)"
expect "$R" "$K" "collector away: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(missing)" "0" "collector away: nothing skipped"
expect "$(dups)" "0" "collector away: no id twice, however often the reader tried"
BEHIND=$(curl -s "http://127.0.0.1:$PM_PORT/metrics" | grep '^identity_provider_events_behind{' | head -1 | awk '{print $2}')
expect "$BEHIND" "0" "after the collector is back the reader is no longer behind"

step "10. CRASH: the pod is killed without grace in the middle of sign-ins"
batch 4 &
BP=$!
kubectl -n $NS delete pod -l app.kubernetes.io/component=events --grace-period=0 --force >/dev/null 2>&1
wait $BP
kubectl -n $NS rollout status deploy/identity-lifecycle-events --timeout=240s >/dev/null && pass "a new reader pod is Ready" || { fail "no new reader pod"; diagnose; }
batch 3
read -r K R <<<"$(settle 180)"
expect "$R" "$K" "crash: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(missing)" "0" "crash: nothing missing"
echo "INFO  crash: ids written more than once: $(dups) (allowed in this one case: the process died after the collector accepted a batch and before the position was stored)"

step "10b. SESSION ID of a stored LOGIN against the token's sid (equal / different, never the values)"
b64d() { local x=$1; x=${x//-/+}; x=${x//_/\/}; while [ $(( ${#x} % 4 )) -ne 0 ]; do x="$x="; done; printf '%s' "$x" | base64 -d 2>/dev/null; }
hash8() { printf '%s' "$1" | shasum -a 256 | cut -c1-8; }
tok_sid() { b64d "$(printf '%s' "$1" | cut -d. -f2)" | jq -r '.sid // empty'; }
# browser_login <user> <client> <jar>: the authorization-code flow with a cookie jar; prints the access token. A second call with the same
# jar for another client is a silent sign-in (no form).
browser_login() {
  local u=$1 c=$2 jar=$3 redir="https://$2.example.com/cb" page action loc code
  page=$(curl -s -c "$jar" -b "$jar" -G "$KC/realms/$REALM/protocol/openid-connect/auth" --data-urlencode "client_id=$c" -d response_type=code -d scope=openid --data-urlencode "redirect_uri=$redir" -d state=s1 -d nonce=n1)
  action=$(printf '%s' "$page" | grep -o 'action="[^"]*"' | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g')
  if [ -n "$action" ]; then
    loc=$(curl -s -i -c "$jar" -b "$jar" "$action" -d "username=$(typed "$u").E2E" --data-urlencode "password=$UPW" -d credentialId= | tr -d '\r' | sed -n 's/^[Ll]ocation: //p' | head -1)
  else
    loc=$(curl -s -i -c "$jar" -b "$jar" -G "$KC/realms/$REALM/protocol/openid-connect/auth" --data-urlencode "client_id=$c" -d response_type=code -d scope=openid --data-urlencode "redirect_uri=$redir" -d state=s2 -d nonce=n2 -d prompt=none | tr -d '\r' | sed -n 's/^[Ll]ocation: //p' | head -1)
  fi
  code=$(printf '%s' "$loc" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
  [ -n "$code" ] || return 1
  curl -s "$KC/realms/$REALM/protocol/openid-connect/token" -d grant_type=authorization_code -d client_id="$c" -d code="$code" --data-urlencode "redirect_uri=$redir" | jq -r .access_token
}
last_login_session() { # <user> <client>: the sessionId of the newest stored LOGIN of that person at that client
  local uid; uid=$(A "$KC/admin/realms/$REALM/users?username=$1.e2e&exact=true" | jq -r '.[0].id')
  A "$KC/admin/realms/$REALM/events?type=LOGIN&user=$uid&client=$2&max=1" | jq -r '.[0].sessionId // empty'
}
JAR="$W/jar-ada"
T=$(browser_login ada app-a "$JAR"); S=$(tok_sid "$T"); E=$(last_login_session ada app-a)
if [ -n "$S" ] && [ -n "$E" ]; then
  [ "$S" = "$E" ] && pass "(a) first sign-in: the LOGIN's session id equals the token's sid (equal)" || fail "(a) first sign-in: the LOGIN's session id and the token's sid are DIFFERENT"
else fail "(a) first sign-in: no token sid ('${S:+set}') or no stored LOGIN ('${E:+set}')"; fi
SA=$S
sleep 1
T=$(browser_login ada app-b "$JAR"); S=$(tok_sid "$T"); E=$(last_login_session ada app-b)
if [ -n "$S" ] && [ -n "$E" ]; then
  [ "$S" = "$E" ] && pass "(b) silent sign-in to a second client: the LOGIN's session id equals the token's sid (equal)" || fail "(b) silent sign-in: DIFFERENT"
  [ "$S" = "$SA" ] && pass "(b) the silent sign-in is in the same session as the first (the session id is per session, not per sign-in)" || echo "INFO  (b) the silent sign-in is in ANOTHER session than the first"
else fail "(b) silent sign-in: no token sid or no stored LOGIN"; fi
# Negative control: the token's sid against the stored LOGIN of ANOTHER session (another person) must be different.
# (the batches never sign bob in to app-a with a right password, so he does it here, in a session of his own)
browser_login bob app-a "$W/jar-bob" >/dev/null || true
OTHER=$(last_login_session bob app-a)
if [ -n "$OTHER" ] && [ -n "$SA" ]; then
  [ "$OTHER" != "$SA" ] && pass "negative control: the sid of one session and the LOGIN of another session are different" || fail "negative control: another session's LOGIN has the same session id, so 'equal' above proves nothing"
else fail "negative control: no stored LOGIN of another session to compare with"; fi
LOGINS=$(A "$KC/admin/realms/$REALM/events?type=LOGIN&client=app-a&max=1" | jq -r '.[0].details.code_id // empty')
[ -n "$LOGINS" ] && echo "INFO  LOGIN detail code_id (hash $(hash8 "$LOGINS")) is $([ "$LOGINS" = "$SA" ] && echo "equal to" || echo "different from") the session id" || echo "INFO  LOGIN carries no code_id detail"
echo "INFO  (c) brokered and (d) step-up sign-ins are not covered by this script"
read -r K R <<<"$(settle 90)"
expect "$R" "$K" "after the browser sign-ins: distinct ids in the records ($R) equal Keycloak's ($K)"
echo "INFO  Keycloak's stored events per type: $(A "$KC/admin/realms/$REALM/events?max=100000" | jq -r 'group_by(.type) | map("\(.[0].type)=\(length)") | join(" ")')"

# Size of what was sent: each record (the log record as the collector's file holds it, OTLP/JSON, without the batch's resource and scope), in bytes, per action.
echo "INFO  bytes per record as OTLP/JSON (median / largest / count), per action: $(raw | jq -s -r '
  [.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
   | {a: ((.attributes // []) | map(select(.key == "krateo.action")) | .[0].value.stringValue // "?"), n: (tojson | utf8bytelength)}]
  | group_by(.a) | map(. as $g | ($g | map(.n) | sort) as $n | "\($g[0].a)=\($n[($n | length) / 2 | floor]) / \($n | max) / \($n | length)") | join("; ")')"
echo "INFO  records in the collector's file per batch line: $(raw | jq -s -r '[.[] | [.resourceLogs[]? | .scopeLogs[]? | .logRecords[]?] | length] | "lines=\(length) median=\(sort | .[length / 2 | floor]) largest=\(max)"')"


step "10c. OUTSIDE PROVIDER: an account made, a link made and removed through a second realm; the session hash"
UP=up
A -X POST "$KC/admin/realms" -d '{"realm":"'$UP'","enabled":true}' || fail "outside provider realm"
A -X POST "$KC/admin/realms/$UP/clients" -d '{"clientId":"downstream","publicClient":false,"secret":"'$CS'","standardFlowEnabled":true,"redirectUris":["'$KC'/realms/'$REALM'/broker/corp/endpoint"]}' || fail "outside provider client"
for u in zoe.up bob.e2e; do
  A -X POST "$KC/admin/realms/$UP/users" -d '{"username":"'$u'","enabled":true,"email":"'$u'@example.com","emailVerified":true,"firstName":"'${u%%.*}'","lastName":"Up","credentials":[{"type":"password","value":"'$UPW'","temporary":false}]}' || fail "outside provider user $u"
done
ZUP=$(A "$KC/admin/realms/$UP/users?username=zoe.up&exact=true" | jq -r '.[0].id')
BUP=$(A "$KC/admin/realms/$UP/users?username=bob.e2e&exact=true" | jq -r '.[0].id')
# The first sign-in flow of the realm's provider: create the account when the person is new, link to the account that has the same
# name or address when there is one (no page, so that the whole sign-in is a few redirects).
FL="$KC/admin/realms/$REALM/authentication/flows"
A -X POST "$FL" -d '{"alias":"auto-link","description":"","providerId":"basic-flow","topLevel":true,"builtIn":false}' || fail "flow auto-link"
A -X POST "$FL/auto-link/executions/execution" -d '{"provider":"idp-create-user-if-unique"}' || fail "execution create-user"
A -X POST "$FL/auto-link/executions/flow" -d '{"alias":"auto-link-existing","type":"basic-flow","description":""}' || fail "subflow"
A -X POST "$FL/auto-link-existing/executions/execution" -d '{"provider":"idp-auto-link"}' || fail "execution auto-link"
for f in auto-link auto-link-existing; do
  R=ALTERNATIVE; [ "$f" = auto-link-existing ] && R=REQUIRED
  A "$FL/$f/executions" | jq -c --arg r "$R" '.[] | select(.level == 0) | .requirement = $r' | while read -r e; do
    A -X PUT "$FL/$f/executions" -d "$e" >/dev/null || echo "FAIL  requirement of an execution of $f"
  done
done
A -X POST "$KC/admin/realms/$REALM/identity-provider/instances" -d '{"alias":"corp","providerId":"oidc","enabled":true,"firstBrokerLoginFlowAlias":"auto-link","config":{"clientId":"downstream","clientSecret":"'$CS'","clientAuthMethod":"client_secret_post","authorizationUrl":"'$KC'/realms/'$UP'/protocol/openid-connect/auth","tokenUrl":"http://keycloak.idp.svc:8080/realms/'$UP'/protocol/openid-connect/token","defaultScope":"openid profile email","validateSignature":"false","syncMode":"IMPORT"}}' && pass "the outside provider is set up (alias corp)" || fail "identity provider corp"

# follow <jar> <url>: follows the redirects that stay on Keycloak. FBODY is the last page (headers and body); FLOC the redirect that left
# Keycloak (the application's address with the code), empty when the flow stopped on a page.
follow() {
  local jar=$1 url=$2 out loc n=0
  FLOC=""; FBODY=""
  while [ $n -lt 20 ]; do
    n=$((n+1))
    out=$(curl -s -i -c "$jar" -b "$jar" "$url" | tr -d '\r')
    loc=$(printf '%s\n' "$out" | sed -n 's/^[Ll]ocation: //p' | head -1)
    case "$loc" in
      "") FBODY=$out; return 0 ;;
      "$KC"/*) url=$loc ;;
      /*) url="$KC$loc" ;;
      *) FLOC=$loc; FBODY=$out; return 0 ;;
    esac
  done
  return 1
}
# broker_login <upstream user> <jar>: a sign-in to app-a through the outside provider; prints the access token (nothing when it fails).
broker_login() {
  local u=$1 jar=$2 action loc code
  follow "$jar" "$KC/realms/$REALM/protocol/openid-connect/auth?client_id=app-a&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fapp-a.example.com%2Fcb&state=s1&nonce=n1&kc_idp_hint=corp" || return 1
  action=$(printf '%s' "$FBODY" | grep -o 'action="[^"]*"' | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g')
  if [ -n "$action" ]; then
    loc=$(curl -s -i -c "$jar" -b "$jar" "$action" -d "username=$u" --data-urlencode "password=$UPW" -d credentialId= | tr -d '\r' | sed -n 's/^[Ll]ocation: //p' | head -1)
    [ -n "$loc" ] || { echo "INFO  the outside provider's login page gave no redirect" >&2; return 1; }
    follow "$jar" "$loc" || return 1
  fi
  code=$(printf '%s' "$FLOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
  [ -n "$code" ] || { echo "INFO  the brokered sign-in stopped on a page: $(printf '%s' "$FBODY" | grep -io '<title>[^<]*' | head -1)" >&2; return 1; }
  curl -s "$KC/realms/$REALM/protocol/openid-connect/token" -d grant_type=authorization_code -d client_id=app-a -d code="$code" --data-urlencode "redirect_uri=https://app-a.example.com/cb" | jq -r '.access_token // empty'
}
ev_of() { A "$KC/admin/realms/$REALM/events?max=100000&type=$1"; }

TZ_=$(broker_login zoe.up "$W/jar-zoe") ; [ -n "$TZ_" ] && pass "a new person signs in through the outside provider and gets a token" || fail "the new person's brokered sign-in gave no token"
ZID=$(A "$KC/admin/realms/$REALM/users?username=zoe.up&exact=true" | jq -r '.[0].id // empty')
[ -n "$ZID" ] && pass "the account was made in the realm" || fail "no account for the new person"
expect "$(ev_of REGISTER | jq -r --arg u "$ZID" '[.[] | select(.userId == $u and .details.register_method == "broker" and .details.identity_provider == "corp")] | length')" "1" "Keycloak stored one REGISTER (register_method broker, provider corp) for the new person"
TB=$(broker_login bob.e2e "$W/jar-bob2") ; [ -n "$TB" ] && pass "an existing person signs in through the outside provider and gets a token" || fail "the existing person's brokered sign-in gave no token"
BID=$(A "$KC/admin/realms/$REALM/users?username=bob.e2e&exact=true" | jq -r '.[0].id // empty')
expect "$(ev_of FEDERATED_IDENTITY_LINK | jq -r --arg u "$BID" '[.[] | select(.userId == $u and .details.identity_provider == "corp")] | length')" "1" "Keycloak stored one FEDERATED_IDENTITY_LINK for the existing person"
expect "$(ev_of REGISTER | jq -r --arg u "$BID" '[.[] | select(.userId == $u)] | length')" "0" "the existing person got no REGISTER"
# The person removes their own link through the account API.
# (Without "Accept: application/json" the same address answers as the account page, and a DELETE is a 405.)
BT=$(curl -s "$KC/realms/$REALM/protocol/openid-connect/token" -d grant_type=password -d client_id=app-a -d "username=$(typed bob).E2E" --data-urlencode "password=$UPW" | jq -r '.access_token // empty')
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Accept: application/json" -H "Authorization: Bearer $BT" "$KC/realms/$REALM/account/linked-accounts/corp")
expect "$CODE" "204" "the person removes the link through the account API"
expect "$(ev_of REMOVE_FEDERATED_IDENTITY | jq -r --arg u "$BID" '[.[] | select(.userId == $u and .details.identity_provider == "corp")] | length')" "1" "Keycloak stored one REMOVE_FEDERATED_IDENTITY"
read -r K R <<<"$(settle 180)"
expect "$R" "$K" "outside provider: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(missing)" "0" "outside provider: nothing missing"
echo "INFO  outside provider: ids written more than once so far: $(dups)"

# rec_of <source event type> <user id>: the attributes of the records of that provider type for that account, as a JSON list.
rec_of() { records | jq -c --arg t "$1" --arg u "$2" '[.[] | select(.a["krateo.audit.source_event.type"] == $t and .a["user.id"] == $u) | .a]'; }
R1=$(rec_of REGISTER "$ZID")
expect "$(printf '%s' "$R1" | jq -r 'length')" "1" "one record of the REGISTER"
expect "$(printf '%s' "$R1" | jq -r '.[0]["krateo.action"] + " " + .[0]["krateo.audit.outcome"] + " " + (.[0]["krateo.audit.identity_provider.broker"] // "-") + " " + (.[0]["krateo.audit.affected_user.uid"] // "-")')" "idp.account.created success corp $ZID" "the account was created: action, outcome, the provider's alias, the new account"
R2=$(rec_of FEDERATED_IDENTITY_LINK "$BID")
expect "$(printf '%s' "$R2" | jq -r 'length')" "1" "one record of the link"
expect "$(printf '%s' "$R2" | jq -r '.[0]["krateo.action"] + " " + .[0]["krateo.audit.outcome"] + " " + (.[0]["krateo.audit.identity_provider.broker"] // "-") + " " + (.[0]["krateo.audit.affected_user.uid"] // "-")')" "idp.account.provider_linked success corp $BID" "the link: action, outcome, the provider's alias, the account"
R3=$(rec_of REMOVE_FEDERATED_IDENTITY "$BID")
expect "$(printf '%s' "$R3" | jq -r 'length')" "1" "one record of the unlink"
expect "$(printf '%s' "$R3" | jq -r '.[0]["krateo.action"] + " " + .[0]["krateo.audit.outcome"] + " " + (.[0]["krateo.audit.identity_provider.broker"] // "-") + " " + (.[0]["krateo.audit.affected_user.uid"] // "-")')" "idp.account.provider_unlinked success corp $BID" "the unlink: action, outcome, the provider's alias, the account"
# The records of the brokered LOGINs carry the alias too.
expect "$(records | jq -r --arg u "$ZID" '[.[] | select(.a["krateo.audit.source_event.type"] == "LOGIN" and .a["user.id"] == $u and .a["krateo.audit.identity_provider.broker"] == "corp")] | length')" "1" "the brokered LOGIN of the new person names the provider"

# The hash of the session id: the record's value against the one computed here from the stored event's own session id.
sha() { printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1; }
hash_row() { # <label> <stored LOGIN as JSON>
  local id sid want got
  id=$(printf '%s' "$2" | jq -r '.id // empty'); sid=$(printf '%s' "$2" | jq -r '.sessionId // empty')
  if [ -z "$id" ] || [ -z "$sid" ]; then fail "$1: no stored LOGIN with a session id to compare"; return; fi
  want=$(sha "$sid"); got=$(records | jq -r --arg id "$id" '[.[] | select(.a["krateo.audit.source_event.id"] == $id)][0].a["krateo.audit.identity_provider.session_sha256"] // empty')
  [ -n "$got" ] && [ "$got" = "$want" ] && pass "$1: the record's session hash equals the hash computed here from the event's session id" || fail "$1: the record's session hash ('${got:0:8}') is not the hash computed from the session id ('${want:0:8}')"
  [ "$got" != "$sid" ] && pass "$1: the record does not hold the session id itself" || fail "$1: the record holds the session id"
}
hash_row "first sign-in (password and browser flow, ada)" "$(A "$KC/admin/realms/$REALM/events?type=LOGIN&client=app-a&max=100000" | jq -c --arg s "$SA" '[.[] | select(.sessionId == $s)][0] // {}')"
hash_row "brokered sign-in of the new person" "$(A "$KC/admin/realms/$REALM/events?type=LOGIN&user=$ZID&max=1" | jq -c '.[0] // {}')"
SID_ZOE=$(A "$KC/admin/realms/$REALM/events?type=LOGIN&user=$ZID&max=1" | jq -r '.[0].sessionId // empty')

step "11. PRIVACY and the log"
RAWALL=$(raw)
for v in "$WRONGPW" "$UPW" "$CS" "PLANTED-REDIRECT" "$NOBODY" "$(typed ada).E2E" "$(typed bob).E2E" "$(typed cyd).E2E" "@example.com"; do
  if grep -qF -- "$v" <<<"$RAWALL"; then fail "a record holds a value that must never be written ($(printf '%s' "$v" | cut -c1-6)...)"; else pass "no record holds $(printf '%s' "$v" | cut -c1-6)..."; fi
done
# What identifies a person at the outside provider, and the sessions' own ids, are in no record (only the hash of a session id is).
for v in "$ZUP" "$BUP" "$SA" "$SID_ZOE"; do
  if [ -z "$v" ]; then fail "a value to search for is missing (the outside provider fixture did not run)"; continue; fi
  if grep -qF -- "$v" <<<"$RAWALL"; then fail "a record holds an id of the outside provider or a session id ($(printf '%s' "$v" | cut -c1-6)...)"; else pass "no record holds $(printf '%s' "$v" | cut -c1-6)... (outside id or session id)"; fi
done
# control: the search itself works, a value that IS in the records is found
grep -qF -- "idp.signin" <<<"$RAWALL" && pass "control: the search finds the action that is written" || fail "control: the search found nothing, so the checks above prove nothing"
# Positive control: the record names a known person by the ACCOUNT's name (looked up by id), in the account's own spelling.
grep -qF -- '"ada.e2e"' <<<"$RAWALL" && pass "control: a known person is named by the account's name" || fail "control: no record names the account ada.e2e, so the typed-name rows above prove nothing"
LOG=$(kubectl -n $NS logs deploy/identity-lifecycle-events 2>&1; kubectl -n $NS logs deploy/identity-lifecycle-events --previous 2>&1)
for v in "$WRONGPW" "$UPW" "$CS" "PLANTED-REDIRECT" "$NOBODY" "$(typed ada).E2E" "ada.e2e" "bob.e2e" "cyd.e2e" "zoe.up" "$ZUP" "$BUP" "$SA" "$SID_ZOE"; do
  [ -n "$v" ] || continue
  if grep -qF -- "$v" <<<"$LOG"; then fail "the reader's log holds a value that must never be written ($(printf '%s' "$v" | cut -c1-6)...)"; else pass "the reader's log does not hold $(printf '%s' "$v" | cut -c1-6)..."; fi
done
grep -qi "forbidden" <<<"$LOG" && fail "Forbidden in the reader's log" || pass "no Forbidden in the reader's log"

step "12. TLS for internal connections, an option: the reader's realm over https with a private CA (identityProvider.caBundle)"
DUPS_BEFORE_TLS=$(dups)   # step 10 may have doubled a batch
# The same Keycloak behind a TLS front whose certificate a CA made here signs. The reader is pointed at the https address FIRST without the
# bundle (the counter-check: nothing is read, the log says the certificate is not trusted), then the bundle is set and the reader catches up.
openssl ecparam -name prime256v1 -genkey -noout -out "$W/ca.key" 2>/dev/null
openssl req -x509 -new -key "$W/ca.key" -sha256 -days 2 -subj "/CN=e2e-internal-ca" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -out "$W/ca.crt" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$W/tls.key" 2>/dev/null
openssl req -new -key "$W/tls.key" -subj "/CN=keycloak-tls.idp.svc" -out "$W/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:keycloak-tls.idp.svc,DNS:keycloak-tls.idp.svc.cluster.local\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > "$W/ext.cnf"
openssl x509 -req -in "$W/tls.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 2 -sha256 -extfile "$W/ext.cnf" -out "$W/tls.crt" 2>/dev/null
[ -s "$W/tls.crt" ] && pass "a CA and a certificate signed by it were made" || { fail "the certificate was not made"; exit 1; }
kubectl -n idp create secret generic keycloak-tls --from-file=tls.crt="$W/tls.crt" --from-file=tls.key="$W/tls.key" >/dev/null
kubectl -n $NS create configmap platform-ca --from-file=ca.crt="$W/ca.crt" >/dev/null
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ConfigMap
metadata: {name: keycloak-tls-conf}
data:
  default.conf: |
    server {
      listen 8443 ssl;
      ssl_certificate /tls/tls.crt;
      ssl_certificate_key /tls/tls.key;
      location / {
        proxy_pass http://keycloak.idp.svc:8080;
        proxy_set_header Host keycloak.idp.svc:8080;
        proxy_set_header X-Forwarded-Proto https;
      }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak-tls}
spec:
  selector: {matchLabels: {app: keycloak-tls}}
  template:
    metadata: {labels: {app: keycloak-tls}}
    spec:
      volumes:
        - {name: tls, secret: {secretName: keycloak-tls}}
        - {name: conf, configMap: {name: keycloak-tls-conf}}
      containers:
        - name: nginx
          image: ${NGINX_IMAGE:-nginx:1.27-alpine}
          ports: [{containerPort: 8443}]
          volumeMounts:
            - {name: tls, mountPath: /tls, readOnly: true}
            - {name: conf, mountPath: /etc/nginx/conf.d}
---
apiVersion: v1
kind: Service
metadata: {name: keycloak-tls}
spec: {selector: {app: keycloak-tls}, ports: [{port: 8443, targetPort: 8443}]}
EOF
command kubectl -n idp rollout status deploy/keycloak-tls --timeout=300s >/dev/null && pass "the TLS front is up" || { fail "the TLS front"; exit 1; }
sed "s#url: http://keycloak.idp.svc:8080#url: https://keycloak-tls.idp.svc:8443#" "$W/values.yaml" > "$W/values-tls.yaml"
helm upgrade il "$W/chart" -n $NS -f "$W/values-tls.yaml" --wait --timeout 5m > "$W/h-tls.log" 2>&1 && pass "the reader is pointed at the https address, without the bundle" || { fail "upgrade to the https address: $(tail -3 "$W/h-tls.log")"; exit 1; }
batch 2
sleep 40
[ "$(missing)" -ge 1 ] && pass "COUNTER-CHECK: without the bundle the new sign-ins do not arrive ($(missing) missing)" || fail "COUNTER-CHECK: the sign-ins arrived without the bundle"
kubectl -n $NS logs deploy/identity-lifecycle-events 2>&1 | grep -iE "x509|certificate" >/dev/null && pass "COUNTER-CHECK: the reader's log says the certificate is not trusted" || fail "COUNTER-CHECK: no certificate error in the reader's log"
helm upgrade il "$W/chart" -n $NS -f "$W/values-tls.yaml" --set identityProvider.caBundle.configMap=platform-ca --wait --timeout 5m > "$W/h-tls-ca.log" 2>&1 && pass "the reader is upgraded with identityProvider.caBundle" || { fail "upgrade with the bundle: $(tail -3 "$W/h-tls-ca.log")"; exit 1; }
expect "$(kubectl -n $NS get deploy identity-lifecycle-events -o json | jq -r '[.spec.template.spec.containers[0].env[] | select(.name == "IDENTITY_LIFECYCLE_EVENTS_CA_FILE") | .value] | join("")')" "/etc/identity-lifecycle/keycloak-ca/ca.crt" "the reader is pointed at the mounted CA file"
kubectl -n $NS rollout status deploy/identity-lifecycle-events --timeout=180s >/dev/null || fail "the reader is not Ready"
read -r K R <<<"$(settle 120)"
expect "$R" "$K" "WITH the bundle the reader catches up over https: distinct ids in the records ($R) equal Keycloak's ($K)"
expect "$(missing)" "0" "WITH the bundle: no id of Keycloak is missing"
expect "$(dups)" "$DUPS_BEFORE_TLS" "WITH the bundle: no id twice (more than the $DUPS_BEFORE_TLS of the crash above)"

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED"; diagnose; exit 1; fi
