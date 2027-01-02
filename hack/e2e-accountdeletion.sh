#!/usr/bin/env bash
# Deleting the account of a person whose access has ended (userLifecycle.accountDeletion), end to end on a disposable kind cluster: a real
# Keycloak, the controller image built from THIS tree with this tree's chart and CRDs, the audit plane (OTLP to an OpenTelemetry Collector
# that writes a file).
#
#   usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> hack/e2e-accountdeletion.sh
#   KEEP_DIR=<dir> keeps the controller's log, the collector's records and the objects.
#
# TIME. The period is 720h. The script moves the times a UserLifecycle's status holds into the past (a status patch): the disabling and
# sign-out times and GrantsRemoved's transition by 32 days, shownAt by 25 hours. The first end of access is waited for as it is (the
# sign-in window of 10 minutes).
# STAND-INS. The declared-account kind is a CRD made here (no operator); no authn (the usernames are in its form); no policy that makes
# bindings.
#
# Rows:
#   1. off: a deactivated person whose access ended long ago has no status.accountDeletion and keeps the account.
#   2. on: Waiting, dueAt at least 24 h after shownAt, the account is there.
#   3. the date in the past but shown just now: not deleted.
#   4. shown 25 h ago and due: deleted; one intent and one result record, same request id, the account's id on both, intent first.
#   5. spec.accountDeletionPaused: Paused, not deleted; unpaused, deleted.
#   6. held back, each with its reason, deleted once it is gone: enabled by hand; an AccountInvitation; a link to an outside provider.
#   7. the audit plane unreachable: not deleted; back: deleted, one intent and one result (late lines of an attempt are the same record).
#   7b. the account is gone already when the deletion goes on (the call was made, its answer was not noted): Deleted, one success under the
#      stored request id. From both states a pass can leave: Deleting, and Blocked with DeleteFailed.
#   8. an Active person, and an account somebody else disabled: not deleted.
#   9. after the deletion an account made again under the username is not touched.
#   9c. spec.deletedAccountID: only while Deactivated, never changed or taken out (the API server); with the retirement of usernames off nothing
#      is done for such an object, whether or not the account exists, and the status says so.
#   9d. an account that is made again under the username of a deactivated person, whose own account does not exist any more: with `report` it is
#      named and left alone, and named as done once another UserLifecycle has ended its access; with `deactivate` it is deactivated from the
#      start, about its own id.
#  10. no Forbidden in the controller log; no e-mail address in the user.delete records or in the log lines about deletions.
# Secrets are generated per run, live only in variables and in the kind cluster, and are never printed.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
: "${IL_IMAGE:?the controller image loaded into the cluster (repository:tag)}"
KC_IMAGE="${KC_IMAGE:-quay.io/keycloak/keycloak:26.8.3}"
KC_READY_SECONDS="${KC_READY_SECONDS:-900}"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
PF_PORT=18094
POLL=10
QUIET=25 # longer than two poll intervals
KS=krateo-system
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/hack/audit-lines.sh"
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PF=""; WATCH=""
trap 'keep; [ -n "$PF" ] && kill $PF 2>/dev/null; [ -n "$WATCH" ] && kill $WATCH 2>/dev/null; rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { MAIN_FAILED=0; echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
# Every kubectl call is bounded; the port-forward and the rollouts, which last longer or bound themselves, use `command kubectl`. After the first failure of a group's main row the rows that depend on it wait only briefly (and do not sleep):
# one cause must not cost an hour. MAIN_FAILED is set by waitMain.
kubectl() { command timeout 180 kubectl "$@"; }
MAIN_FAILED=0
nap() { [ "$MAIN_FAILED" = 1 ] || sleep "$1"; }
waitMain() { # waitMain <tries> <command...>: the main row of a group; true when it held
  local t=$1; shift
  [ "$MAIN_FAILED" = 1 ] && t=5
  echo "waiting for: $* (at most $((t*2)) s)"
  waitFor "$t" "$@" && return 0
  MAIN_FAILED=1; return 1
}
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"

# The controller's log is appended to a file before anything restarts it; the collector's file before the collector is stopped.
save_log() { kubectl -n "$KS" logs deploy/identity-lifecycle-controller --all-containers --timestamps --tail=-1 >> "$W/controller.log" 2>/dev/null; }
save_records() { kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json >> "$W/records.json" 2>/dev/null; echo >> "$W/records.json"; }
keep() {
  [ -n "${KEEP_DIR:-}" ] || return 0
  mkdir -p "$KEEP_DIR"
  save_log; cp "$W/controller.log" "$KEEP_DIR/" 2>/dev/null
  { cat "$W/records.json" 2>/dev/null; kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null; } > "$KEEP_DIR/records.json"
  kubectl get userlifecycles -o yaml > "$KEEP_DIR/userlifecycles.yaml" 2>&1
  cp "$W"/watch-*.jsonl "$KEEP_DIR/" 2>/dev/null
}
diagnose() {
  echo "--- diagnostics"
  kubectl -n "$KS" get pods 2>&1 | head -10
  kubectl -n "$KS" logs deploy/identity-lifecycle-controller --tail=40 2>&1 | cut -c1-400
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
command kubectl -n idp rollout status deploy/keycloak --timeout="${KC_READY_SECONDS}s" >/dev/null && pass "keycloak up" || { fail "keycloak"; exit 1; }
command kubectl -n idp port-forward svc/keycloak $PF_PORT:8080 >/dev/null 2>&1 & PF=$!
KC=http://localhost:$PF_PORT
waitFor 30 curl -sf -o /dev/null "$KC/realms/master" || { fail "port-forward"; exit 1; }

step "2. Fixture: realm c4, service-account client, the people"
tok() { curl -sf --max-time 60 "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password=$ADMINPW" | jq -r .access_token; }
A() { curl -sf --max-time 60 -H "Authorization: Bearer $(tok)" -H 'Content-Type: application/json' "$@"; }
A -X POST "$KC/admin/realms" -d '{"realm":"c4","enabled":true}'
A -X POST "$KC/admin/realms/c4/clients" -d "{\"clientId\":\"identity-lifecycle\",\"publicClient\":false,\"serviceAccountsEnabled\":true,\"secret\":\"$CS\"}"
CID=$(A "$KC/admin/realms/c4/clients?clientId=identity-lifecycle" | jq -r '.[0].id')
SA=$(A "$KC/admin/realms/c4/clients/$CID/service-account-user" | jq -r .id)
RM=$(A "$KC/admin/realms/c4/clients?clientId=realm-management" | jq -r '.[0].id')
ROLES=$(for r in manage-users view-users; do A "$KC/admin/realms/c4/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/c4/users/$SA/role-mappings/clients/$RM" -d "$ROLES"
# Keycloak >= 26.8.2 answers 401 at the admin API to a token without the client scope kc-admin-api (the realm chart gives it to this client).
ADMIN_SCOPE=$(A "$KC/admin/realms/c4/client-scopes" | jq -r '.[] | select(.name == "kc-admin-api") | .id')
[ -z "$ADMIN_SCOPE" ] || A -X PUT "$KC/admin/realms/c4/clients/$CID/default-client-scopes/$ADMIN_SCOPE" || { fail "assign kc-admin-api"; exit 1; }
# Control: with this client the controller can read a user. Without it every row below would fail for the same reason, an hour later.
CTOK=$(curl -sf "$KC/realms/c4/protocol/openid-connect/token" -d grant_type=client_credentials -d client_id=identity-lifecycle --data-urlencode "client_secret=$CS" | jq -r .access_token)
curl -sf -o /dev/null -H "Authorization: Bearer $CTOK" "$KC/admin/realms/c4/users?max=1" && pass "the controller's client can use the admin API" || { fail "the controller's client cannot use the admin API"; exit 1; }
# leaver1 the deletion itself; leaver2 paused; leaver3 enabled by hand; leaver4 invited; leaver5 linked; leaver6 the audit outage; leaver7 and leaver8 gone already;
# active1 stays Active; foreign1 is disabled by somebody else before the lifecycle sees it.
LEAVERS="leaver1 leaver2 leaver3 leaver4 leaver5 leaver6 leaver7 leaver8 foreign1"
for u in $LEAVERS active1; do
  A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"$u\",\"enabled\":true,\"email\":\"$u@example.invalid\",\"emailVerified\":true,\"firstName\":\"Test\",\"lastName\":\"Person\"}"
done
uidof() { A "$KC/admin/realms/c4/users?username=$1&exact=true" | jq -r '.[0].id // empty'; }
declare -A ID
for u in $LEAVERS active1; do ID[$u]=$(uidof "$u"); [ -n "${ID[$u]}" ] || { fail "no account for $u"; exit 1; }; done
pass "ten accounts exist"
# The answer of the identity provider for an account id: 200, 404, ...
kc_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 60 -H "Authorization: Bearer $(tok)" "$KC/admin/realms/c4/users/$1"; }
kc_enabled() { local v; v=$(A "$KC/admin/realms/c4/users/$1" | jq -r '.enabled'); echo "${v:-<read failed>}"; }
set_enabled() { A -X PUT "$KC/admin/realms/c4/users/$1" -d "{\"enabled\":$2}"; }
set_enabled "${ID[foreign1]}" false
expect "$(kc_enabled "${ID[foreign1]}")" "false" "foreign1 is disabled by the administrator"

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
command kubectl -n idp rollout status deploy/otel --timeout=300s >/dev/null && pass "OTLP collector up" || { fail "OTLP collector"; kubectl -n idp describe pods -l app=otel 2>&1 | tail -20; exit 1; }

step "4. This tree's chart: CRDs, a stand-in CRD for the declared accounts, the controller with the deletion OFF"
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
REPO=${IL_IMAGE%:*}; TAG=${IL_IMAGE##*:}
kubectl apply -f - >/dev/null <<CRD_END
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: keycloakusers.keycloak.ogen.krateo.io}
spec:
  group: keycloak.ogen.krateo.io
  scope: Namespaced
  names: {plural: keycloakusers, singular: keycloakuser, kind: KeycloakUser, listKind: KeycloakUserList}
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}
CRD_END
kubectl create ns "$KS" >/dev/null 2>&1
kubectl create ns people >/dev/null 2>&1
kubectl -n "$KS" create secret generic identity-lifecycle-idp --from-literal=clientSecret="$CS" >/dev/null
values() { # values <period, "" is off>
  cat <<VALEOF
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
identityProvider:
  secretNamespaces:
    - krateo-system
controller:
  pollInterval: ${POLL}s
image:
  repository: $REPO
  tag: "$TAG"
  pullPolicy: Never
userLifecycle:
  accessMark:
    enabled: true
    namespaceSelector:
      example.com/tenant: "true"
    ownerAnnotation: example.com/tenant-username
    label: example.com/access
    value: none
    triggerAnnotation: example.com/rechecked-at
  admissionPolicy:
    enabled: true
  search: everywhere
  sessionLifetimeSeconds: 3600
  accountDeletion:
    afterAccessEnded: "$1"
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.idp.svc:4318
VALEOF
}
values "" > "$W/values.yaml"
helm install il-crds "$W/identity-lifecycle-crds" -n "$KS" --wait --timeout 2m > "$W/hc.log" 2>&1 \
  && pass "identity-lifecycle-crds installed" || { fail "CRD chart install"; cat "$W/hc.log"; exit 1; }
helm install il "$W/identity-lifecycle" -n "$KS" -f "$W/values.yaml" --wait --timeout 5m > "$W/h.log" 2>&1 \
  && pass "identity-lifecycle installed with the deletion off" || { fail "chart install"; cat "$W/h.log"; diagnose; exit 1; }

ul() { # ul <username> <state>
  cat <<ULEOF
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata: {name: $1}
spec:
  username: $1
  state: $2
  identityProvider:
    type: keycloak
    baseURL: http://keycloak.idp.svc:8080
    realm: c4
    clientID: identity-lifecycle
    clientSecretRef: {name: identity-lifecycle-idp, namespace: krateo-system, key: clientSecret}
ULEOF
}
st() { kubectl get userlifecycle "$1" -o json | jq -r "$2 // empty"; }
gr_true() { [ "$(st "$1" '.status.conditions[]? | select(.type=="GrantsRemoved") | .status')" = True ]; }
del_state() { st "$1" '.status.accountDeletion.state'; }
del_reason() { st "$1" '.status.accountDeletion.reason'; }
is_state() { [ "$(del_state "$1")" = "$2" ]; }
is_reason() { [ "$(del_reason "$1")" = "$2" ]; }
secs() { date -u -d "$1" +%s; }
ago() { date -u -d "-$1" +%Y-%m-%dT%H:%M:%SZ; }

# backdate <name> [due]: the disabling and sign-out times and GrantsRemoved's transition move 32 days into the past; with "due" the shown
# date is 2 hours ago and was shown 25 hours ago.
backdate() {
  local s="" d=""
  [ "${2:-}" = due ] && { s=$(ago "25 hours"); d=$(ago "2 hours"); }
  for _ in 1 2 3 4 5 6; do
    kubectl get userlifecycle "$1" -o json | jq --arg t "$(ago '32 days')" --arg s "$s" --arg d "$d" '
      .status |= (reduce ("accountDisabledAt","accountDisabledSeenAt","sessionsLoggedOutAt","deactivatedAt") as $k (.; if .[$k] != null then .[$k] = $t else . end)
        | .conditions |= map(if .type == "GrantsRemoved" then .lastTransitionTime = $t else . end)
        | if $s != "" and .accountDeletion != null then .accountDeletion.shownAt = $s | .accountDeletion.dueAt = $d else . end)' \
      | kubectl replace --subresource=status -f - >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "$1: the status could not be moved into the past"; return 1
}
# make_due <name>: the access ended long ago and the date was shown long enough ago.
make_due() {
  backdate "$1"
  waitFor 60 gr_true "$1" && waitFor 60 sh -c "[ -n \"\$(kubectl get userlifecycle $1 -o jsonpath='{.status.accountDeletion.state}')\" ]" \
    || { fail "$1: no date to move (GrantsRemoved, accountDeletion)"; return 1; }
  backdate "$1" due
}
# looked_again <name>: the controller has made a pass since: a marker put into the status is overwritten by it.
looked_again() {
  local path='.status.accountDeletion.message'
  if [ -n "$(del_state "$1")" ]; then
    kubectl patch userlifecycle "$1" --subresource=status --type merge -p '{"status":{"accountDeletion":{"message":"probe"}}}' >/dev/null || return 1
  else
    path='.status.conditions[]? | select(.type=="Ready") | .message'
    for _ in 1 2 3 4 5; do
      kubectl get userlifecycle "$1" -o json | jq '.status.conditions |= map(if .type == "Ready" then .message = "probe" else . end)' \
        | kubectl replace --subresource=status -f - >/dev/null 2>&1 && break
      sleep 1
    done
  fi
  for _ in $(seq 1 90); do [ "$(st "$1" "$path")" != probe ] && return 0; sleep 2; done
  return 1
}
# kept <name> <label>: after more than two poll intervals the controller has looked again and the account is still there.
kept() {
  sleep "$QUIET"
  looked_again "$1" && pass "$2: the controller looked again" || fail "$2: no pass seen (the marker stayed)"
  expect "$(kc_code "${ID[$1]}")" "200" "$2: the account is still there"
}
deleted() { # deleted <name> <label>
  waitFor 120 is_state "$1" Deleted && pass "$2: state Deleted" || { fail "$2: state '$(del_state "$1")' reason '$(del_reason "$1")': $(st "$1" '.status.accountDeletion.message')"; diagnose; }
  expect "$(kc_code "${ID[$1]}")" "404" "$2: the identity provider answers 404 for the id"
  [ -n "$(st "$1" '.status.accountDeletion.deletedAt')" ] && pass "$2: deletedAt is set" || fail "$2: no deletedAt"
}
records() {
  { cat "$W/records.json" 2>/dev/null; kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null; } | audit_lines \
    | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]? | {t: (.timeUnixNano // .observedTimeUnixNano // "0" | tostring), body: (.body.stringValue // ""),
      a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})}]'
}
delrecs() { records | jq -c --arg u "$1" '[.[] | select(.a["krateo.action"] == "user.delete" and .a["krateo.audit.affected_user.name"] == $u)] | sort_by(.t | tonumber)'; }
phase_count() { delrecs "$1" | jq --arg p "$2" '[.[] | select(.a["krateo.audit.record_phase"] == $p)] | length'; }
# no_delrecs <name> <label>: no user.delete record for this person, in a file that does hold records that name people.
no_delrecs() {
  expect "$([ "$(records | jq '[.[] | select(.a["krateo.audit.affected_user.name"] != null)] | length')" -ge 1 ] && echo yes)" "yes" "$2: control, the searched records name people"
  expect "$(delrecs "$1" | jq length)" "0" "$2: no user.delete record"
}
one_and_one() { # one_and_one <name> <label>
  for _ in $(seq 1 30); do [ "$(phase_count "$1" result)" -ge 1 ] && break; sleep 2; done
  sleep 5
  local r; r=$(delrecs "$1")
  expect "$(echo "$r" | jq '[.[] | select(.a["krateo.audit.record_phase"] == "intent")] | length')" "1" "$2: exactly one intent record"
  expect "$(echo "$r" | jq '[.[] | select(.a["krateo.audit.record_phase"] == "result" and .a["krateo.audit.outcome"] == "success")] | length')" "1" "$2: exactly one result record, success"
  expect "$(echo "$r" | jq 'length')" "2" "$2: and no other user.delete record"
  expect "$(echo "$r" | jq '[.[].a["krateo.audit.request_id"] // "none"] | unique | if length == 1 and .[0] != "none" then "same" else "differ" end' -r)" "same" "$2: both carry the same request id"
  expect "$(echo "$r" | jq -r --arg id "${ID[$1]}" '[.[] | select(.a["krateo.audit.affected_user.uid"] == $id)] | length')" "2" "$2: both carry the account's id"
  expect "$(echo "$r" | jq -r '(map(select(.a["krateo.audit.record_phase"] == "intent")) | .[0].t | tonumber) < (map(select(.a["krateo.audit.record_phase"] == "result")) | .[0].t | tonumber)')" "true" "$2: the intent is earlier than the result"
}

step "5. Everybody is deactivated; the end of access is waited for"
for u in $LEAVERS; do ul "$u" Deactivated | kubectl apply -f - >/dev/null; done
ul active1 Active | kubectl apply -f - >/dev/null
all_true() { local u; for u in $LEAVERS; do gr_true "$u" || return 1; done; }
waitFor 450 all_true && pass "GrantsRemoved is True for the nine" || { for u in $LEAVERS; do echo "$u: $(st "$u" '.status.conditions')"; done; fail "GrantsRemoved"; diagnose; exit 1; }
for u in $LEAVERS; do [ "$(kc_enabled "${ID[$u]}")" = false ] || fail "$u is not disabled"; done

step "row 1: deletion off"
backdate leaver1
waitFor 60 gr_true leaver1 || fail "row 1: GrantsRemoved of leaver1"
kept leaver1 "row 1"
expect "$(st leaver1 '.status.accountDeletion')" "" "row 1: no status.accountDeletion"
no_delrecs leaver1 "row 1"

step "the deletion is switched on (720h)"
save_log
values 720h > "$W/values-on.yaml"
helm upgrade il "$W/identity-lifecycle" -n "$KS" -f "$W/values-on.yaml" --wait --timeout 5m > "$W/h-on.log" 2>&1 \
  && pass "upgraded with accountDeletion.afterAccessEnded=720h" || { fail "upgrade"; cat "$W/h-on.log"; diagnose; exit 1; }

step "row 2: on, not due"
waitFor 120 is_state leaver2 Waiting && pass "row 2: leaver2 is Waiting" || fail "row 2: state '$(del_state leaver2)' $(del_reason leaver2)"
SHOWN=$(st leaver2 '.status.accountDeletion.shownAt'); DUE=$(st leaver2 '.status.accountDeletion.dueAt')
expect "$([ $(($(secs "$DUE") - $(secs "$SHOWN"))) -ge 86400 ] && echo yes)" "yes" "row 2: dueAt ($DUE) is at least 24 h after shownAt ($SHOWN)"
expect "$([ $(($(secs "$DUE") - $(date -u +%s))) -gt $((29*86400)) ] && echo yes)" "yes" "row 2: and about 720h after the end of access"
kept leaver2 "row 2"

step "row 3: due by the period and by the status, shown just now"
waitFor 60 is_state leaver1 Waiting || fail "row 3: leaver1 is '$(del_state leaver1)' $(del_reason leaver1)"
kubectl patch userlifecycle leaver1 --subresource=status --type merge -p "{\"status\":{\"accountDeletion\":{\"dueAt\":\"$(ago '1 hour')\"}}}" >/dev/null || fail "row 3: status patch"
kept leaver1 "row 3"
expect "$(del_state leaver1)" "Waiting" "row 3: state Waiting"
SHOWN=$(st leaver1 '.status.accountDeletion.shownAt'); DUE=$(st leaver1 '.status.accountDeletion.dueAt')
expect "$(($(secs "${DUE:-now}") - $(secs "${SHOWN:-now}")))" "86400" "row 3: dueAt is 24 h after shownAt again"

step "row 4: shown 25 h ago and due"
backdate leaver1 due
deleted leaver1 "row 4"
one_and_one leaver1 "row 4"

step "row 5: paused"
kubectl patch userlifecycle leaver2 --type merge -p '{"spec":{"accountDeletionPaused":true}}' >/dev/null
make_due leaver2
waitFor 60 is_state leaver2 Paused && pass "row 5: state Paused" || fail "row 5: state '$(del_state leaver2)'"
kept leaver2 "row 5"
expect "$(del_state leaver2)" "Paused" "row 5: still Paused"
no_delrecs leaver2 "row 5"
kubectl patch userlifecycle leaver2 --type merge -p '{"spec":{"accountDeletionPaused":false}}' >/dev/null
deleted leaver2 "row 5, unpaused"

step "row 6a: enabled by hand"
# While the controller runs, it disables an account that somebody enabled again, and the date is taken away with GrantsRemoved.
waitFor 60 is_state leaver3 Waiting || fail "row 6a: leaver3 is '$(del_state leaver3)' $(del_reason leaver3)"
set_enabled "${ID[leaver3]}" true
waitFor 60 sh -c "[ -z \"\$(kubectl get userlifecycle leaver3 -o jsonpath='{.status.accountDeletion.state}')\" ]" && pass "row 6a: the date is taken away" || fail "row 6a: still '$(del_state leaver3)' $(del_reason leaver3)"
disabled_again() { [ "$(kc_enabled "${ID[leaver3]}")" = false ]; }
waitFor 60 disabled_again && pass "row 6a: the account is disabled again" || fail "row 6a: still enabled"
sleep "$QUIET" # the sessions are ended and the times noted after the disabling
expect "$(kc_code "${ID[leaver3]}")" "200" "row 6a: and it is there"
# The account is enabled between the intent and the call: the state a controller that stopped there leaves (intent stored, no call made).
backdate leaver3; waitFor 60 gr_true leaver3 || fail "row 6a: GrantsRemoved did not return"
waitFor 60 is_state leaver3 Waiting || fail "row 6a: leaver3 is '$(del_state leaver3)' $(del_reason leaver3)"
save_log
command kubectl -n "$KS" scale deploy/identity-lifecycle-controller --replicas=0 >/dev/null
waitFor 60 sh -c "[ -z \"\$(kubectl -n $KS get pods -o name | grep identity-lifecycle-controller)\" ]" || fail "row 6a: the controller did not stop"
set_enabled "${ID[leaver3]}" true
kubectl patch userlifecycle leaver3 --subresource=status --type merge -p "{\"status\":{\"accountDeletion\":{\"state\":\"Deleting\",\"dueAt\":\"$(ago '2 hours')\",\"shownAt\":\"$(ago '25 hours')\",\"intentRecordedAt\":\"$(ago '1 minute')\",\"requestId\":\"$(cat /proc/sys/kernel/random/uuid)\",\"reason\":\"\"}}}" >/dev/null || fail "row 6a: status patch"
command kubectl get userlifecycle leaver3 -w -o json 2>/dev/null | jq --unbuffered -c '.status.accountDeletion' > "$W/watch-leaver3.jsonl" & WATCH=$!
command kubectl -n "$KS" scale deploy/identity-lifecycle-controller --replicas=1 >/dev/null
command kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=300s >/dev/null || fail "row 6a: the controller did not start"
sleep "$QUIET"
kill $WATCH 2>/dev/null; WATCH=""
expect "$(kc_code "${ID[leaver3]}")" "200" "row 6a: enabled between the intent and the call: not deleted"
expect "$([ "$(jq -s '[.[] | select(.reason == "AccountEnabled")] | length' "$W/watch-leaver3.jsonl")" -ge 1 ] && echo yes)" "yes" "row 6a: held back with reason AccountEnabled (seen on the watch)"
waitFor 60 disabled_again && pass "row 6a: then disabled again by the controller" || fail "row 6a: left enabled"
# The reason is gone (disabled): deleted.
if [ "$(kc_code "${ID[leaver3]}")" = 200 ]; then make_due leaver3; fi
deleted leaver3 "row 6a, disabled again"
for _ in $(seq 1 30); do [ "$(phase_count leaver3 result)" -ge 1 ] && break; sleep 2; done
sleep 5
R=$(delrecs leaver3)
expect "$(echo "$R" | jq '[.[] | select(.a["krateo.audit.record_phase"] == "result")] | length')" "1" "row 6a: exactly one result record"
expect "$(echo "$R" | jq '[.[] | select(.a["krateo.audit.record_phase"] == "result" and .a["krateo.audit.outcome"] == "success")] | length')" "1" "row 6a: and it is a success"
expect "$(echo "$R" | jq '(map(select(.a["krateo.audit.record_phase"] == "result")) | .[0].a["krateo.audit.request_id"]) as $r | $r != null and ([.[] | select(.a["krateo.audit.record_phase"] == "intent" and .a["krateo.audit.request_id"] == $r)] | length) >= 1')" "true" "row 6a: the result's request id has its own intent record"
echo "row 6a records (phase, outcome, time, request id): $(echo "$R" | jq -c '[.[] | [.a["krateo.audit.record_phase"], .a["krateo.audit.outcome"], .t, .a["krateo.audit.request_id"]]]')"

step "row 6b: an AccountInvitation that would make the account again"
kubectl apply -f - >/dev/null <<INV_END
apiVersion: identity.krateo.io/v1alpha1
kind: AccountInvitation
metadata: {name: leaver4, namespace: people}
spec: {username: leaver4, email: leaver4@example.invalid, firstName: Test, lastName: Person}
INV_END
make_due leaver4
waitFor 60 is_reason leaver4 InvitationWouldCreateAccount && pass "row 6b: Blocked, InvitationWouldCreateAccount" || fail "row 6b: '$(del_state leaver4)' '$(del_reason leaver4)'"
expect "$(st leaver4 '.status.accountDeletion.message' | grep -c 'AccountInvitation people/leaver4')" "1" "row 6b: the message names the invitation"
kept leaver4 "row 6b"
no_delrecs leaver4 "row 6b"
kubectl -n people delete accountinvitation leaver4 --wait=true >/dev/null
deleted leaver4 "row 6b, invitation gone"

step "row 6c: a link to an outside identity provider"
A -X POST "$KC/admin/realms/c4/identity-provider/instances" -d '{"alias":"corp","providerId":"oidc","config":{"clientId":"x","clientSecret":"x","authorizationUrl":"https://idp.example.com/auth","tokenUrl":"https://idp.example.com/token"}}'
A -X POST "$KC/admin/realms/c4/users/${ID[leaver5]}/federated-identity/corp" -d '{"identityProvider":"corp","userId":"ext-leaver5","userName":"leaver5"}'
expect "$(A "$KC/admin/realms/c4/users/${ID[leaver5]}/federated-identity" | jq length)" "1" "row 6c: the account is linked"
make_due leaver5
waitFor 60 is_reason leaver5 LinkedToIdentityProvider && pass "row 6c: Blocked, LinkedToIdentityProvider" || fail "row 6c: '$(del_state leaver5)' '$(del_reason leaver5)'"
expect "$(st leaver5 '.status.accountDeletion.message' | grep -c corp)" "1" "row 6c: the message names the provider"
kept leaver5 "row 6c"
no_delrecs leaver5 "row 6c"
A -X DELETE "$KC/admin/realms/c4/users/${ID[leaver5]}/federated-identity/corp"
deleted leaver5 "row 6c, link removed"

step "row 7: the audit plane is unreachable when the deletion is due"
waitFor 60 is_state leaver6 Waiting || fail "row 7: leaver6 is '$(del_state leaver6)' $(del_reason leaver6)"
save_records
command kubectl -n idp scale deploy/otel --replicas=0 >/dev/null
waitFor 60 sh -c '[ -z "$(kubectl -n idp get pods -l app=otel -o name)" ]' || fail "row 7: the collector did not stop"
make_due leaver6
waitFor 90 is_reason leaver6 AuditRecordNotConfirmed && pass "row 7: Blocked, AuditRecordNotConfirmed" || fail "row 7: '$(del_state leaver6)' '$(del_reason leaver6)'"
kept leaver6 "row 7"
expect "$(st leaver6 '.status.accountDeletion.intentRecordedAt')" "" "row 7: the intent does not count while the collector is away"
UP=$(date -u +%s)
command kubectl -n idp scale deploy/otel --replicas=1 >/dev/null
command kubectl -n idp rollout status deploy/otel --timeout=300s >/dev/null || fail "row 7: the collector did not start"
deleted leaver6 "row 7, collector back"
# An attempt that was not confirmed in time may still be delivered later, as another line of the same record (request id, phase, action,
# account id). So the records are counted by that, and the status says when the trail accepted the intent.
for _ in $(seq 1 30); do [ "$(phase_count leaver6 result)" -ge 1 ] && break; sleep 2; done
sleep 30
R=$(delrecs leaver6)
echo "row 7: collector scaled up at $UP; records (phase, outcome, time, request id): $(echo "$R" | jq -c '[.[] | [.a["krateo.audit.record_phase"], .a["krateo.audit.outcome"], .t, .a["krateo.audit.request_id"]]]')"
expect "$(echo "$R" | jq '[.[] | [.a["krateo.audit.request_id"], .a["krateo.audit.record_phase"], .a["krateo.action"], .a["krateo.audit.affected_user.uid"]]] | unique | length')" "2" "row 7: two records by what identifies them"
expect "$(echo "$R" | jq -c '[.[].a["krateo.audit.record_phase"]] | unique')" '["intent","result"]' "row 7: one intent and one result"
expect "$(echo "$R" | jq -r '[.[].a["krateo.audit.request_id"] // "none"] | unique | if length == 1 and .[0] != "none" then "same" else "differ" end')" "same" "row 7: every line carries the same request id"
expect "$(echo "$R" | jq -r --arg id "${ID[leaver6]}" 'length > 0 and all(.[]; .a["krateo.audit.affected_user.uid"] == $id)')" "true" "row 7: every line carries the account's id"
expect "$(echo "$R" | jq '[.[] | select(.a["krateo.audit.record_phase"] == "intent")] | length >= 1')" "true" "row 7: at least one intent line"
expect "$(echo "$R" | jq '[.[] | select(.a["krateo.audit.record_phase"] == "result")] | length')" "1" "row 7: exactly one result line"
expect "$(echo "$R" | jq '[.[] | select(.a["krateo.audit.record_phase"] == "result" and .a["krateo.audit.outcome"] == "success")] | length')" "1" "row 7: and it is a success"
expect "$(echo "$R" | jq '(map(select(.a["krateo.audit.record_phase"] == "result")) | .[0].t | tonumber) as $r | all(.[] | select(.a["krateo.audit.record_phase"] == "intent"); (.t | tonumber) <= $r)')" "true" "row 7: no intent line is later than the result"
RECORDED=$(st leaver6 '.status.accountDeletion.intentRecordedAt')
expect "$([ -n "$RECORDED" ] && [ "$(secs "$RECORDED")" -ge "$UP" ] && echo yes)" "yes" "row 7: the intent counted only once the collector was back (intentRecordedAt $RECORDED)"

step "row 7b: the account is gone already when the deletion goes on"
declare -A RID
for u in leaver7 leaver8; do backdate "$u"; waitFor 60 is_state "$u" Waiting || fail "row 7b: $u is '$(del_state "$u")' $(del_reason "$u")"; done
save_log
command kubectl -n "$KS" scale deploy/identity-lifecycle-controller --replicas=0 >/dev/null
waitFor 60 sh -c "[ -z \"\$(kubectl -n $KS get pods -o name | grep identity-lifecycle-controller)\" ]" || fail "row 7b: the controller did not stop"
gone_patch() { # gone_patch <name> <state> <reason>: what a pass leaves that sent the call and did not note its success; then the account goes
  RID[$1]=$(cat /proc/sys/kernel/random/uuid)
  kubectl patch userlifecycle "$1" --subresource=status --type merge -p "{\"status\":{\"accountDeletion\":{\"state\":\"$2\",\"reason\":\"$3\",\"dueAt\":\"$(ago '2 hours')\",\"shownAt\":\"$(ago '25 hours')\",\"intentRecordedAt\":\"$(ago '1 minute')\",\"requestId\":\"${RID[$1]}\"}}}" >/dev/null || fail "row 7b: status patch of $1"
  A -X DELETE "$KC/admin/realms/c4/users/${ID[$1]}"
  expect "$(kc_code "${ID[$1]}")" "404" "row 7b: control, the account of $1 is gone before the controller is back"
}
gone_patch leaver7 Deleting ""
gone_patch leaver8 Blocked DeleteFailed
command kubectl -n "$KS" scale deploy/identity-lifecycle-controller --replicas=1 >/dev/null
command kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=300s >/dev/null || fail "row 7b: the controller did not start"
for u in leaver7 leaver8; do
  deleted "$u" "row 7b, $u"
  for _ in $(seq 1 30); do [ "$(phase_count "$u" result)" -ge 1 ] && break; sleep 2; done
  sleep 5
  R=$(delrecs "$u")
  echo "row 7b records of $u (phase, outcome, request id): $(echo "$R" | jq -c '[.[] | [.a["krateo.audit.record_phase"], .a["krateo.audit.outcome"], .a["krateo.audit.request_id"]]]')"
  expect "$(echo "$R" | jq '[.[] | select(.a["krateo.audit.record_phase"] == "result" and .a["krateo.audit.outcome"] == "success")] | length')" "1" "row 7b, $u: one result record, success"
  expect "$(echo "$R" | jq length)" "1" "row 7b, $u: and nothing else, no second intent"
  expect "$(echo "$R" | jq -r '.[0].a["krateo.audit.request_id"]')" "${RID[$u]}" "row 7b, $u: under the stored request id"
  expect "$(echo "$R" | jq -r '.[0].a["krateo.audit.affected_user.uid"]')" "${ID[$u]}" "row 7b, $u: with the account's id"
done

step "row 8: an Active person, and an account somebody else disabled"
waitFor 60 is_reason foreign1 AccountNotDisabledByThisLifecycle && pass "row 8: foreign1 Blocked, AccountNotDisabledByThisLifecycle" || fail "row 8: foreign1 '$(del_state foreign1)' '$(del_reason foreign1)'"
make_due foreign1
kept foreign1 "row 8, foreign1 due"
expect "$(del_reason foreign1)" "AccountNotDisabledByThisLifecycle" "row 8: foreign1 is left, same reason"
no_delrecs foreign1 "row 8"
kept active1 "row 8, active1"
expect "$(kc_enabled "${ID[active1]}")" "true" "row 8: active1 is enabled"
expect "$(st active1 '.status.accountDeletion')" "" "row 8: active1 has no status.accountDeletion"
no_delrecs active1 "row 8"

step "row 9: after the deletion an account is made again under the username"
expect "$(uidof leaver1)" "" "row 9: the controller made no account for leaver1"
A -X POST "$KC/admin/realms/c4/users" -d '{"username":"leaver1","enabled":true,"email":"leaver1@example.invalid","emailVerified":true,"firstName":"Test","lastName":"Person"}'
NEW=$(uidof leaver1)
[ -n "$NEW" ] && [ "$NEW" != "${ID[leaver1]}" ] && pass "row 9: a new account with another id" || fail "row 9: no new account"
exists_again() { st leaver1 '.status.conditions[]? | select(.type=="Ready") | .message' | grep -q 'exists again'; }
waitFor 60 exists_again && pass "row 9: Ready says the account exists again (the controller looked)" || fail "row 9: Ready: $(st leaver1 '.status.conditions[]? | select(.type=="Ready") | .message')"
sleep "$QUIET"
expect "$(kc_enabled "$NEW")" "true" "row 9: the new account is left enabled"
expect "$(kc_code "$NEW")" "200" "row 9: and is there"
expect "$(del_state leaver1)" "Deleted" "row 9: the UserLifecycle stays, state Deleted"
expect "$(delrecs leaver1 | jq length)" "2" "row 9: no further user.delete record"

step "row 9b: the list of the groups an account was taken out of goes with the account"
helm upgrade il "$W/identity-lifecycle" -n "$KS" -f "$W/values-on.yaml" --set userLifecycle.providerGroups.enabled=true --wait --timeout 5m > "$W/h-list.log" 2>&1 \
  && pass "row 9b: providerGroups on" || { fail "row 9b: upgrade"; cat "$W/h-list.log"; }
A -X POST "$KC/admin/realms/c4/groups" -d '{"name":"listed"}'
GID=$(A "$KC/admin/realms/c4/groups?search=listed" | jq -r '.[0].id')
A -X POST "$KC/admin/realms/c4/users" -d '{"username":"leaver9","enabled":true,"email":"leaver9@example.invalid","emailVerified":true,"firstName":"Test","lastName":"Person"}'
ID[leaver9]=$(uidof leaver9)
A -X PUT "$KC/admin/realms/c4/users/${ID[leaver9]}/groups/$GID"
ul leaver9 Deactivated | kubectl apply -f - >/dev/null
listed() { [ "$(st leaver9 '[.status.removedGroups.items[]?.path] | join(",")')" = /listed ]; }
waitFor 120 listed && pass "row 9b: the list names the group" || fail "row 9b: $(st leaver9 '.status.removedGroups')"
waitFor 450 gr_true leaver9 || fail "row 9b: GrantsRemoved of leaver9"
waitFor 120 is_state leaver9 Waiting || fail "row 9b: leaver9 is '$(del_state leaver9)' $(del_reason leaver9)"
expect "$(st leaver9 '.status.removedGroups.state')" "Kept" "row 9b: while the account is there the list stays"
make_due leaver9
deleted leaver9 "row 9b"
expect "$(kubectl get userlifecycle leaver9 -o json | jq '.status | has("removedGroups")')" "false" "row 9b: with the account the list is gone"

step "row 9c: a UserLifecycle that names the id of an account that is gone, with the retirement of usernames off"
A -X POST "$KC/admin/realms/c4/users" -d '{"username":"named1","enabled":true,"email":"named1@example.invalid","emailVerified":true,"firstName":"Test","lastName":"Person"}'
ID[named1]=$(uidof named1); [ -n "${ID[named1]}" ] || fail "row 9c: no account for named1"
ID[named2]=0b2c6c1e-7777-4888-8999-aaaabbbbcccc
expect "$(kc_code "${ID[named2]}")" "404" "row 9c: control, the identity provider has no account with the other id"
with_id() { ul "$1" "$2" | sed "s/^  state: .*/&\n  deletedAccountID: \"$3\"/"; }
refused() { # refused <label> <text> <command...>
  local l=$1 t=$2; shift 2
  "$@" > "$W/refused.txt" 2>&1 && { fail "$l: accepted"; return; }
  grep -q "$t" "$W/refused.txt" && pass "$l: refused" || fail "$l: another refusal: $(head -c 300 "$W/refused.txt")"
}
with_id named1 Active "${ID[named1]}" > "$W/named.yaml"
refused "row 9c: created Active with the field" "only while state is Deactivated" kubectl create -f "$W/named.yaml"
for u in named1 named2; do with_id "$u" Deactivated "${ID[$u]}" | kubectl apply -f - >/dev/null && pass "row 9c: $u written" || fail "row 9c: $u not written"; done
refused "row 9c: set Active" "only while state is Deactivated" kubectl patch userlifecycle named1 --type merge -p '{"spec":{"state":"Active"}}'
refused "row 9c: another id" "cannot be changed or taken out" kubectl patch userlifecycle named1 --type merge -p '{"spec":{"deletedAccountID":"another"}}'
refused "row 9c: taken out" "cannot be changed or taken out" kubectl patch userlifecycle named1 --type merge -p '{"spec":{"deletedAccountID":null}}'
kubectl label userlifecycle named1 example.com/a=b >/dev/null && pass "row 9c: another change goes through" || fail "row 9c: a label is refused"
not_available() { [ "$(st "$1" '.status.usernameRetirement.reason')" = RetirementNotAvailable ]; }
for u in named1 named2; do
  waitFor 60 not_available "$u" && pass "row 9c: $u: RetirementNotAvailable" || fail "row 9c: $u: $(st "$u" '.status.usernameRetirement')"
done
sleep "$QUIET"
for u in named1 named2; do
  looked_again "$u" && pass "row 9c: $u: the controller looked again" || fail "row 9c: $u: no pass seen (the marker stayed)"
  expect "$(st "$u" '[.status.accountID, .status.accountDeletion, .status.accountDisabledAt] | map(select(. != null)) | length')" "0" "row 9c: $u: nothing is done for it"
done
expect "$(kc_enabled "${ID[named1]}")" "true" "row 9c: the account that exists is left enabled"

step "row 9d: an account that is made again under the username of a deactivated person"
person() { # person <username>: makes an enabled account and notes its id
  A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"$1\",\"enabled\":true,\"email\":\"$1@example.invalid\",\"emailVerified\":true,\"firstName\":\"Test\",\"lastName\":\"Person\"}"
  ID[$1]=$(uidof "$1"); [ -n "${ID[$1]}" ] || fail "row 9d: no account for $1"
}
other() { st "$1" '.status.conditions[]? | select(.type=="UsernameOfAnotherAccount") | "\(.status) \(.reason)"'; }
other_is() { [ "$(other "$1")" = "$2" ]; }
ready_reason() { st "$1" '.status.conditions[]? | select(.type=="Ready") | .reason'; }
noted() { [ "$(st "$1" '.status.accountID')" = "$2" ] && [ -n "$(st "$1" '.status.accountDisabledAt')" ]; }
off() { [ "$(kc_enabled "$1")" = false ]; }
declare -A OLD
for u in again1 again2; do person "$u"; ul "$u" Deactivated | kubectl apply -f - >/dev/null; done
for u in again1 again2; do
  waitFor 60 noted "$u" "${ID[$u]}" || fail "row 9d: $u is not disabled"
  OLD[$u]=${ID[$u]}
  A -X DELETE "$KC/admin/realms/c4/users/${ID[$u]}"
  expect "$(kc_code "${OLD[$u]}")" "404" "row 9d: $u: the account does not exist any more"
  person "$u"
  waitFor 60 other_is "$u" "True AccountEnabled" && pass "row 9d: $u: report: the other account is named" || fail "row 9d: $u: '$(other "$u")'"
  expect "$(ready_reason "$u")" "AccountChanged" "row 9d: $u: report: Ready says AccountChanged"
done
sleep "$QUIET"
for u in again1 again2; do expect "$(kc_enabled "${ID[$u]}") $(st "$u" '.status.accountID')" "true ${OLD[$u]}" "row 9d: $u: report: the account is left enabled, and the object is about the first one"; done
ul again1 Deactivated | sed 's/name: again1}/name: again1-new}/' | kubectl apply -f - >/dev/null
waitFor 60 off "${ID[again1]}" && pass "row 9d: again1: another UserLifecycle ends the access of the account" || fail "row 9d: again1-new: $(st again1-new '.status.conditions')"
waitFor 60 other_is again1 "True AccountDisabled" && pass "row 9d: again1: the first one says that it is disabled" || fail "row 9d: again1: '$(other again1)'"
st again1 '.status.conditions[]? | select(.type=="UsernameOfAnotherAccount") | .message' | grep -q '"again1-new" is about that account' && pass "row 9d: again1: and names the other UserLifecycle" || fail "row 9d: again1: no other UserLifecycle named"
helm upgrade il "$W/identity-lifecycle" -n "$KS" -f "$W/values-on.yaml" --set userLifecycle.accountMadeAgain=deactivate --wait --timeout 5m > "$W/h-again.log" 2>&1 \
  && pass "row 9d: accountMadeAgain=deactivate" || { fail "row 9d: upgrade"; cat "$W/h-again.log"; }
waitFor 60 noted again2 "${ID[again2]}" && pass "row 9d: again2: deactivate: the object is about the account there is now" || fail "row 9d: again2: $(st again2 '.status.accountID') $(st again2 '.status.conditions')"
expect "$(kc_enabled "${ID[again2]}")" "false" "row 9d: again2: deactivate: the account is disabled"
expect "$(st again2 '[.status.earlierAccounts[]?.accountID] | join(",")')" "${OLD[again2]}" "row 9d: again2: deactivate: the first id is kept"
expect "$(other again2)" "" "row 9d: again2: deactivate: nothing is reported any more"
expect "$(st again1 '.status.accountID')" "${OLD[again1]}" "row 9d: again1: deactivate: another UserLifecycle is about the account, so this one stays as it is"

step "row 10: the log and the records"
save_log
expect "$([ "$(grep -c 'userlifecycle' "$W/controller.log")" -ge 1 ] && echo yes)" "yes" "row 10: control, the controller log is read"
expect "$(grep -ci forbidden "$W/controller.log")" "0" "row 10: no Forbidden in the controller log"
records | jq -c '.[] | select(.a["krateo.action"] == "user.delete")' > "$W/delete-records.jsonl"
expect "$([ "$(grep -c 'leaver1' "$W/delete-records.jsonl")" -ge 2 ] && echo yes)" "yes" "row 10: control, the user.delete records are in the searched file"
expect "$(grep -c '@example' "$W/delete-records.jsonl")" "0" "row 10: no e-mail address in the user.delete records"
expect "$([ "$(grep -ciE 'userlifecycle|leaver' "$W/controller.log")" -ge 1 ] && echo yes)" "yes" "row 10: control, the searched log speaks of the lifecycles"
echo "row 10: $(wc -l < "$W/controller.log") controller log lines, $(grep -ci delet "$W/controller.log") about deletions"
expect "$(grep -c '@example' "$W/controller.log")" "0" "row 10: no e-mail address in the controller log"

echo
[ "$FAILS" -gt 0 ] && { echo "$FAILS check(s) failed"; diagnose; exit 1; }
echo "ALL PASS"
