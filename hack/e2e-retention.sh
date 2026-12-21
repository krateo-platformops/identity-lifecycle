#!/usr/bin/env bash
# Retention of decided access requests end to end, on a disposable kind cluster, with no credentials.
#
#   usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> \
#          hack/e2e-retention.sh
#
# The controller is the image built from THIS tree, the chart and CRDs are this tree's, Kyverno stamps the
# decisions (real policies from the chart), and the real apiserver runs the CRD's CEL rules and the chart's
# RBAC. The audit plane is real: the controller exports its audit records over OTLP/HTTP to an OpenTelemetry
# Collector that writes them to a file, which this script reads. Only the identity provider and authn's
# username check are stand-ins (one pod); the GroupMembership's KOG part is played by a loop, as in
# hack/e2e-prior-trial.sh.
#
# DELETION IS PERMANENT: a request that passes every gate below is gone, with its personal data.
#
# Proves (PASS/FAIL lines):
#   A. CONTROL, retention OFF (the chart default): an approved request stays long past the window, nothing is
#      recorded or deleted, status.audit is empty.
#   B. retention ON (accessRequest.retention.afterDecision=$RETENTION):
#      1. a request decided BEFORE retention was turned on is recorded in the audit trail first, then deleted;
#      2. an approved and a rejected request are NOT deleted before the window (they exist, their decision is
#         already confirmed: status.audit.decisionRecordedAt, and the trail holds the decision record with the
#         decider as actor), and ARE deleted after it, with a deletion record in the trail first;
#      3. a pending request is never deleted;
#      4. the join GroupMembership of the approved request and its identity-provider user remain;
#      5. no audit record carries the requesters' personal data;
#      6. with the OTLP sink DOWN, a request past its window is KEPT with the RetentionBlocked condition
#         (AuditRecordNotConfirmed) and a Warning event, status.audit is empty; once the sink is back it is
#         recorded and deleted.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
: "${IL_IMAGE:?the controller image loaded into the cluster (repository:tag)}"

KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}"  # Kyverno v1.19.2 (policies.kyverno.io/v1)
AUTHN_VERSION="${AUTHN_VERSION:-0.61.0}"                 # authn-crds: the mapping CRD the chart's ServiceAccount mapping needs
STUB_IMAGE="${STUB_IMAGE:-python:3.12-alpine}"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
RETENTION=2m; RET_S=120   # the window of the arm: short, so CI can wait it out

ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/hack/audit-lines.sh"
NS=krateo-access-requests
KS=krateo-system
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
MEMBERS_PID=
trap '[ -z "$MEMBERS_PID" ] || kill "$MEMBERS_PID" 2>/dev/null; rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
has() { if grep -qF -- "$2" <<<"$1"; then pass "$3"; else fail "$3 (missing '$2' in: $1)"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
diagnose() {
  echo "--- diagnostics"
  for n in "$KS" "$NS" kyverno; do kubectl -n "$n" get pods -o wide 2>&1 | head -12; kubectl -n "$n" get events --sort-by=.lastTimestamp 2>&1 | tail -8; done
  kubectl -n "$KS" logs deploy/identity-lifecycle-controller --tail=80 2>&1 | tail -80
  kubectl -n "$KS" logs deploy/stub --tail=30 2>&1 | tail -30
  kubectl -n "$NS" get accessrequests -o yaml 2>&1 | head -150
}

ADMIN=(--as=e2e-admin --as-group=admins)
CTRL=system:serviceaccount:$KS:identity-lifecycle-controller
ar() { kubectl -n "$NS" get accessrequest "$1" -o jsonpath="$2" 2>/dev/null; }
cmkey() { kubectl -n "$KS" get configmap "$1" -o json | jq -r --arg k "$2" '.data[$k] // "<absent>"'; }
cmkeys() { kubectl -n "$KS" get configmap "$1" -o json | jq -r '(.data // {}) | keys | join(",")'; }
stub_users() { kubectl -n "$KS" exec deploy/stub -- wget -qO- http://127.0.0.1:8080/__state | jq -r '.users | join(",")'; }
mkar() { # mkar <name> <username>
  local out i
  for i in $(seq 1 30); do
    out=$(kubectl -n "$NS" create -f - 2>&1 <<MKEOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: $1, namespace: $NS}
spec: {firstName: "Ex", lastName: "Why", email: "$1@e2e.example.invalid", company: "C", country: "IT", username: "$2",
       useCase: "u", consentProcessing: true, source: "portal", decision: "Pending"}
MKEOF
) && return 0
    sleep 2
  done
  fail "could not create AccessRequest $1: $out"; return 1
}
phase_is() { [ "$(ar "$1" '{.status.phase}')" = "$2" ]; }
ready_reason_is() { [ "$(ar "$1" '{.status.conditions[?(@.type=="Ready")].reason}')" = "$2" ]; }

# =====================================================================================
step "1. Kyverno $KYVERNO_CHART_VERSION, authn-crds $AUTHN_VERSION, CRDs, the stand-in services, the OTLP sink"
kubectl create ns "$KS" >/dev/null 2>&1
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" \
  -n kyverno --create-namespace --wait --timeout 10m > "$W/kyverno.log" 2>&1 \
  && pass "kyverno installed" || { fail "kyverno install"; tail -20 "$W/kyverno.log"; diagnose; exit 1; }
helm install authn-crds oci://ghcr.io/krateo-platformops/charts/authn-crds --version "$AUTHN_VERSION" -n "$KS" --wait > "$W/authn-crds.log" 2>&1 \
  && pass "authn-crds installed" || { fail "authn-crds"; cat "$W/authn-crds.log"; exit 1; }
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
helm install il-crds "$W/identity-lifecycle-crds" -n "$KS" --wait > "$W/crds.log" 2>&1 \
  && pass "identity-lifecycle-crds installed" || { fail "CRD chart"; cat "$W/crds.log"; exit 1; }

# The stand-ins: one pod, two APIs. Keycloak admin API (token, users, groups, set-password email) and
# authn's POST /usernames/check (every name available). GET /__state lists the users created.
kubectl -n "$KS" create configmap stub-src --from-file=stub.py=/dev/stdin >/dev/null <<'PYEOF'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

REALM = "krateo"
ADMIN = "/admin/realms/" + REALM
GROUP = {"id": "group-1", "name": "tenants", "path": "/tenants"}
users = {}      # username -> {"id", "rep"}
members = set() # (user id, group id)
emails = []

class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (self.command, self.path))
    def send(self, code, body=None, headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        data = b"" if body is None else json.dumps(body).encode()
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query); p = u.path
        if p == "/__state":
            return self.send(200, {"users": sorted(users), "emails": emails})
        if p == ADMIN + "/users":
            if "q" in q:
                key, _, val = q["q"][0].partition(":")
                out = [dict(id=v["id"], username=n, enabled=True, attributes=v["rep"].get("attributes", {}))
                       for n, v in users.items() if val in v["rep"].get("attributes", {}).get(key, [])]
                return self.send(200, out)
            name = q.get("username", [""])[0]
            return self.send(200, [dict(id=v["id"], username=n, enabled=True, attributes=v["rep"].get("attributes", {}))
                                   for n, v in users.items() if n == name])
        if p == ADMIN + "/groups":
            return self.send(200, [GROUP] if q.get("search", [""])[0] in GROUP["name"] else [])
        parts = p[len(ADMIN + "/users/"):].split("/") if p.startswith(ADMIN + "/users/") else []
        if len(parts) == 2 and parts[1] == "groups":
            return self.send(200, [GROUP] if (parts[0], GROUP["id"]) in members else [])
        self.send(404, {"error": "unexpected " + p})
    def do_POST(self):
        p = urlparse(self.path).path
        raw = self.body()
        if p == "/usernames/check":
            return self.send(200, {"available": True})
        if p == "/realms/%s/protocol/openid-connect/token" % REALM:
            return self.send(200, {"access_token": "stub-token"})
        if p == ADMIN + "/users":
            rep = json.loads(raw or b"{}")
            name = rep.get("username", "")
            if not name:
                return self.send(400)
            if name in users:
                return self.send(409)
            uid = "user-%04d-0000-4000-8000-000000000000" % (len(users) + 1)
            users[name] = {"id": uid, "rep": rep}
            return self.send(201, None, {"Location": "http://%s%s/users/%s" % (self.headers.get("Host"), ADMIN, uid)})
        self.send(404, {"error": "unexpected " + p})
    def do_PUT(self):
        p = urlparse(self.path).path
        self.body()
        parts = p[len(ADMIN + "/users/"):].split("/") if p.startswith(ADMIN + "/users/") else []
        if len(parts) == 3 and parts[1] == "groups":
            members.add((parts[0], parts[2]))
            return self.send(204)
        if len(parts) == 2 and parts[1] == "execute-actions-email":
            emails.append(parts[0])
            return self.send(204)
        self.send(404, {"error": "unexpected " + p})

ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
PYEOF
kubectl -n "$KS" apply -f - >/dev/null <<STUBEOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: stub, namespace: $KS}
spec:
  replicas: 1
  selector: {matchLabels: {app: stub}}
  template:
    metadata: {labels: {app: stub}}
    spec:
      containers:
        - name: stub
          image: $STUB_IMAGE
          command: [python3, -u, /src/stub.py]
          ports: [{containerPort: 8080}]
          volumeMounts: [{name: src, mountPath: /src}]
          readinessProbe: {tcpSocket: {port: 8080}}
      volumes: [{name: src, configMap: {name: stub-src}}]
---
apiVersion: v1
kind: Service
metadata: {name: stub, namespace: $KS}
spec: {selector: {app: stub}, ports: [{port: 8080}]}
STUBEOF
kubectl -n "$KS" rollout status deploy/stub --timeout=180s >/dev/null && pass "stand-in services up" || { fail "stub"; diagnose; exit 1; }

# The audit sink: an OpenTelemetry Collector (OTLP/HTTP in, file out). The reader container shares the volume
# and only cats the file: the collector image has no shell.
kubectl -n "$KS" apply -f - >/dev/null <<OTELEOF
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
OTELEOF
kubectl -n "$KS" rollout status deploy/otel --timeout=300s >/dev/null && pass "OTLP collector up" || { fail "OTLP collector"; diagnose; exit 1; }

# The identity provider's client secret: generated here, kept in the cluster, never printed.
openssl rand -hex 16 | tr -d '\n' | kubectl -n "$KS" create secret generic ilc-secret --from-file=secret=/dev/stdin >/dev/null
REPO=${IL_IMAGE%:*}; TAG=${IL_IMAGE##*:}
il_values() { # il_values <afterDecision or empty>
cat > "$W/il-values.yaml" <<VALEOF
# An approved user joins its group through a GroupMembership, written by keycloak-config-kog, which this run does
# not install: it tests retention, not the join (hack/e2e-accessrequest.sh step 8b and
# hack/e2e-groupmembership.sh prove the join through the real KOG). The membership is played here, below
# ("the KOG's part"), by reporting each created GroupMembership a member.
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
image:
  repository: $REPO
  tag: "$TAG"
  pullPolicy: Never
controller:
  pollInterval: 10s
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.$KS.svc:4318
accessRequest:
  enabled: true
  retention:
    afterDecision: "$1"
  namespace: $NS
  # No stored-requests quota: see hack/e2e-gated-actions.sh (a quota refuses creates for minutes after install).
  maxStoredRequests: 0
  keycloak:
    url: http://stub.$KS.svc:8080
    realm: krateo
    issuer: http://stub.$KS.svc:8080/realms/krateo
    clientId: identity-lifecycle
    clientSecretRef: {name: ilc-secret, key: secret}
  authn:
    url: http://stub.$KS.svc:8080
    namespace: $KS
  confirmation:
    linkBaseUrl: https://portal.invalid/request-access/confirm
  smtp: {mode: plain, host: smtp.invalid, port: 1025, mailbox: noreply@e2e.example.invalid}
VALEOF
}
il_values ""
helm install il "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 \
  && pass "identity-lifecycle installed, retention OFF (the chart default; the image built from this tree)" || { fail "chart install"; cat "$W/il.log"; diagnose; exit 1; }
for k in namespacedmutatingpolicy namespacedvalidatingpolicy; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
    && pass "$k ready" || fail "$k not ready"
done
# The KOG's part: reports every GroupMembership of the request namespace a member, as the GroupMembership controller
# does once keycloak-config-kog has read the user in the group. The AccessRequest controller under test reads that status
# and sends no email before it (hack/e2e-accessrequest.sh step 8b proves it against the real KOG).
( while :; do
    for g in $(kubectl -n "$NS" get groupmemberships -o name 2>/dev/null); do
      kubectl -n "$NS" patch "$g" --subresource=status --type merge -p '{"status":{"phase":"Member","member":true}}' >/dev/null 2>&1
    done; sleep 2; done ) & MEMBERS_PID=$!
mkar probe e2eprobe
stamp_live() { [ "$(kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest probe --type merge -p '{"spec":{"decision":"Approved"}}' --dry-run=server \
  -o jsonpath='{.metadata.annotations.access\.krateo\.io/decided-by}' 2>/dev/null)" = e2e-admin ]; }
waitFor 60 stamp_live && pass "Kyverno stamps a decision (the decided-by chain is live)" || { fail "Kyverno stamp not live"; diagnose; }
kubectl -n "$NS" delete accessrequest probe --wait=false >/dev/null 2>&1


# =====================================================================================
# The audit trail the controller kept: every AuditEvent LogRecord the collector received (the snapshots taken
# before the sink was broken, and the live file). Only keys, actions and request names are read.
audit_all() {
  { cat "$W"/audit-snap-*.json 2>/dev/null; kubectl -n "$KS" exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null; } \
  | audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
      | {ts: (.timeUnixNano // "0"), raw: tostring, a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})}] | unique_by(.raw)'
}
rec_count() { # rec_count <request> <action>
  audit_all | jq --arg n "$1" --arg a "$2" '[.[] | select(.a["krateo.audit.cause_ref.name"] == $n and .a["krateo.action"] == $a)] | length'
}
# The deletion record names the request by uid only (its name is a hash of the email address).
uid_rec_count() { # uid_rec_count <uid> <action>
  audit_all | jq --arg n "$1" --arg a "$2" '[.[] | select(.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == $a)] | length'
}
uid_rec_ts() {
  audit_all | jq -r --arg n "$1" --arg a "$2" '[.[] | select(.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == $a) | .ts | tonumber / 1000000 | floor] | min // 0 | tostring'
}
rec_actor() { # the user.name of the first record of the action for the request
  audit_all | jq -r --arg n "$1" --arg a "$2" '[.[] | select(.a["krateo.audit.cause_ref.name"] == $n and .a["krateo.action"] == $a)][0].a["user.name"] // ""'
}
rec_ts() { # rec_ts <request> <action>: the earliest timestamp (ns)
  audit_all | jq -r --arg n "$1" --arg a "$2" '[.[] | select(.a["krateo.audit.cause_ref.name"] == $n and .a["krateo.action"] == $a) | .ts | tonumber / 1000000 | floor] | min // 0 | tostring'
}
snap_audit() { kubectl -n "$KS" exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines > "$W/audit-snap-$1.json" || true; }  # only complete lines are kept
# a record is delivered at least once (a lost acknowledgement re-emits it)
atleast1() { if [ "${1:-0}" -ge 1 ] 2>/dev/null; then pass "$2"; else fail "$2 (got '${1:-}')"; fi; }
uid_of() { case "$1" in ar-app) echo "$APP_UID";; ar-rej) echo "$REJ_UID";; esac; }
exists() { kubectl -n "$NS" get accessrequest "$1" >/dev/null 2>&1; }
gone() { ! exists "$1"; }
decide() { kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest "$1" --type merge -p "{\"spec\":{\"decision\":\"$2\"}}" >/dev/null \
  && pass "admin decides $1: $2" || fail "the decision on $1 was refused"; }
epoch() { date -u -d "$1" +%s; }
blocked() { ar "$1" "{.status.conditions[?(@.type==\"RetentionBlocked\")].$2}"; }
CTRL_CAN() { kubectl auth can-i "$@" --as="$CTRL" 2>/dev/null; }
retention_events() { kubectl -n "$NS" get events --field-selector "involvedObject.name=$1,reason=RetentionBlocked,type=Warning" -o name 2>/dev/null | wc -l | tr -d ' '; }

step "A. CONTROL: retention OFF (the chart default). An approved request outlives the window; nothing is recorded or deleted"
expect "$(CTRL_CAN delete accessrequests -n "$NS")" no "retention off: the controller holds no delete right on accessrequests"
mkar ar-ctl ctlusr
waitFor 60 phase_is ar-ctl Pending || fail "ar-ctl never reached Pending"
decide ar-ctl Approved
waitFor 90 phase_is ar-ctl EmailQueued && pass "ar-ctl approved, user created, email queued" || { fail "ar-ctl: $(ar ar-ctl '{.status}')"; diagnose; }
CTL_AT=$(ar ar-ctl '{.status.decidedAt}'); CTL_UID=$(ar ar-ctl '{.metadata.uid}')
# past the window of the arm (and then some): nothing may happen
until [ "$(date -u +%s)" -ge $(( $(epoch "$CTL_AT") + RET_S + 30 )) ]; do sleep 5; done
exists ar-ctl && pass "retention off: the approved request is still there $(( $(date -u +%s) - $(epoch "$CTL_AT") ))s after its decision (window of the arm: $RETENTION)" || fail "retention off, yet ar-ctl was deleted"
expect "$(ar ar-ctl '{.status.audit}')" "" "retention off: no status.audit is written"
expect "$(rec_count ar-ctl accessrequest.decision)" 0 "retention off: no decision record is emitted"
expect "$(uid_rec_count "$CTL_UID" accessrequest.retention_delete)" 0 "retention off: no deletion record is emitted"
[ "$(audit_all | jq '[.[] | select(.a["krateo.audit.cause_ref.name"] == "ar-ctl")] | length')" -ge 1 ] \
  && pass "the audit sink works: the other records of ar-ctl are in the trail" || fail "no record of ar-ctl reached the sink (the control proves nothing)"

step "B. retention ON ($RETENTION): helm upgrade"
il_values "$RETENTION"
helm upgrade il "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --wait --timeout 5m > "$W/il-up.log" 2>&1 \
  && pass "identity-lifecycle upgraded: accessRequest.retention.afterDecision=$RETENTION" || { fail "chart upgrade"; cat "$W/il-up.log"; diagnose; exit 1; }
expect "$(CTRL_CAN delete accessrequests -n "$NS")" yes "retention on: the controller may delete accessrequests"
expect "$(CTRL_CAN delete accessrequests -n default)" no "... in its namespace only"

step "B1. a request decided BEFORE retention was on: its decision is recorded, then it is deleted (never silently)"
waitFor 90 gone ar-ctl && pass "ar-ctl (decided before, older than the window) was deleted" || { fail "ar-ctl still there: $(ar ar-ctl '{.status}')"; diagnose; }
atleast1 "$(rec_count ar-ctl accessrequest.decision)" "its decision record is in the audit trail"
atleast1 "$(uid_rec_count "$CTL_UID" accessrequest.retention_delete)" "its deletion record is in the audit trail"
[ "$(rec_ts ar-ctl accessrequest.decision)" -le "$(uid_rec_ts "$CTL_UID" accessrequest.retention_delete)" ] 2>/dev/null \
  && pass "the decision record precedes the deletion record" || fail "the records are not in order (decision $(rec_ts ar-ctl accessrequest.decision), deletion $(uid_rec_ts "$CTL_UID" accessrequest.retention_delete))"

step "B2. approved and rejected: kept inside the window, with their decision confirmed; a pending one is never touched"
mkar ar-app rapp; mkar ar-rej rrej; mkar ar-pend rpend
for r in ar-app ar-rej ar-pend; do waitFor 60 phase_is "$r" Pending || fail "$r never reached Pending"; done
decide ar-app Approved
decide ar-rej Rejected
waitFor 90 phase_is ar-app EmailQueued && pass "ar-app: user created, email queued" || { fail "ar-app: $(ar ar-app '{.status}')"; diagnose; }
waitFor 60 phase_is ar-rej Rejected && pass "ar-rej: Rejected" || fail "ar-rej: $(ar ar-rej '{.status}')"
APP_UID=$(ar ar-app '{.metadata.uid}'); REJ_UID=$(ar ar-rej '{.metadata.uid}'); APP_AT=$(epoch "$(ar ar-app '{.status.decidedAt}')"); REJ_AT=$(epoch "$(ar ar-rej '{.status.decidedAt}')")
for r in ar-app ar-rej; do
  waitFor 45 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.audit.decisionRecordedAt}')\" ]" \
    && pass "$r: status.audit.decisionRecordedAt is set (the sink accepted the decision record)" || fail "$r: the decision was not confirmed in time"
done
NOW=$(date -u +%s)
if [ "$NOW" -lt $(( APP_AT + RET_S - 10 )) ] && [ "$NOW" -lt $(( REJ_AT + RET_S - 10 )) ]; then
  exists ar-app && exists ar-rej && pass "INSIDE the window ($(( NOW - APP_AT ))s of $RETENTION): ar-app and ar-rej are kept" || fail "a decided request was deleted inside the window"
else
  fail "too slow to prove the window: $(( NOW - APP_AT ))s after the decision (raise RETENTION)"
fi
atleast1 "$(rec_count ar-app accessrequest.decision)" "ar-app: its decision record is in the trail"
atleast1 "$(rec_count ar-rej accessrequest.decision)" "ar-rej: its decision record is in the trail"
expect "$(rec_actor ar-app accessrequest.decision)" e2e-admin "ar-app: the decision record's actor is the decider (Kyverno's stamp)"
expect "$(uid_rec_count "$APP_UID" accessrequest.retention_delete)" 0 "ar-app: no deletion record yet (inside the window)"

step "B3. after the window: ar-app and ar-rej are deleted, the pending one is not"
waitFor 120 sh -c "kubectl -n $NS get accessrequest ar-app >/dev/null 2>&1 && exit 1; kubectl -n $NS get accessrequest ar-rej >/dev/null 2>&1 && exit 1; exit 0" \
  && pass "ar-app and ar-rej are deleted" || { fail "still there: $(kubectl -n "$NS" get accessrequests -o name | tr '\n' ' ')"; diagnose; }
NOW=$(date -u +%s)
[ "$NOW" -ge $(( APP_AT + RET_S )) ] && [ "$NOW" -ge $(( REJ_AT + RET_S )) ] && pass "NOT BEFORE the window: seen gone $(( NOW - APP_AT ))s after the decision (window $RETENTION)" || fail "deleted before the window"
# The collector writes the sink's file in batches, so a record can lag the deletion it describes: wait (bounded, 60s)
# for both deletion records before comparing, and say plainly which one never arrived.
for _ in $(seq 1 30); do
  [ "$(uid_rec_count "$APP_UID" accessrequest.retention_delete)" -ge 1 ] 2>/dev/null && [ "$(uid_rec_count "$REJ_UID" accessrequest.retention_delete)" -ge 1 ] 2>/dev/null && break
  sleep 2
done
for r in ar-app ar-rej; do
  [ "$(uid_rec_count "$(uid_of "$r")" accessrequest.retention_delete)" -ge 1 ] 2>/dev/null \
    || echo "      $r: its deletion record did not reach the collector file within 60s of the deletion (collector lag, or never emitted)"
done
for r in ar-app ar-rej; do
  atleast1 "$(uid_rec_count "$(uid_of "$r")" accessrequest.retention_delete)" "$r: its deletion record is in the audit trail"
  [ "$(rec_ts "$r" accessrequest.decision)" -le "$(uid_rec_ts "$(uid_of "$r")" accessrequest.retention_delete)" ] 2>/dev/null \
    && pass "$r: the decision record precedes the deletion record" || fail "$r: the records are not in order"
done
exists ar-pend && pass "ar-pend (still Pending) is kept" || fail "a pending request was deleted"
expect "$(ar ar-pend '{.status.audit}')" "" "ar-pend: nothing was recorded for a pending request"
expect "$(rec_count ar-pend accessrequest.decision)" 0 "ar-pend: no decision record"

step "B4. nothing else changed: the join GroupMembership and the user remain"
kubectl -n "$NS" get groupmembership ar-app-join >/dev/null 2>&1 && pass "GroupMembership ar-app-join remains (it has no ownerReference)" || fail "the join GroupMembership was deleted"
expect "$(kubectl -n "$NS" get groupmembership ar-app-join -o jsonpath='{.spec.username}')" rapp "... and still names the user"
has "$(stub_users)" rapp "the identity-provider user rapp remains"
case ",$(stub_users)," in *,rrej,*) fail "a user exists for the rejected request";; *) pass "no user was ever created for the rejected request";; esac

step "B5. no personal data in the audit trail"
snap_audit 1
expect "$(audit_all | jq '[.[] | select(.raw | test("e2e.example.invalid"))] | length')" 0 "no record carries a requester's email address"

expect "$(audit_all | jq '[.[] | select(.a["krateo.action"] == "accessrequest.retention_delete") | select(.raw | test("ar-(app|rej|ctl|unc)"))] | length')" 0 "no deletion record carries a request name (the uid only)"

step "B6. the audit sink DOWN: a request past its window is KEPT, with a warning, until it can be recorded"
kubectl -n "$KS" scale deploy/otel --replicas=0 >/dev/null
waitFor 60 sh -c "[ -z \"\$(kubectl -n $KS get pods -l app=otel -o name 2>/dev/null)\" ]" && pass "the OTLP sink is down" || fail "the sink did not stop"
mkar ar-unc runc
waitFor 60 phase_is ar-unc Pending || fail "ar-unc never reached Pending"
decide ar-unc Approved
waitFor 90 phase_is ar-unc EmailQueued && pass "ar-unc: user created, email queued (the sink is down; the request is still served)" || { fail "ar-unc: $(ar ar-unc '{.status}')"; diagnose; }
UNC_UID=$(ar ar-unc '{.metadata.uid}'); UNC_AT=$(epoch "$(ar ar-unc '{.status.decidedAt}')")
until [ "$(date -u +%s)" -ge $(( UNC_AT + RET_S + 45 )) ]; do sleep 5; done
exists ar-unc && pass "ar-unc is KEPT $(( $(date -u +%s) - UNC_AT ))s after its decision, past the $RETENTION window, the decision unconfirmed" || fail "ar-unc was deleted without a confirmed record"
expect "$(blocked ar-unc status)" True "ar-unc: RetentionBlocked is True"
expect "$(blocked ar-unc reason)" AuditRecordNotConfirmed "ar-unc: the reason is AuditRecordNotConfirmed"
expect "$(ar ar-unc '{.status.audit}')" "" "ar-unc: status.audit is empty (nothing was confirmed)"
[ "$(retention_events ar-unc)" -ge 1 ] && pass "ar-unc: a Warning event RetentionBlocked was raised" || fail "no Warning event for ar-unc"
exists ar-pend && pass "ar-pend is still kept" || fail "ar-pend was deleted"
kubectl -n "$KS" scale deploy/otel --replicas=1 >/dev/null
kubectl -n "$KS" rollout status deploy/otel --timeout=300s >/dev/null && pass "the OTLP sink is back" || fail "the sink did not come back"
waitFor 120 gone ar-unc && pass "ar-unc: once the sink is back, its decision is recorded and it is deleted" || { fail "ar-unc still there: $(ar ar-unc '{.status}')"; diagnose; }
[ "$(rec_count ar-unc accessrequest.decision)" -ge 1 ] && pass "ar-unc: its decision record reached the sink" || fail "no decision record for ar-unc"
[ "$(uid_rec_count "$UNC_UID" accessrequest.retention_delete)" -ge 1 ] && pass "ar-unc: its deletion record reached the sink" || fail "no deletion record for ar-unc"
expect "$(audit_all | jq '[.[] | select(.raw | test("e2e.example.invalid"))] | length')" 0 "still no personal data in any record"
exists ar-pend && pass "ar-pend (Pending) survived the whole run" || fail "a pending request was deleted"

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED"; diagnose; exit 1; fi
