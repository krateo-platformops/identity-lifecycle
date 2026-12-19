#!/usr/bin/env bash
# The expired-trial choice end to end, on a disposable kind cluster, with no credentials.
#
#   usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> \
#          hack/e2e-prior-trial.sh
#
# The controller is the image built from THIS tree (CI builds it and `kind load`s it), the chart and
# CRDs are this tree's, Kyverno stamps the decision (real policies from the chart), and the real
# apiserver runs the CRD's CEL rules and the chart's RBAC. Only the two services the controller calls
# are stand-ins in one pod: an identity-provider API (token, users, groups, set-password email) and
# authn's username check (always available). The trial-reaper's ConfigMaps (trial-ledger,
# tenant-plans) are created by this script, as the reaper would.
#
# Proves (PASS/FAIL lines):
#   1. an approval of a username in the ledger, WITHOUT a choice, creates nothing: phase
#      AwaitingPriorTrialChoice, Ready=False PriorTrialChoiceRequired naming the expiry,
#      status.priorTrial.expiredAt, no user, the ledger untouched;
#   2. then spec.priorTrialChoice=newTrial: the ledger key is gone (the other keys stay), the user is
#      created and the email queued, status.priorTrial.resolution=newTrial;
#   3. approval WITH standard: tenant-plans[tenant-<user>]=standard, the ledger key gone, the other
#      plans untouched, the user created;
#   4. a username not in the ledger is approved as before and the ledger is untouched;
#   5. the CRD refuses a choice on a Pending request and a change of a set choice;
#   6. the controller's ServiceAccount holds get + patch on exactly the two ConfigMaps and nothing else.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
: "${IL_IMAGE:?the controller image loaded into the cluster (repository:tag)}"

KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}"  # Kyverno v1.19.2 (policies.kyverno.io/v1)
AUTHN_VERSION="${AUTHN_VERSION:-0.61.0}"                 # authn-crds: the mapping CRD the chart's ServiceAccount mapping needs
STUB_IMAGE="${STUB_IMAGE:-python:3.12-alpine}"

ROOT=$(cd "$(dirname "$0")/.." && pwd)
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
step "1. Kyverno $KYVERNO_CHART_VERSION, authn-crds $AUTHN_VERSION, CRDs, the trial-reaper's ConfigMaps, the stand-in services"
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

# The reaper's state. other-* entries must survive every write. "dave" is in neither.
kubectl -n "$KS" apply -f - >/dev/null <<CMEOF
apiVersion: v1
kind: ConfigMap
metadata: {name: trial-ledger, namespace: $KS}
data:
  alice: "2026-12-01T10:00:00Z"
  carol: "2026-11-20T08:30:00Z"
  other-user: "2026-11-01T00:00:00Z"
---
apiVersion: v1
kind: ConfigMap
metadata: {name: tenant-plans, namespace: $KS}
data:
  tenant-other: pro
CMEOF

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

# The identity provider's client secret: generated here, kept in the cluster, never printed.
openssl rand -hex 16 | tr -d '\n' | kubectl -n "$KS" create secret generic ilc-secret --from-file=secret=/dev/stdin >/dev/null
REPO=${IL_IMAGE%:*}; TAG=${IL_IMAGE##*:}
cat > "$W/il-values.yaml" <<VALEOF
# An approved user joins its group through a GroupMembership, written by keycloak-config-kog, which this run does
# not install: it tests the prior-trial choice, not the join (hack/e2e-accessrequest.sh step 8b and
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
accessRequest:
  enabled: true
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
helm install il "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 \
  && pass "identity-lifecycle installed (the image built from this tree)" || { fail "chart install"; cat "$W/il.log"; diagnose; exit 1; }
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
step "2. alice (in the ledger): approved WITHOUT a choice waits, writes nothing"
mkar ar-alice alice
waitFor 60 phase_is ar-alice Pending || fail "ar-alice never reached Pending"
expect "$(ar ar-alice '{.status.priorTrial.expiredAt}')" 2026-12-01T10:00:00Z "pending: status.priorTrial.expiredAt is exposed for the approval page"
kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest ar-alice --type merge -p '{"spec":{"decision":"Approved"}}' >/dev/null && pass "admin approves" || fail "approve refused"
waitFor 60 phase_is ar-alice AwaitingPriorTrialChoice && pass "phase AwaitingPriorTrialChoice" || { fail "phase: $(ar ar-alice '{.status}')"; diagnose; }
expect "$(ar ar-alice '{.status.conditions[?(@.type=="Ready")].reason}')" PriorTrialChoiceRequired "Ready reason PriorTrialChoiceRequired"
has "$(ar ar-alice '{.status.conditions[?(@.type=="Ready")].message}')" 2026-12-01T10:00:00Z "the message names the expiry date"
expect "$(ar ar-alice '{.status.conditions[?(@.type=="Ready")].status}')" False "Ready=False"
sleep 25   # two more passes: still nothing written
expect "$(stub_users)" "" "no identity-provider user was created"
expect "$(cmkey trial-ledger alice)" 2026-12-01T10:00:00Z "the ledger entry is untouched"
expect "$(ar ar-alice '{.status.keycloakUserId}')" "" "no keycloakUserId"

step "3. alice: the choice newTrial"
kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest ar-alice --type merge -p '{"spec":{"priorTrialChoice":"newTrial"}}' >/dev/null && pass "admin sets priorTrialChoice=newTrial" || fail "choice refused"
expect "$(ar ar-alice '{.metadata.annotations.access\.krateo\.io/decided-by}')" e2e-admin "the choice is stamped with its decider"
waitFor 90 phase_is ar-alice EmailQueued && pass "user created and the set-password email queued" || { fail "alice: $(ar ar-alice '{.status}')"; diagnose; }
expect "$(cmkey trial-ledger alice)" "<absent>" "alice's ledger key is gone"
expect "$(cmkeys trial-ledger)" carol,other-user "the other ledger keys stay (only alice removed)"
expect "$(ar ar-alice '{.status.priorTrial.resolution}')" newTrial "status.priorTrial.resolution=newTrial"
expect "$(ar ar-alice '{.status.priorTrial.expiredAt}')" 2026-12-01T10:00:00Z "status.priorTrial.expiredAt kept"
[ -n "$(ar ar-alice '{.status.priorTrial.resolvedAt}')" ] && pass "status.priorTrial.resolvedAt set" || fail "no resolvedAt"
has "$(stub_users)" alice "the user exists in the identity provider"
expect "$(cmkeys tenant-plans)" tenant-other "tenant-plans untouched by newTrial"

step "4. carol (in the ledger): approved WITH standard in the same update"
mkar ar-carol carol
waitFor 60 phase_is ar-carol Pending || fail "ar-carol never reached Pending"
kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest ar-carol --type merge -p '{"spec":{"decision":"Approved","priorTrialChoice":"standard"}}' >/dev/null \
  && pass "admin approves with priorTrialChoice=standard" || fail "approve refused"
waitFor 90 phase_is ar-carol EmailQueued && pass "user created and the email queued" || { fail "carol: $(ar ar-carol '{.status}')"; diagnose; }
expect "$(cmkey tenant-plans tenant-carol)" standard "tenant-plans[tenant-carol] = standard"
expect "$(cmkey tenant-plans tenant-other)" pro "the other plan entry is untouched"
expect "$(cmkey trial-ledger carol)" "<absent>" "carol's ledger key is gone"
expect "$(cmkey trial-ledger other-user)" 2026-11-01T00:00:00Z "the other ledger key is untouched"
expect "$(ar ar-carol '{.status.priorTrial.resolution}')" standard "status.priorTrial.resolution=standard"

step "5. dave (not in the ledger): approved as before; a choice would be ignored"
mkar ar-dave dave
waitFor 60 phase_is ar-dave Pending || fail "ar-dave never reached Pending"
expect "$(ar ar-dave '{.status.priorTrial}')" "" "no status.priorTrial when the username is not in the ledger"
kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest ar-dave --type merge -p '{"spec":{"decision":"Approved","priorTrialChoice":"newTrial"}}' >/dev/null && pass "admin approves with a choice" || fail "approve refused"
waitFor 90 phase_is ar-dave EmailQueued && pass "approved as without the feature" || { fail "dave: $(ar ar-dave '{.status}')"; diagnose; }
expect "$(ar ar-dave '{.status.priorTrial.ignoredChoice}')" newTrial "the choice is recorded as ignored"
expect "$(cmkeys trial-ledger)" other-user "the ledger is untouched by dave's approval"

step "6. the CRD's rules"
mkar ar-erin erin
out=$(kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest ar-erin --type merge -p '{"spec":{"priorTrialChoice":"newTrial"}}' 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then has "$out" "part of an approval" "a choice on a Pending request is refused"; else fail "choice on a Pending request was accepted"; fi
out=$(kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest ar-alice --type merge -p '{"spec":{"priorTrialChoice":"standard"}}' 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then has "$out" "cannot be changed or removed" "a set choice cannot be changed after the decision was acted on"; else fail "a set choice was changed"; fi
out=$(kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest ar-erin --type merge -p '{"spec":{"decision":"Approved","priorTrialChoice":"premium"}}' 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then has "$out" "Unsupported value" "a choice outside the enum is refused"; else fail "an invalid choice was accepted"; fi

step "7. the controller's RBAC on the two ConfigMaps, and nothing else"
can() { kubectl auth can-i "$@" --as="$CTRL" 2>/dev/null; }
for v in get patch; do for n in trial-ledger tenant-plans; do expect "$(can $v configmaps/$n -n $KS)" yes "$v configmaps/$n in $KS"; done; done
for q in "update configmaps/trial-ledger -n $KS" "delete configmaps/trial-ledger -n $KS" "create configmaps -n $KS" "list configmaps -n $KS" "watch configmaps -n $KS" \
         "get configmaps/kube-root-ca.crt -n $KS" "patch configmaps/other -n $KS" "get configmaps/trial-ledger -n default" "get secrets -n $KS" \
         "get secrets/ilc-secret -n $KS" "get configmaps --all-namespaces"; do
  expect "$(can $q)" no "refused: $q"
done

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED"; diagnose; exit 1; fi
