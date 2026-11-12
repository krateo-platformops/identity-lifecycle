#!/usr/bin/env bash
# AccessRequest end to end on a disposable cluster: the chart from this tree and a CI-built image
# (pinned by digest) against a real Keycloak, a real Kyverno and an SMTP sink.
#
#   usage: KUBECONFIG=<disposable cluster> EXPECT_CONTEXT=<its context> \
#          IMAGE=ghcr.io/krateo-platformops/identity-lifecycle:<tag>@sha256:<digest> \
#          REALM_RENDERED=<helm template output of the krateo-keycloak-realm chart> \
#          hack/e2e-accessrequest.sh
#
# The fixture realm is the realm chart's own: its KeycloakRealm spec (realm name, lifespan,
# flags) and its KeycloakGroups (tenants, platform-admins) are read from REALM_RENDERED, never
# retyped; only the SMTP server (the sink) is the fixture's. The identity-lifecycle client's
# roles are the installer's two-client decision (CLIENT_ROLES, default
# manage-users,view-users,query-groups).
#
# Proves, through the intake and the controller as deployed:
#   - the intake files a request (202), answers a duplicate and a honeypot with the same 202,
#     refuses a bad username with 400, and creates nothing for either;
#   - the CRD and the Kyverno CEL policies refuse a direct create that bypasses the intake;
#   - an approval is stamped server-side by Kyverno (decided-by, decided-value), and a forged
#     stamp is overridden or refused;
#   - approve -> Keycloak user (enabled, email not verified) in group tenants -> the
#     execute-actions email ARRIVES at the SMTP sink; resend sends another;
#   - Conflict for each case (Keycloak user, clientconfig Secret, RoleBinding,
#     ClusterRoleBinding) with nothing written, the clientconfig Secret untouched;
#   - rejection writes nothing to Keycloak; HubSpot unreachable never blocks;
#   - deleting a request removes it and keeps the Keycloak user;
#   - the SMTP sink down -> Ready EmailFailed (HTTP 500), phase UserCreated, the failure counter;
#     the sink back -> the email is queued and arrives, one user only.
# The SMTP sink (Mailpit) stands in for the production relay; it is not a proof of that relay.
# Secrets are generated per run, live only in shell variables and in the cluster, and are never
# printed.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable cluster}"
: "${EXPECT_CONTEXT:?the context this run may write to}"
: "${IMAGE:?ghcr.io/...:<tag>@sha256:<digest>}"
: "${REALM_RENDERED:?helm template output of krateo-keycloak-realm}"
CLIENT_ROLES="${CLIENT_ROLES:-manage-users,view-users,query-groups}"
case "$IMAGE" in *@sha256:*) ;; *) echo "IMAGE must be pinned by digest"; exit 2;; esac
ctx=$(kubectl config current-context 2>/dev/null || true)
[ "$ctx" = "$EXPECT_CONTEXT" ] || { echo "refusing: current context '$ctx' is not '$EXPECT_CONTEXT'"; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
KC_IMAGE="quay.io/keycloak/keycloak:26.6.3@sha256:9b0330756022422149aa6502eb2def8cd47c6e1b000c7c65cdb13e7c0133e992"
MAILPIT_IMAGE="axllent/mailpit:v1.28.0@sha256:c076638db1e15662150be4fb62b8a6e96ef6ba5bde90c838a0239225854830f7"
KYVERNO_CHART_VERSION=3.9.2 # Kyverno v1.19.2
NS=krateo-access-requests
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PFS=()
cleanup() { for p in "${PFS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; rm -rf "$W"; }
trap cleanup EXIT
FAILS=0; PASSES=0
pass() { echo "PASS  $*"; PASSES=$((PASSES+1)); }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
pf() { # pf <ns> <target> <local> <remote>
  kubectl -n "$1" port-forward "$2" "$3:$4" >/dev/null 2>&1 & PFS+=($!)
}
ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"

diagnose() {
  echo "--- diagnostics"
  for n in krateo-system "$NS" kyverno idp mail; do
    kubectl -n "$n" get pods -o wide 2>&1 | head -12
    kubectl -n "$n" get events --sort-by=.lastTimestamp 2>&1 | tail -8
  done
  kubectl -n krateo-system logs deploy/identity-lifecycle-controller --tail=60 2>&1 | tail -60
  kubectl -n krateo-system logs deploy/identity-lifecycle-intake --tail=20 2>&1 | tail -20
  kubectl -n "$NS" get accessrequests -o wide 2>&1
}

arname() { python3 -I -c 'import hashlib,sys; print("ar-"+hashlib.sha256(sys.argv[1].strip().lower().encode()).hexdigest()[:32])' "$1"; }
ar() { kubectl -n "$NS" get accessrequest "$1" -o jsonpath="$2" 2>/dev/null; }
ready_reason() { ar "$1" '{.status.conditions[?(@.type=="Ready")].reason}'; }

step "0. cluster $ctx"
kubectl get nodes -o wide | sed 's/^/      /'

step "1. SMTP sink (Mailpit) in namespace mail"
kubectl create ns mail >/dev/null 2>&1
kubectl -n mail apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: mailpit}
spec:
  selector: {matchLabels: {app: mailpit}}
  template:
    metadata: {labels: {app: mailpit}}
    spec:
      containers:
        - name: mailpit
          image: $MAILPIT_IMAGE
          ports: [{containerPort: 1025, name: smtp}, {containerPort: 8025, name: http}]
          readinessProbe: {httpGet: {path: /readyz, port: 8025}, periodSeconds: 3}
---
apiVersion: v1
kind: Service
metadata: {name: mailpit}
spec:
  selector: {app: mailpit}
  ports: [{name: smtp, port: 1025, targetPort: 1025}, {name: http, port: 8025, targetPort: 8025}]
EOF
kubectl -n mail rollout status deploy/mailpit --timeout=300s >/dev/null && pass "mailpit up" || { fail "mailpit"; diagnose; exit 1; }
pf mail svc/mailpit 18025 8025
MP=http://localhost:18025
waitFor 30 curl -sf -o /dev/null "$MP/api/v1/info" || { fail "mailpit port-forward"; exit 1; }
mails() { curl -sf "$MP/api/v1/search?query=to:%22$1%22" | jq -r '.messages_count // 0'; }

step "2. Keycloak ($KC_IMAGE) in namespace idp"
kubectl create ns idp >/dev/null 2>&1
kubectl -n idp create secret generic kc-admin --from-literal=password="$ADMINPW" >/dev/null
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak}
spec:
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
          resources: {requests: {cpu: 500m, memory: 768Mi}}
---
apiVersion: v1
kind: Service
metadata: {name: keycloak}
spec: {selector: {app: keycloak}, ports: [{port: 8080, targetPort: 8080}]}
EOF
kubectl -n idp rollout status deploy/keycloak --timeout=900s >/dev/null && pass "keycloak up" || { fail "keycloak"; diagnose; exit 1; }
pf idp svc/keycloak 18180 8080
KC=http://localhost:18180
waitFor 30 curl -sf -o /dev/null "$KC/realms/master" || { fail "keycloak port-forward"; exit 1; }
# admin-cli tokens live 60s: a fresh one per call.
# The password and the token reach curl on stdin, never in its arguments (a process list
# would show them).
A() {
  local tok
  tok=$(printf %s "$ADMINPW" | curl -sf "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password \
    -d client_id=admin-cli -d username=admin --data-urlencode "password@-" | jq -r .access_token)
  printf 'Authorization: Bearer %s\n' "$tok" | curl -sf -H @- -H 'Content-Type: application/json' "$@"
}
kcuser() { A "$KC/admin/realms/krateo/users?username=$1&exact=true" | jq -r '.[0].id // ""'; }
kcusers() { A "$KC/admin/realms/krateo/users?username=$1&exact=true" | jq -r 'length'; }

step "3. The realm chart's realm and groups (from REALM_RENDERED), SMTP -> the sink, the narrow client"
# The KeycloakRealm spec is a RealmRepresentation (the KOG's fields are Keycloak's): drop the
# KOG's configurationRef, add the fixture's SMTP server.
REALM_JSON=$(python3 -I - "$REALM_RENDERED" <<'PY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
realms = [d for d in docs if d.get("kind") == "KeycloakRealm"]
assert len(realms) == 1, "want one KeycloakRealm"
spec = dict(realms[0]["spec"]); spec.pop("configurationRef", None)
spec["smtpServer"] = {"host": "mailpit.mail.svc.cluster.local", "port": "1025", "from": "noreply@example.invalid",
                      "fromDisplayName": "Krateo e2e", "ssl": "false", "starttls": "false", "auth": "false"}
print(json.dumps(spec))
PY
)
RGROUPS=$(python3 -I - "$REALM_RENDERED" <<'PY'
import sys, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if d and d.get("kind") == "KeycloakGroup":
        print(d["spec"]["name"])
PY
)
REALM=$(jq -r .realm <<<"$REALM_JSON")
echo "      realm from the chart: $(jq -c 'del(.smtpServer)' <<<"$REALM_JSON")"
echo "      groups from the chart: $(echo $RGROUPS)"
expect "$REALM" "krateo" "the chart's realm is krateo"
grep -qx tenants <<<"$RGROUPS" && pass "the chart renders group tenants" || fail "no group tenants in the chart"
A -X POST "$KC/admin/realms" -d "$REALM_JSON" && pass "realm $REALM created as the chart renders it, SMTP to the sink" || { fail "realm"; exit 1; }
for g in $RGROUPS; do A -X POST "$KC/admin/realms/$REALM/groups" -d "{\"name\":\"$g\"}" && pass "group $g" || fail "group $g"; done
expect "$(A "$KC/admin/realms/$REALM" | jq -r '[.actionTokenGeneratedByAdminLifespan,.registrationAllowed,.verifyEmail]|map(tostring)|join("/")')" \
  "$(jq -r '[.actionTokenGeneratedByAdminLifespan,.registrationAllowed,.verifyEmail]|map(tostring)|join("/")' <<<"$REALM_JSON")" "Keycloak holds the chart's lifespan and flags"
A -X POST "$KC/admin/realms/krateo/clients" -d "{\"clientId\":\"identity-lifecycle\",\"publicClient\":false,\"serviceAccountsEnabled\":true,\"standardFlowEnabled\":false,\"directAccessGrantsEnabled\":false,\"secret\":\"$CS\"}"
CID=$(A "$KC/admin/realms/krateo/clients?clientId=identity-lifecycle" | jq -r '.[0].id')
SA=$(A "$KC/admin/realms/krateo/clients/$CID/service-account-user" | jq -r .id)
RM=$(A "$KC/admin/realms/krateo/clients?clientId=realm-management" | jq -r '.[0].id')
# The adoption binding: does the chart's realm keep the attribute the controller sets at
# creation? An observation (the realm chart owns the user profile): with no declaration and no
# unmanaged-attribute policy, Keycloak drops it, and the controller then never adopts.
A -X POST "$KC/admin/realms/krateo/users" -d '{"username":"e2e-attr-probe","enabled":true,"email":"probe@e2e.example.invalid","firstName":"P","lastName":"R","attributes":{"krateo-access-request-uid":["probe-uid"]}}'
PROBE=$(A "$KC/admin/realms/krateo/users?username=e2e-attr-probe&exact=true" | jq -r '.[0].attributes["krateo-access-request-uid"][0] // "DROPPED"')
UPCFG=$(A "$KC/admin/realms/krateo/users/profile" | jq -c '{unmanagedAttributePolicy, declared: [.attributes[].name]}')
echo "      user profile: $UPCFG; krateo-access-request-uid kept: $PROBE"
A -X DELETE "$KC/admin/realms/krateo/users/$(A "$KC/admin/realms/krateo/users?username=e2e-attr-probe&exact=true" | jq -r '.[0].id')"
ROLES=$(for r in ${CLIENT_ROLES//,/ }; do A "$KC/admin/realms/krateo/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/krateo/users/$SA/role-mappings/clients/$RM" -d "$ROLES" \
  && pass "client identity-lifecycle: realm-management $CLIENT_ROLES only" || fail "client roles"
expect "$(A "$KC/admin/realms/krateo/users/$SA/role-mappings/clients/$RM" | jq -r '[.[].name]|sort|join(",")')" \
  "$(tr ',' '\n' <<<"$CLIENT_ROLES" | sort | paste -sd, -)" "the client holds exactly those roles"

step "4. Kyverno chart $KYVERNO_CHART_VERSION (v1.19.2)"
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" \
  -n kyverno --create-namespace --wait --timeout 10m > "$W/kyverno.log" 2>&1 \
  && pass "kyverno installed" || { fail "kyverno install"; tail -20 "$W/kyverno.log"; diagnose; exit 1; }
expect "$(kubectl -n kyverno get deploy kyverno-admission-controller -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/.*://')" \
  "v1.19.2" "admission controller is v1.19.2"
for r in namespacedmutatingpolicies namespacedvalidatingpolicies; do
  kubectl get crd "$r.policies.kyverno.io" -o jsonpath='{.spec.versions[?(@.name=="v1")].served}' | grep -q true \
    && pass "$r.policies.kyverno.io/v1 served" || fail "$r v1 not served"
done

step "5. identity-lifecycle charts from this tree, image $IMAGE"
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
kubectl create ns krateo-system >/dev/null 2>&1
kubectl -n krateo-system create secret generic identity-lifecycle-idp --from-literal=clientSecret="$CS" >/dev/null
HSSECRET="$(openssl rand -hex 24)"
kubectl -n krateo-system create secret generic hubspot-signing --from-literal=secret="$HSSECRET" >/dev/null
helm install il-crds "$W/identity-lifecycle-crds" -n krateo-system --wait > "$W/crds.log" 2>&1 \
  && pass "CRD chart installed" || { fail "CRD chart"; cat "$W/crds.log"; exit 1; }
cat > "$W/values.yaml" <<EOF
image: {repository: "${IMAGE%%:*}", tag: "${IMAGE#*:}", pullPolicy: IfNotPresent}
controller: {pollInterval: 15s}
accessRequest:
  enabled: true
  namespace: $NS
  keycloak:
    url: http://keycloak.idp.svc.cluster.local:8080
    realm: krateo
    clientId: identity-lifecycle
    clientSecretRef: {namespace: krateo-system, name: identity-lifecycle-idp, key: clientSecret}
  # HubSpot on, but unreachable and without its token: it must never block a request.
  hubspot:
    enabled: true
    portalId: "1"
    formGuid: e2e-unreachable
    formsUrl: https://hubspot-forms.invalid
    apiUrl: https://hubspot-api.invalid
    processingConsentText: e2e
    tokenSecretRef: {namespace: krateo-system, name: hubspot-private-app-absent, key: token}
  deciders: {groups: [platform-admins]}
  intake:
    enabled: true
    ratePerMinute: 600
    burst: 100
    globalRatePerMinute: 600
    globalBurst: 100
    # A port-forward reaches the pod from 127.0.0.1: no proxy is trusted in practice.
    trustedProxies: [10.0.0.0/8]
    publicBaseUrl: https://cmp.e2e.invalid
    hubspotWebhook: {enabled: true, secretName: hubspot-signing, secretKey: secret, allowV2: true}
EOF
helm install il "$W/identity-lifecycle" -n krateo-system -f "$W/values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 \
  && pass "chart installed" || { fail "chart install"; cat "$W/il.log"; diagnose; exit 1; }
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "$IMAGE" "controller runs the pinned image"
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-intake -o jsonpath='{.spec.template.spec.containers[0].image}')" "$IMAGE" "intake runs the pinned image"
for k in namespacedmutatingpolicy namespacedvalidatingpolicy; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
    && pass "$k ready" || fail "$k not ready: $(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus}')"
done
ISA=system:serviceaccount:krateo-system:identity-lifecycle-intake
CSA=system:serviceaccount:krateo-system:identity-lifecycle-controller
expect "$(kubectl auth can-i create accessrequests.identity.krateo.io -n $NS --as $ISA)" yes "intake may create accessrequests in $NS"
expect "$(kubectl auth can-i get accessrequests.identity.krateo.io -n $NS --as $ISA)" no "intake may NOT get them"
expect "$(kubectl auth can-i list accessrequests.identity.krateo.io -n $NS --as $ISA)" no "intake may NOT list them"
expect "$(kubectl auth can-i create accessrequests.identity.krateo.io -n default --as $ISA)" no "intake may NOT create elsewhere"
expect "$(kubectl auth can-i list secrets -A --as $CSA)" no "controller has no cluster-wide Secret list"
expect "$(kubectl auth can-i list accessrequests.identity.krateo.io -A --as $CSA)" no "controller has no cluster-wide accessrequests"
# The test administrator: patches decisions as an identity of its own, so the stamp names it.
kubectl -n $NS apply -f - >/dev/null <<EOF
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: e2e-admin}
rules: [{apiGroups: [identity.krateo.io], resources: [accessrequests], verbs: [get, list, watch, patch, update, delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: e2e-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: e2e-admin}
subjects: [{kind: User, apiGroup: rbac.authorization.k8s.io, name: e2e-admin}, {kind: User, apiGroup: rbac.authorization.k8s.io, name: e2e-nonadmin}]
EOF
# An administrator decides as a member of the decider group platform-admins.
ADMIN=(--as e2e-admin --as-group platform-admins)
decide() { kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$1" --type merge -p "{\"spec\":{\"decision\":\"$2\"}}"; }

pf krateo-system svc/identity-lifecycle-intake 18090 80
IN=http://localhost:18090/request-access/api/v1/requests
waitFor 30 curl -sf -o /dev/null http://localhost:18090/healthz || { fail "intake port-forward"; exit 1; }
CTRL_POD=$(kubectl -n krateo-system get pod -l app.kubernetes.io/name=identity-lifecycle -o jsonpath='{.items[0].metadata.name}')
pf krateo-system "pod/$CTRL_POD" 18081 8080
body() { # body <email> <username> [website]
  jq -nc --arg e "$1" --arg u "$2" --arg w "${3:-}" '{firstName:"E2E",lastName:"Tester",email:$e,company:"Krateo e2e",
    country:"IT",username:$u,useCase:"end-to-end test",consentProcessing:true,consentNewsletter:false,website:$w}'
}
post() { curl -s -o "$W/resp" -w '%{http_code}' -H 'Content-Type: application/json' -d "$1" "$IN"; }
file() { # file <email> <username>: through the intake; asserts 202 and that the request exists
  local code; code=$(post "$(body "$1" "$2")")
  expect "$code" 202 "intake: $2 filed"
  waitFor 15 kubectl -n $NS get accessrequest "$(arname "$1")" || fail "request for $2 not created"
}

step "6. intake"
E_ADA=ada@e2e.example.invalid
file $E_ADA e2eada
ACCEPTED=$(cat "$W/resp")
expect "$(ar "$(arname $E_ADA)" '{.spec.source}/{.spec.decision}/{.spec.username}')" "portal/Pending/e2eada" "the request is Pending, from the portal"
expect "$(ar "$(arname $E_ADA)" '{.metadata.annotations}')" "" "filed without any annotation"
code=$(post "$(body ADA@e2e.example.invalid someone-else)"); dup=$(cat "$W/resp")
expect "$code/$dup" "202/$ACCEPTED" "a duplicate (same email) gets the same 202"
expect "$(ar "$(arname $E_ADA)" '{.spec.username}')" "e2eada" "the duplicate changed nothing"
code=$(post "$(body bot@e2e.example.invalid e2ebot https://spam.example)"); hp=$(cat "$W/resp")
expect "$code/$hp" "202/$ACCEPTED" "a honeypot gets the same 202"
expect "$(kubectl -n $NS get accessrequest "$(arname bot@e2e.example.invalid)" -o name 2>/dev/null)" "" "the honeypot created nothing"
for u in Admin admin kube-x ab "$(printf 'a%.0s' $(seq 1 57))"; do
  code=$(post "$(body "bad-$RANDOM@e2e.example.invalid" "$u")")
  expect "$code/$(jq -r '.fields|join(",")' "$W/resp")" "400/username" "bad username '$u' refused (400, field named)"
done
expect "$(kubectl -n $NS get accessrequests -o name | wc -l | tr -d ' ')" 1 "only the valid request exists"

step "7. bypassing the intake: the CRD and the Kyverno policies"
direct() { # direct <name> <username> <decision> [annotation-json]
  local ann="${4:-}"; [ -n "$ann" ] || ann='{}'
  kubectl create -f - 2>&1 <<EOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: $1, namespace: $NS, annotations: $ann}
spec: {firstName: "Ex", lastName: "Why", email: "$1@e2e.example.invalid", company: "C", country: "IT", username: "$2",
       useCase: "u", consentProcessing: true, source: "portal", decision: "$3"}
EOF
}
out=$(direct direct-upper Ada Pending); grep -q 'spec.username' <<<"$out" && pass "CRD refuses username 'Ada'" || fail "CRD accepted 'Ada': $out"
out=$(direct direct-long "$(printf 'a%.0s' $(seq 1 57))" Pending); grep -q 'spec.username' <<<"$out" && pass "CRD refuses 57 characters" || fail "CRD accepted 57: $out"
out=$(direct direct-control e2econtrol Pending); grep -q 'created' <<<"$out" && pass "control: a well-formed direct create is admitted (so the refusals below are the policies')" || fail "control create: $out"
kubectl -n $NS delete accessrequest direct-control --timeout=90s >/dev/null 2>&1 || fail "control request not deleted"
out=$(direct direct-approved e2edirect Approved); grep -q 'filed with decision Pending' <<<"$out" && pass "Kyverno refuses a create that is not Pending" || fail "approved create: $out"
grep -q 'validate.kyverno.svc\|ValidatingPolicy\|denied the request' <<<"$out" && pass "  refused by Kyverno's admission" || fail "  not refused by Kyverno: $out"
out=$(direct direct-stamped e2edirect Pending '{"access.krateo.io/decided-by":"mallory","access.krateo.io/decided-value":"Pending"}')
grep -q 'filed without' <<<"$out" && pass "Kyverno refuses a stamped create" || fail "stamped create: $out"
expect "$(kubectl -n $NS get accessrequests -o name | wc -l | tr -d ' ')" 1 "no direct create got through"
out=$(kubectl -n $NS --as e2e-nonadmin patch accessrequest "$(arname $E_ADA)" --type merge -p '{"spec":{"decision":"Approved"}}' 2>&1)
grep -q 'only a member of the decider groups' <<<"$out" && pass "Kyverno refuses a decision by a non-decider (RBAC allows the patch)" || fail "non-decider decision: $out"
CSA_USER=system:serviceaccount:krateo-system:identity-lifecycle-controller
out=$(kubectl -n $NS --as $CSA_USER get accessrequest "$(arname $E_ADA)" -o json | jq '.spec.decision="Approved"' | kubectl -n $NS --as $CSA_USER replace -f - 2>&1)
grep -q 'only a member of the decider groups' <<<"$out" && pass "Kyverno refuses a decision by the controller's own ServiceAccount" || fail "SA decision: $out"
expect "$(ar "$(arname $E_ADA)" '{.spec.decision}')" "Pending" "the request is still Pending"
out=$(kubectl -n $NS --as e2e-admin annotate accessrequest "$(arname $E_ADA)" access.krateo.io/decided-by=mallory 2>&1)
grep -q 'change only with the decision' <<<"$out" && pass "Kyverno refuses a stamp without a decision" || fail "forged stamp: $out"

step "8. approve e2eada: stamp, user, group, email"
R=$(arname $E_ADA)
kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$R" --type merge \
  -p '{"metadata":{"annotations":{"access.krateo.io/decided-by":"mallory"}},"spec":{"decision":"Approved"}}' >/dev/null \
  && pass "approval patched (with a forged decided-by in the same patch)" || fail "approve"
expect "$(ar "$R" '{.metadata.annotations.access\.krateo\.io/decided-by}/{.metadata.annotations.access\.krateo\.io/decided-value}')" \
  "e2e-admin/Approved" "Kyverno stamped the requesting user and the decision (the forged value overridden)"
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "phase EmailQueued" || { fail "phase: $(ar "$R" '{.status.phase} {.status.conditions}')"; diagnose; }
expect "$(ar "$R" '{.status.decidedBy}')" "e2e-admin" "status.decidedBy from the stamp"
ID=$(kcuser e2eada)
expect "$(ar "$R" '{.status.keycloakUserId}')" "$ID" "status.keycloakUserId is the Keycloak user's id"
expect "$(A "$KC/admin/realms/krateo/users/$ID" | jq -r '[.enabled,.emailVerified,.email,.firstName]|join("/")')" \
  "true/false/$E_ADA/E2E" "the user: enabled, email not verified, the request's email and name"
expect "$(A "$KC/admin/realms/krateo/users/$ID/credentials" | jq -r 'length')" 0 "the user has no credential"
expect "$(A "$KC/admin/realms/krateo/users/$ID/groups" | jq -r '[.[].name]|join(",")')" "tenants" "the user is in group tenants"
waitFor 30 sh -c "[ \"\$(curl -sf '$MP/api/v1/search?query=to:%22$E_ADA%22' | jq -r .messages_count)\" -ge 1 ]" \
  && pass "the set-password email ARRIVED at the sink" || fail "no email for $E_ADA"
MID=$(curl -sf "$MP/api/v1/search?query=to:%22$E_ADA%22" | jq -r '.messages[0].ID')
curl -sf "$MP/api/v1/message/$MID" | jq -r '.Text' > "$W/mail.txt"
grep -q 'execute-actions\|action-token' "$W/mail.txt" && pass "the email carries the action link" || fail "no action link in the email"
expect "$(ar "$R" '{.status.conditions[?(@.type=="HubSpotSynced")].status}')" "False" "HubSpot unreachable: HubSpotSynced=False, the request not blocked"

step "9. resend"
kubectl -n $NS --as e2e-admin annotate accessrequest "$R" access.krateo.io/resend="$(date +%s)" >/dev/null
waitFor 60 sh -c "[ \"\$(curl -sf '$MP/api/v1/search?query=to:%22$E_ADA%22' | jq -r .messages_count)\" -ge 2 ]" \
  && pass "resend: a second email arrived" || fail "no resend email"
expect "$(kcusers e2eada)" 1 "still one Keycloak user named e2eada"

step "10. Conflict: each case writes nothing"
A -X POST "$KC/admin/realms/krateo/users" -d '{"username":"e2etaken","enabled":true,"email":"other@e2e.example.invalid","firstName":"O","lastName":"T"}'
kubectl -n krateo-system create secret generic e2ecc-clientconfig --from-literal=x=y >/dev/null
CCRV=$(kubectl -n krateo-system get secret e2ecc-clientconfig -o jsonpath='{.metadata.resourceVersion}')
kubectl create ns tenant-e2erb >/dev/null 2>&1; kubectl -n tenant-e2erb create rolebinding v --clusterrole=view --user=e2erb >/dev/null
kubectl create clusterrolebinding e2ecrb-view --clusterrole=view --user=e2ecrb >/dev/null
for u in e2etaken e2ecc e2erb e2ecrb; do file "$u@e2e.example.invalid" "$u"; decide "$(arname "$u@e2e.example.invalid")" Approved >/dev/null; done
for u in e2etaken e2ecc e2erb e2ecrb; do
  r=$(arname "$u@e2e.example.invalid")
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.phase}')\" = Conflict ]" \
    && pass "$u: Conflict ($(ready_reason "$r"))" || fail "$u: phase $(ar "$r" '{.status.phase}')"
  expect "$(mails "$u@e2e.example.invalid")" 0 "$u: no email"
done
expect "$(kcusers e2ecc)$(kcusers e2erb)$(kcusers e2ecrb)" "000" "no Keycloak user created for a conflict"
expect "$(kcusers e2etaken)" 1 "the existing e2etaken user untouched (still one)"
expect "$(kubectl -n krateo-system get secret e2ecc-clientconfig -o jsonpath='{.metadata.resourceVersion}')" "$CCRV" "the clientconfig Secret untouched"

step "11. reject"
file rej@e2e.example.invalid e2erej
decide "$(arname rej@e2e.example.invalid)" Rejected >/dev/null
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $(arname rej@e2e.example.invalid) -o jsonpath='{.status.phase}')\" = Rejected ]" \
  && pass "Rejected" || fail "reject: $(ar "$(arname rej@e2e.example.invalid)" '{.status.phase}')"
expect "$(kcusers e2erej)/$(mails rej@e2e.example.invalid)" "0/0" "a rejection writes nothing to Keycloak and sends nothing"

step "12. deletion keeps the Keycloak user"
kubectl -n $NS --as e2e-admin delete accessrequest "$R" --wait=false >/dev/null
waitFor 60 sh -c "! kubectl -n $NS get accessrequest $R >/dev/null 2>&1" && pass "the request is gone (finalizer released)" || fail "request still present: $(ar "$R" '{.metadata.finalizers}')"
expect "$(kcuser e2eada)" "$ID" "the Keycloak user is kept"

step "12b. HubSpot v2 webhook: fresh accepted, stale or no timestamp refused (signed with openssl)"
HSURL=http://localhost:18090/request-access/api/v1/hubspot
hsbody() { jq -nc --arg e "$1" --arg u "$2" --arg ts "$3" '{hs_object_id:"4242",firstname:"Hub",lastname:"Spot",email:$e,company:"C",
  country:"IT",krateo_demo_username:$u,krateo_demo_use_case:"e2e",consent_processing:"true"} + (if $ts == "" then {} else {submitted_at:$ts} end)'; }
v2post() { # v2post <body>: signs sha256(secret + POST + public URI + body), hex
  local sig; sig=$( { printf %s "$HSSECRET"; printf 'POSThttps://cmp.e2e.invalid/request-access/api/v1/hubspot'; printf %s "$1"; } | openssl dgst -sha256 -r | cut -d' ' -f1)
  curl -s -o "$W/resp" -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-HubSpot-Signature-Version: v2' -H "X-HubSpot-Signature: $sig" -d "$1" "$HSURL"
}
NOWMS=$(python3 -I -c 'import time; print(int(time.time()*1000))')
expect "$(v2post "$(hsbody hub@e2e.example.invalid e2ehub "$NOWMS")")" 202 "v2 with a fresh signed timestamp: 202"
waitFor 15 kubectl -n $NS get accessrequest "$(arname hub@e2e.example.invalid)" && pass "  filed, source $(ar "$(arname hub@e2e.example.invalid)" '{.spec.source}/{.spec.hubspotContactId}')" || fail "  no request"
expect "$(v2post "$(hsbody stale@e2e.example.invalid e2estale "$((NOWMS-3600000))")")" 401 "v2 replayed an hour later: 401"
expect "$(v2post "$(hsbody nots@e2e.example.invalid e2ents "")")" 401 "v2 without a signed timestamp: 401"
expect "$(kubectl -n $NS get accessrequest "$(arname stale@e2e.example.invalid)" "$(arname nots@e2e.example.invalid)" -o name 2>/dev/null | wc -l | tr -d ' ')" 0 "neither refused webhook filed a request"

step "12c. the stored-request cap: 503, counted, and an Event on the quota"
QN=identity-lifecycle-access-requests
USED=$(kubectl -n $NS get resourcequota $QN -o jsonpath='{.status.used.count/accessrequests\.identity\.krateo\.io}')
kubectl -n $NS patch resourcequota $QN --type merge -p "{\"spec\":{\"hard\":{\"count/accessrequests.identity.krateo.io\":\"$USED\"}}}" >/dev/null
waitFor 30 sh -c "[ \"\$(kubectl -n $NS get resourcequota $QN -o jsonpath='{.status.hard.count/accessrequests\.identity\.krateo\.io}')\" = $USED ]"
expect "$(post "$(body capped@e2e.example.invalid e2ecapped)")" 503 "the intake answers 503 at the cap"
pf krateo-system svc/identity-lifecycle-intake-metrics 19090 9090
waitFor 15 curl -sf -o /dev/null http://localhost:19090/metrics
curl -sf http://localhost:19090/metrics | grep '^krateo_accessrequest_intake_unavailable_total' | grep 'reason="cap"' | grep -q ' 1$' \
  && pass "krateo_accessrequest_intake_unavailable_total{reason=cap} counted" || fail "no cap counter: $(curl -sf http://localhost:19090/metrics | grep unavailable)"
waitFor 60 sh -c "kubectl -n $NS get events --field-selector involvedObject.kind=ResourceQuota,reason=AccessRequestCapReached -o name | grep -q ." \
  && pass "a Warning AccessRequestCapReached Event on the quota" || fail "no cap Event"
curl -sf http://localhost:18081/metrics | grep -E '^krateo_accessrequest_(stored|cap) ' | sed 's/^/      /'
kubectl -n $NS patch resourcequota $QN --type merge -p '{"spec":{"hard":{"count/accessrequests.identity.krateo.io":"200"}}}' >/dev/null

step "13. SMTP sink down: EmailFailed, then recovery"
kubectl -n mail scale deploy/mailpit --replicas=0 >/dev/null
waitFor 60 sh -c '[ -z "$(kubectl -n mail get pods -l app=mailpit -o name)" ]' || fail "mailpit did not stop"
E_MF=mailfail@e2e.example.invalid; RMF=$(arname $E_MF)
file $E_MF e2emailfail; decide "$RMF" Approved >/dev/null
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RMF -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = EmailFailed ]" \
  && pass "Ready EmailFailed" || fail "Ready: $(ar "$RMF" '{.status.conditions}')"
expect "$(ar "$RMF" '{.status.conditions[?(@.type=="Ready")].message}' | grep -o 'HTTP 500')" "HTTP 500" "the condition names HTTP 500"
expect "$(ar "$RMF" '{.status.phase}')/$(ar "$RMF" '{.status.emailQueuedAt}')" "UserCreated/" "phase UserCreated, no emailQueuedAt"
METRIC=$(curl -sf http://localhost:18081/metrics | grep '^krateo_accessrequest_email_failures_total' || true)
echo "      $METRIC"
grep -q 'reason="http_500"' <<<"$METRIC" && pass "krateo_accessrequest_email_failures_total{reason=\"http_500\"} counted" || fail "no failure counter"
kubectl -n krateo-system logs "$CTRL_POD" --since=5m 2>/dev/null | grep -c 'cannot send the set-password email' | sed 's/^/      failed send attempts logged: /'
kubectl -n mail scale deploy/mailpit --replicas=1 >/dev/null
kubectl -n mail rollout status deploy/mailpit --timeout=180s >/dev/null
kill "${PFS[0]}" 2>/dev/null; pf mail svc/mailpit 18025 8025; waitFor 30 curl -sf -o /dev/null "$MP/api/v1/info"
waitFor 120 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RMF -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "recovery: phase EmailQueued" || fail "no recovery: $(ar "$RMF" '{.status.phase} {.status.conditions}')"
waitFor 30 sh -c "[ \"\$(curl -sf '$MP/api/v1/search?query=to:%22$E_MF%22' | jq -r .messages_count)\" -ge 1 ]" \
  && pass "recovery: the email arrived" || fail "no email after recovery"
expect "$(kcusers e2emailfail)" 1 "one Keycloak user (no recreate on retry)"
expect "$(ar "$RMF" '{.status.keycloakUserId}')" "$(kcuser e2emailfail)" "the same user id"

# An observation, not an assertion: what Keycloak itself records of the admin-triggered sends
# (the realm chart enables SEND_EXECUTE_ACTIONS and SEND_ERROR events).
echo "      Keycloak user events SEND_EXECUTE_ACTIONS: $(A "$KC/admin/realms/krateo/events?type=SEND_EXECUTE_ACTIONS&max=100" | jq -r length), SEND_ERROR: $(A "$KC/admin/realms/krateo/events?type=SEND_ERROR&max=100" | jq -r length)"

step "14. the controller's own updates pass the policies; no Forbidden"
expect "$(kubectl -n krateo-system logs "$CTRL_POD" 2>/dev/null | grep -ci forbidden)" 0 "no Forbidden in the controller log"
expect "$(kubectl -n krateo-system logs deploy/identity-lifecycle-intake 2>/dev/null | grep -ci forbidden)" 0 "no Forbidden in the intake log"
expect "$(kubectl -n krateo-system logs "$CTRL_POD" 2>/dev/null | grep -ci 'denied the request')" 0 "no admission denial of the controller's writes"

echo
kubectl -n $NS get accessrequests -o wide
echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" -gt 0 ] && { diagnose; exit 1; }
echo "all AccessRequest e2e checks passed"
