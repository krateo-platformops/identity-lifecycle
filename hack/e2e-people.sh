#!/usr/bin/env bash
# The OpenAPI documents of the people service and of the groups service, on a disposable kind cluster: a real
# Keycloak and authn, this tree's chart and an image built from it, and a real gateway for the routes of the chart. Then the
# readings of the people service with 2,000 accounts and 50 people whose access was ended, and without an answer from Keycloak.
# A SCENARIO of authn's Keycloak harness (go/authn/hack/e2e/keycloak), which sets up authn, Keycloak and the realm.
# No credentials are printed: every Secret is made per run. Every row has a PASS or FAIL line; one "SUMMARY FAILS=N".
set -uo pipefail
: "${AUTHN_E2E_DIR:?}" "${IL_CHART_DIR:?}" "${IL_IMAGE:?}" "${NS:?}" "${WORKDIR:?}" "${KC_URL:?}" "${TEST_PASSWORD:?}" "${OUT:?}"
HERE=$(cd "$(dirname "$0")" && pwd)
W=$WORKDIR/people; mkdir -p "$W" "$OUT"
read -ra CURL_X <<<"${KC_CURL_ARGS:-}"
FAILS=()
# shellcheck disable=SC1091
. "$AUTHN_E2E_DIR/lib.sh"
# shellcheck source=hack/openapi-rows.sh
. "$HERE/openapi-rows.sh"
fatal() { fail "$*"; echo "SUMMARY FAILS=${#FAILS[@]}"; exit 1; }
k() { kubectl -n "$NS" "$@"; }
ORIGIN=https://portal.example.com
GROUPS_PREFIX=/identity/v1/groups
PREFIX=/identity/v1/people
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  k logs deploy/identity-lifecycle-people --tail=-1 > "$OUT/people.log" 2>&1 || true
  k logs deploy/identity-lifecycle-groups --tail=-1 > "$OUT/groups.log" 2>&1 || true
}
trap cleanup EXIT

# ---- the Keycloak admin API, fixtures only ------------------------------------------------------------------------
admtok() { curl -sS "${CURL_X[@]}" -d grant_type=password -d client_id=admin-cli --data-urlencode "username=$KC_ADMIN_USER" \
  --data-urlencode "password=$KC_ADMIN_PASSWORD" "$KC_URL/realms/master/protocol/openid-connect/token" | jq -r .access_token; }
adm() { local m=$1 p=$2 b=${3-}; curl -sS "${CURL_X[@]}" -X "$m" -H "Authorization: Bearer $(admtok)" -H 'Content-Type: application/json' "$KC_URL/admin/realms/$REALM$p" ${b:+-d "$b"}; }
uid_of() { adm GET "/users?username=$1&exact=true" | jq -r '.[0].id // empty'; }
gid() { adm GET "/group-by-path/$1" | jq -r '.id // empty'; }
mkuser() { # mkuser NAME GROUP
  adm POST /users "$(jq -nc --arg u "$1" --arg p "$TEST_PASSWORD" '{username:$u,enabled:true,emailVerified:true,firstName:"Test",lastName:"Example",email:"\($u)@example.com",credentials:[{type:"password",value:$p,temporary:false}]}')" >/dev/null
  adm PUT "/users/$(uid_of "$1")/groups/$(gid "$2")" >/dev/null
}
mkclient() { # mkclient CLIENT-ID SECRET-NAME ROLE...
  local c=$1 s=$2 sec cid rm reps sau r scope; shift 2; sec=$(openssl rand -hex 16)
  adm POST /clients "$(jq -nc --arg c "$c" --arg s "$sec" '{clientId:$c,secret:$s,enabled:true,publicClient:false,serviceAccountsEnabled:true,standardFlowEnabled:false,fullScopeAllowed:false}')" >/dev/null
  cid=$(adm GET "/clients?clientId=$c" | jq -r '.[0].id'); rm=$(adm GET "/clients?clientId=realm-management" | jq -r '.[0].id')
  reps=$(for r in "$@"; do adm GET "/clients/$rm/roles/$r"; done | jq -sc .)
  adm POST "/clients/$cid/scope-mappings/clients/$rm" "$reps" >/dev/null
  sau=$(adm GET "/clients/$cid/service-account-user" | jq -r .id)
  adm POST "/users/$sau/role-mappings/clients/$rm" "$reps" >/dev/null
  # Keycloak 26.8.2 and later: the Admin REST API refuses (401) a token of a client without this scope.
  scope=$(adm GET "/client-scopes" | jq -r '.[]|select(.name=="kc-admin-api").id')
  [ -z "$scope" ] || adm PUT "/clients/$cid/default-client-scopes/$scope" >/dev/null
  k create secret generic "$s" --from-literal=clientSecret="$sec" >/dev/null || fatal "secret $s"
}

# ---- session tokens from authn: a document is read with the session's token ---------------------------------------
OIDC=groups-fp
kubectl apply -f - >/dev/null <<YAML
apiVersion: oidc.authn.krateo.io/v1alpha1
kind: OIDCConfig
metadata:
  name: $OIDC
  namespace: $NS
spec:
  discoveryURL: $KC_URL/realms/$REALM/.well-known/openid-configuration
  redirectURI: "$REDIRECT_URI"
  clientID: portal-fullpath
  clientSecret:
    name: keycloak-portal
    namespace: $NS
    key: clientSecret
YAML
for _ in $(seq 1 30); do [ -n "$(strategy "$OIDC")" ] && break; sleep 1; done
REDIRECT_URI=$(strategy "$OIDC" | jq -r .redirectURL)
signin() { # signin USER -> TOK
  TEST_USER=$1; TOK=""; rm -f "$W/login.json"
  local jar=$W/jar-$1-$RANDOM
  authorize "$jar" "$(login_url "$OIDC")" || { fail "sign-in of $1: no code from Keycloak"; return 1; }
  login "$OIDC" "$CODE" "$W/login.json" >/dev/null
  TOK=$(jq -r '.accessToken // empty' "$W/login.json")
  [ -n "$TOK" ] || { fail "sign-in of $1: no session token"; return 1; }
}
tokens() { signin il-admin || fatal "no token"; SESSION=$TOK; signin il-nobody || fatal "no token"; ERIN=$TOK; }

step "fixtures: il-admin administers, il-nobody has no rights; the clients of the services"
adm POST /groups '{"name":"admins"}' >/dev/null
adm POST /groups '{"name":"plain"}' >/dev/null
mkuser il-admin admins
mkuser il-nobody plain
mkclient groups groups-idp manage-users view-identity-providers
mkclient identity-lifecycle-people identity-lifecycle-people-idp view-users view-identity-providers view-clients
mkclient identity-lifecycle identity-lifecycle-idp manage-users view-users view-clients view-realm view-identity-providers

step "identity-lifecycle (this tree) with the people and the groups service"
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata:
  name: otel-config
data:
  config.yaml: |
    receivers:
      otlp:
        protocols:
          http:
            endpoint: 0.0.0.0:4318
    exporters:
      debug:
        verbosity: basic
    service:
      pipelines:
        logs:
          receivers: [otlp]
          exporters: [debug]
        traces:
          receivers: [otlp]
          exporters: [debug]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: otel
spec:
  selector:
    matchLabels:
      app: otel
  template:
    metadata:
      labels:
        app: otel
    spec:
      volumes:
        - name: config
          configMap:
            name: otel-config
      containers:
        - name: collector
          image: ${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}
          args:
            - --config=/etc/otel/config.yaml
          volumeMounts:
            - name: config
              mountPath: /etc/otel
---
apiVersion: v1
kind: Service
metadata:
  name: otel
spec:
  selector:
    app: otel
  ports:
    - port: 4318
YAML
k rollout status deploy/otel --timeout=300s >/dev/null || fatal "collector"
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml >/dev/null || fatal "gateway API CRDs"
kubectl apply -f - >/dev/null <<YAML
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: e2e-groups-admin
rules:
  - apiGroups: ["identity.krateo.io"]
    resources: ["groups", "groups/people"]
    verbs: ["get", "list", "create", "update", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: e2e-groups-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: e2e-groups-admin
subjects:
  - kind: Group
    name: /admins
    apiGroup: rbac.authorization.k8s.io
YAML
rm -rf "$W/chart" "$W/crds"; cp -R "$IL_CHART_DIR" "$W/chart"; cp -R "$IL_CHART_DIR/../identity-lifecycle-crds" "$W/crds"
sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g; s/APP_VERSION/0.0.0-e2e/g' "$W/chart/Chart.yaml" "$W/chart/values.yaml" "$W/crds/Chart.yaml" "$W/crds/values.yaml" 2>/dev/null
cat > "$W/values.yaml" <<YAML
image:
  repository: ${IL_IMAGE%%:*}
  tag: ${IL_IMAGE##*:}
  pullPolicy: Never
groupMemberships:
  enabled: false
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
  sharedBindings: report
  sessionLifetimeSeconds: 60
  sessionEndMarginSeconds: 1
identityProvider:
  secretRefs:
    - namespace: $NS
      name: identity-lifecycle-idp
  allowedAddresses:
    - baseURL: "$KC_URL"
      realm: $REALM
      secretRef:
        namespace: $NS
        name: identity-lifecycle-idp
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.$NS.svc:4318
groups:
  enabled: true
  provider: keycloak
  allowedOrigin: $ORIGIN
  protected:
    - /admins
  keycloak:
    url: $KC_URL
    realm: $REALM
    clientId: groups
    clientSecretRef:
      name: groups-idp
      key: clientSecret
  networkPolicy:
    enabled: false
people:
  enabled: true
  allowedOrigin: $ORIGIN
  keycloak:
    url: $KC_URL
    realm: $REALM
    clientId: identity-lifecycle-people
    clientSecretRef:
      name: identity-lifecycle-people-idp
      key: clientSecret
  lifecycle:
    identityProvider:
      baseURL: "$KC_URL"
      realm: $REALM
      clientID: identity-lifecycle
      clientSecretRef:
        namespace: $NS
        name: identity-lifecycle-idp
        key: clientSecret
  administrators:
    group: /admins
  protected:
    none: true
  networkPolicy:
    enabled: false
YAML
values=(-f "$W/values.yaml")
up() { helm upgrade il "$W/chart" -n "$NS" "${values[@]}" "$@" --wait --timeout 5m > "$W/up.log" 2>&1; }
forward() { # forward: both services, again after every upgrade
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; PIDS=(); sleep 1
  k port-forward svc/identity-lifecycle-people 18095:80 > "$W/pf-people.log" 2>&1 & PIDS+=($!)
  k port-forward svc/identity-lifecycle-groups 18096:80 > "$W/pf-groups.log" 2>&1 & PIDS+=($!)
  for _ in $(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:18095/healthz && curl -sf -o /dev/null http://127.0.0.1:18096/healthz && return 0; sleep 1; done
  fatal "a service does not answer on /healthz"
}
helm install il-crds "$W/crds" -n "$NS" --wait > "$W/crds.log" 2>&1 || fatal "crds chart: $(tail -3 "$W/crds.log")"
helm install il "$W/chart" -n "$NS" "${values[@]}" --wait --timeout 5m > "$W/il.log" 2>&1 && pass "identity-lifecycle with people and groups on" || fatal "app chart: $(tail -5 "$W/il.log")"
forward

document() { # document LABEL PREFIX [OFF]: the served document of the people service against the file and the running routes
  openapi_rows "$1" env OPENAPI_TOKEN="$SESSION" OPENAPI_OTHER_TOKEN="$ERIN" OPENAPI_OFF="${3:-}" \
    python3 "$HERE/openapi-served.py" http://127.0.0.1:18095 "$2/openapi.json" "$HERE/../internal/people/openapi.json"
}

step "the people document: the deletion of accounts is off"
tokens
document "people, the default prefix" "$PREFIX" "/{id}/request-deletion"

step "another people.prefix: the served document carries it, and its paths are the ones routed"
up --set people.prefix=/team/v2/people && pass "upgrade with another people.prefix" || fail "upgrade: $(tail -3 "$W/up.log")"
forward; tokens
document "people, another prefix" /team/v2/people "/{id}/request-deletion"
got=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SESSION" "http://127.0.0.1:18095$PREFIX/openapi.json")
[ "$got" = 404 ] && pass "openapi with another people.prefix: nothing is at the default one" || fail "openapi at the default prefix: $got"

step "the deletion of accounts on: the served document is the whole file"
printf 'userLifecycle:\n  accountDeletion:\n    afterRequested: 24h\npeople:\n  accountDeletion:\n    enabled: true\n' > "$W/deletion.yaml"
values+=(-f "$W/deletion.yaml")
up && pass "upgrade with the deletion of accounts" || fail "upgrade: $(tail -3 "$W/up.log")"
forward; tokens
document "people, with the deletion" "$PREFIX"

step "both documents through the chart's routes on a gateway"
cat "$W/values.yaml" > "$W/route-values.yaml"
# The route script takes one values file: the deletion, which is on since the step before, goes in with it.
python3 -I - "$W/route-values.yaml" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
text = text.replace("userLifecycle:\n", "userLifecycle:\n  accountDeletion:\n    afterRequested: 24h\n", 1)
text = text.replace("people:\n  enabled: true\n", "people:\n  enabled: true\n  accountDeletion:\n    enabled: true\n", 1)
open(path, "w").write(text)
PY
tokens
openapi_rows "through the gateway" env OPENAPI_TOKEN="$SESSION" OPENAPI_OTHER_TOKEN="$ERIN" \
  bash "$HERE/openapi-route.sh" "$W/chart" "$W/route-values.yaml" "groups=$GROUPS_PREFIX" "people=$PREFIX"

# ---- the readings, with and without an answer from Keycloak ---------------------------------------------------------
ENDED=50 INTIME=7 # seconds: the service's own limit, and the way through the port-forward
LIST="?limit=100" GONE="?limit=100&state=deactivated"
reading() { # reading PATH -> H, T and $W/reading.json
  : > "$W/reading.json"
  read -r H T <<<"$(curl -sS --max-time 60 -o "$W/reading.json" -w '%{http_code} %{time_total}' -H "Authorization: Bearer $SESSION" "http://127.0.0.1:18095$PREFIX$1" 2>/dev/null)"
}
answer() { # answer LABEL WANTED FILTER: the last reading, its status and what the filter makes of it, in time
  local got; got="$H $(jq -c "$3" "$W/reading.json" 2>/dev/null)"
  if [ "$got" != "$2" ]; then fail "$1: $got, want $2 (${T} s)"
  elif ! awk -v t="$T" -v m="$INTIME" 'BEGIN{exit !(t<m)}'; then fail "$1: right, but after $T s, want less than $INTIME"
  else pass "$1 ($T s)"; fi
}
SUMS='[.complete,[.missing[].what],(.items|length),([.items[]|select(.state=="unknown")]|length),.blocked.code]'
PERSON='[.username,.account,.state,.signIn,([.actions[]|select(.allowed)]|length>0)]'
whole() { # whole LABEL: three readings with everything in them
  reading "$LIST"; answer "$1: the largest page is whole" '200 [true,[],100,0,null]' "$SUMS"
  reading "$GONE"; answer "$1: the people whose access was ended are whole" "200 [true,[],$ENDED,0,null]" "$SUMS"
  reading "/$SOMEBODY"; answer "$1: one person is whole" '200 ["bulk1999","enabled","active","none",true]' "$PERSON"
}
silent() { # silent LABEL: the same without the accounts, and somebody no record names
  reading "$LIST"; answer "$1: the list has the people of the records" "200 [false,[\"accounts\"],$ENDED,$ENDED,\"provider_unavailable\"]" "$SUMS"
  reading "$GONE"; answer "$1: the people whose access was ended, their accounts unknown" "200 [false,[\"accounts\"],$ENDED,$ENDED,\"provider_unavailable\"]" "$SUMS"
  reading "/$ENDEDONE"; answer "$1: one person of a record" '200 ["bulk0000","unknown","unknown","unknown",false]' "$PERSON"
  reading "/$SOMEBODY"; answer "$1: one person without a record" '503 "provider_unavailable"' '.details.causes[0].reason'
}
at_once() { # at_once LABEL: ten lists at the same moment
  local worst
  # shellcheck disable=SC2016 # expanded by the inner shell
  worst=$(seq 10 | SESSION="$SESSION" URL="http://127.0.0.1:18095$PREFIX$LIST" xargs -P 10 -I{} sh -c 'curl -sS --max-time 60 -o /dev/null -w "%{http_code} %{time_total}\n" -H "Authorization: Bearer $SESSION" "$URL"' | sort -k2 -n | tee "$W/ten.txt" | tail -1 | cut -d" " -f2)
  if [ "$(grep -c '^200 ' "$W/ten.txt")" = 10 ] && awk -v t="$worst" -v m="$INTIME" 'BEGIN{exit !(t<m)}'; then pass "$1: ten lists at once (the slowest $worst s)"
  else fail "$1: ten lists at once: $(tr '\n' ';' < "$W/ten.txt")"; fi
}
why() { info "$1, the service's log: $(k logs deploy/identity-lifecycle-people --tail=200 | grep -o 'accounts cannot be read.*' | tail -1 | cut -c1-300)"; }
fresh() { k rollout restart deploy/identity-lifecycle-people >/dev/null; k rollout status deploy/identity-lifecycle-people --timeout=180s >/dev/null || fail "the people service does not start"; forward; }

step "readings: 2,000 accounts and $ENDED people whose access was ended"
up || fail "upgrade: $(tail -3 "$W/up.log")"
for part in 0 1; do
  jq -nc --argjson p "$part" '{ifResourceExists:"SKIP",users:[range($p*1000;($p+1)*1000)|("000\(.)"|.[-4:]) as $n|{username:"bulk\($n)",enabled:true,firstName:"Bulk",lastName:$n,email:"bulk\($n)@example.com"}]}' > "$W/import.json"
  curl -sS "${CURL_X[@]}" -o "$W/import.out" -H "Authorization: Bearer $(admtok)" -H 'Content-Type: application/json' --data-binary "@$W/import.json" "$KC_URL/admin/realms/$REALM/partialImport"
done
n=$(adm GET "/users/count?search=bulk")
[ "$n" = 2000 ] && pass "2,000 accounts are there" || fatal "accounts: $n, $(head -c 300 "$W/import.out")"
for i in $(seq -f '%04g' 0 $((ENDED - 1))); do
  cat <<YAML
---
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: bulk$i
spec:
  username: bulk$i
  state: Deactivated
  identityProvider:
    type: keycloak
    baseURL: "$KC_URL"
    realm: $REALM
    clientID: identity-lifecycle
    clientSecretRef:
      namespace: $NS
      name: identity-lifecycle-idp
      key: clientSecret
YAML
done > "$W/ended.yaml"
kubectl apply -f "$W/ended.yaml" > "$W/ended.log" 2>&1 || fatal "the records: $(tail -2 "$W/ended.log")"
for _ in $(seq 1 120); do
  n=$(kubectl get userlifecycles.identity.krateo.io -o json | jq '[.items[]|select(.status.accountID)]|length'); [ "$n" = "$ENDED" ] && break; sleep 5
done
[ "$n" = "$ENDED" ] && pass "$ENDED records know their account" || fatal "only $n of $ENDED records know their account"
SOMEBODY=$(uid_of bulk1999) ENDEDONE=$(uid_of bulk0000)
fresh; tokens
whole "Keycloak answers, right after the start"
whole "Keycloak answers, again"
at_once "Keycloak answers"

step "readings: Keycloak's Service has no endpoints, and then has them again"
k patch svc keycloak --type=merge -p '{"spec":{"selector":{"app":"nobody"}}}' >/dev/null
fresh # without a connection or a token from before
silent "no endpoints"; at_once "no endpoints"; why "no endpoints"
k patch svc keycloak --type=merge -p '{"spec":{"selector":{"app":"keycloak"}}}' >/dev/null
for _ in $(seq 1 30); do [ -n "$(k get endpoints keycloak -o jsonpath='{.subsets[*].addresses[*].ip}' 2>/dev/null)" ] && break; sleep 1; done; sleep 3
whole "the endpoints are back"

step "readings: Keycloak accepts the connection and does not answer, answers slowly, and answers again"
k create configmap kc-proxy --from-file=proxy.py="$HERE/e2e-proxy.py" >/dev/null
k apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: kc-proxy
spec:
  selector:
    matchLabels:
      app: kc-proxy
  template:
    metadata:
      labels:
        app: kc-proxy
    spec:
      volumes:
        - name: proxy
          configMap:
            name: kc-proxy
      containers:
        - name: proxy
          image: ${PROXY_IMAGE:-python:3.13-alpine}
          command:
            - python3
            - -u
            - /proxy/proxy.py
            - 8080=kc=$KC_URL
          readinessProbe:
            tcpSocket:
              port: 9000
          volumeMounts:
            - name: proxy
              mountPath: /proxy
---
apiVersion: v1
kind: Service
metadata:
  name: kc-proxy
spec:
  selector:
    app: kc-proxy
  ports:
    - name: http
      port: 8080
    - name: control
      port: 9000
YAML
k rollout status deploy/kc-proxy --timeout=300s >/dev/null || fatal "the proxy does not start"
up --set people.keycloak.url="http://kc-proxy.$NS.svc:8080" && pass "the service reads through the proxy" || fail "upgrade: $(tail -3 "$W/up.log")"
forward; tokens
k port-forward svc/kc-proxy 18097:9000 > "$W/pf-proxy.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:18097/rules && break; sleep 1; done
pause() { # pause MS: every request from now on; nothing: none
  curl -sf -o /dev/null -X DELETE http://127.0.0.1:18097/rules || fail "the proxy's rules"
  [ -z "${1:-}" ] || curl -sf -o /dev/null -d "{\"target\":\"kc\",\"path\":\".\",\"action\":\"pause\",\"ms\":$1}" http://127.0.0.1:18097/rule || fail "the proxy's rule"
}
whole "through the proxy"
pause 3600000
silent "no answer"; at_once "no answer"; why "no answer"
pause
whole "it answers again"
pause 2000
reading "$LIST"; answer "two seconds for each answer: everybody on the page is shown, nothing can be changed" '200 [true,[],100,0,"provider_unavailable"]' "$SUMS"
reading "$GONE"; answer "two seconds for each answer: a few are read, the others unknown, nobody is left out" '200 [false,["accounts"],50,true,"provider_unavailable"]' \
  '[.complete,[.missing[].what],(.items|length),([.items[]|select(.state=="unknown")]|length|.>=47 and .<50),.blocked.code]'
at_once "two seconds for each answer"
pause
whole "it is fast again"
up && pass "the service reads from Keycloak itself" || fail "upgrade: $(tail -3 "$W/up.log")"
forward; tokens
whole "without the proxy"

# The last step: Keycloak keeps its realm in the pod.
step "readings: Keycloak is stopped while the service runs"
k scale deploy/keycloak --replicas=0 >/dev/null; k wait --for=delete pod -l app=keycloak --timeout=120s >/dev/null 2>&1
[ -z "$(k get pods -l app=keycloak -o name)" ] && pass "Keycloak is stopped" || fail "INVALID: Keycloak still runs"
silent "stopped"; at_once "stopped"; why "stopped"

echo
echo "SUMMARY FAILS=${#FAILS[@]}"
[ "${#FAILS[@]}" -eq 0 ]
