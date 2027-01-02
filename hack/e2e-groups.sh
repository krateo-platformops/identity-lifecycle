#!/usr/bin/env bash
# The groups service end to end: this tree's chart and image, a real Keycloak, the real authn (its sign-in, step-up
# and POST /exchange), and the OTLP audit plane. It is a SCENARIO of authn's Keycloak harness (cluster.sh of
# krateo-platformops/authn, pinned by the workflow): that harness installs authn, Keycloak (start-dev) and the realm
# krateo with the OIDC client portal, the LoA-2 step-up flow with an OTP, and the users alice and bob; this script then
# installs identity-lifecycle with groups.enabled and drives the service with tokens authn issued.
#
#   AUTHN_E2E_DIR=<authn>/go/authn/hack/e2e/keycloak IL_CHART_DIR=<helm dir> IL_IMAGE=identity-lifecycle:e2e \
#     SCENARIO=hack/e2e-groups.sh  <authn>/.../cluster.sh
#
# Every contract row has a PASS or FAIL line; one "SUMMARY FAILS=N". No credential is printed: every Secret is made per run.
set -uo pipefail
: "${AUTHN_E2E_DIR:?}" "${IL_CHART_DIR:?}" "${IL_IMAGE:?}" "${NS:?}" "${WORKDIR:?}" "${KC_URL:?}" "${AUTHN_URL:?}" "${TEST_PASSWORD:?}" "${TOTP_SEED:?}"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/audit-lines.sh"
. "$HERE/openapi-rows.sh"
W=$WORKDIR/groups; mkdir -p "$W"
OUT=${OUT:-$W/out}; mkdir -p "$OUT"
read -ra CURL_X <<<"${KC_CURL_ARGS:-}"
FAILS=()
# shellcheck disable=SC1091
. "$AUTHN_E2E_DIR/lib.sh"
# The service needs FULL group names in the token: the sign-in goes through authn's OIDCConfig of the client whose groups
# mapper sends full paths (portal-fullpath, made by authn's harness), with the same step-up. OIDC_BARE is the harness's own
# config, whose client sends bare names: the case the service refuses.
OIDC=groups-fp
OIDC_BARE=keycloak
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
  stepUp:
    acrValues:
      - gold
    maxAge: 5m
YAML
for _ in $(seq 1 30); do [ -n "$(strategy "$OIDC")" ] && break; sleep 1; done
OTEL_IMAGE=${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}
ORIGIN=https://portal.example.com
AUD=krateo-groups
PREFIX=/identity/v1/groups
GURL=http://127.0.0.1:18091$PREFIX
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  kubectl -n "$NS" logs deploy/identity-lifecycle-groups --tail=-1 > "$OUT/groups.log" 2>&1 || true
  kubectl -n "$NS" logs deploy/authn --tail=300 > "$OUT/authn.log" 2>&1 || true
  kubectl -n otel-sink exec deploy/otel -c reader -- cat /data/logs.json > "$OUT/otel-logs.json" 2>/dev/null || true
}
trap cleanup EXIT

# ---- the Keycloak admin API, fixtures only (the service is what is under test) ---------------------------------
admtok() { curl -sS "${CURL_X[@]}" -d grant_type=password -d client_id=admin-cli --data-urlencode "username=$KC_ADMIN_USER" \
  --data-urlencode "password=$KC_ADMIN_PASSWORD" "$KC_URL/realms/master/protocol/openid-connect/token" | jq -r .access_token; }
ADM="" ADM_AT=0
adm() { # adm METHOD PATH [BODY] -> stdout body; ADM_CODE
  local m=$1 p=$2 b=${3-} out
  # admin-cli tokens live 60 s: a new one when the last is 30 s old
  if [ -z "$ADM" ] || [ $(( $(date +%s) - ADM_AT )) -gt 30 ]; then ADM=$(admtok); ADM_AT=$(date +%s); fi
  out=$(curl -sS "${CURL_X[@]}" -X "$m" -H "Authorization: Bearer $ADM" -H 'Content-Type: application/json' -w '\n%{http_code}' \
    "$KC_URL/admin/realms/$REALM$p" ${b:+-d "$b"})
  ADM_CODE=${out##*$'\n'}; printf '%s' "${out%$'\n'*}"
}
gid() { adm GET "/groups?search=$1&exact=true" | jq -r --arg n "$1" '[.[]|select(.name==$n)][0].id // empty'; }
mkgroup() { # mkgroup NAME [PARENT-ID] -> id
  if [ -n "${2:-}" ]; then adm POST "/groups/$2/children" "$(jq -nc --arg n "$1" '{name:$n}')" >/dev/null
  else adm POST /groups "$(jq -nc --arg n "$1" '{name:$n}')" >/dev/null; fi
  if [ -n "${2:-}" ]; then adm GET "/groups/$2/children" | jq -r --arg n "$1" '[.[]|select(.name==$n)][0].id'; else gid "$1"; fi
}
mkuser() { # mkuser NAME [totp]: a user with a password, and an OTP credential when asked (a step-up needs one)
  adm POST /users "$(jq -nc --arg u "$1" --arg p "$TEST_PASSWORD" --arg seed "$TOTP_SEED" --arg totp "${2:-}" '{username:$u,enabled:true,email:"\($u)@example.com",emailVerified:true,firstName:$u,lastName:"Example",credentials:([{type:"password",value:$p,temporary:false}]
    + (if $totp=="totp" then [{type:"otp",userLabel:"e2e",secretData:({value:$seed}|tojson),credentialData:({subType:"totp",digits:6,counter:0,period:30,algorithm:"HmacSHA1"}|tojson)}] else [] end))}')" >/dev/null
  adm GET "/users?username=$1&exact=true" | jq -r '.[0].id'; }
uid_of() { adm GET "/users?username=$1&exact=true" | jq -r '.[0].id // empty'; }
held() { adm GET "/users/$(uid_of "$1")/groups" | jq -c '[.[].path|select(startswith("/krateo:")|not)]|sort'; }

# ---- tokens, from the real authn --------------------------------------------------------------------------------
SESSION="" STEPUP="" EXCH=""
STRAT=$(strategy "$OIDC"); REDIRECT_URI=$(jq -r .redirectURL <<<"$STRAT")
# A sign-in, a step-up or an exchange that fails is a FAIL line of its own and leaves TOK empty; the callers take TOK as it
# is, so a token of an earlier call is never left in use.
signin() { # signin USER -> TOK (a session token)
  TEST_USER=$1; local jar=$W/jar-$1-$RANDOM code
  TOK=""; rm -f "$W/login.json"
  authorize "$jar" "$(login_url "$OIDC")" || { fail "sign-in of $1: no code from Keycloak"; return 1; }
  code=$(login "$OIDC" "$CODE" "$W/login.json"); LASTJAR=$jar
  [ "$code" = 200 ] && TOK=$(jq -r '.accessToken // empty' "$W/login.json")
  [ -n "$TOK" ] || { fail "sign-in of $1: no session token (authn answered $code)"; return 1; }
}
stepup_token() { # stepup_token USER -> TOK (a step-up token: krateo:loa:2, a fresh auth_time)
  local code
  signin "$1" || return 1
  TOK=""; rm -f "$W/stepup.json"
  authorize "$LASTJAR" "$(stepup_url "$OIDC")" || { fail "step-up of $1: no code from Keycloak"; return 1; }
  code=$(stepup "$OIDC" "$CODE" "$W/stepup.json")
  [ "$code" = 200 ] && TOK=$(jq -r '.accessToken // empty' "$W/stepup.json")
  [ -n "$TOK" ] || { fail "step-up of $1: no step-up token (authn answered $code)"; return 1; }
}
exchange() { # exchange STEPUP-TOKEN AUDIENCE -> TOK, XCODE. MAY_REFUSE=1: a refusal is what the caller looks at.
  TOK=""; rm -f "$W/exch.json"
  XCODE=$(curl -sS -o "$W/exch.json" -w '%{http_code}' -X POST -H "Authorization: Bearer $1" -d "audience=$2" "$AUTHN_URL/exchange")
  [ "$XCODE" = 200 ] && TOK=$(jq -r '.access_token // empty' "$W/exch.json")
  [ -n "$TOK" ] || [ -n "${MAY_REFUSE:-}" ] || { fail "/exchange for $2: no token (authn answered $XCODE)"; return 1; }
}

# ---- calls to the service ---------------------------------------------------------------------------------------
G() { # G METHOD PATH TOKEN [ORIGIN [BODY]] -> HTTP in $H, body in $W/g.json, headers in $W/g.h
  local m=$1 p=$2 t=$3 o=${4-} b=${5-}
  # every request carries a trace context, as the portal's does: the records carry the trace of the click
  H=$(curl -sS -o "$W/g.json" -D "$W/g.h" -w '%{http_code}' -X "$m" "$GURL$p" -H "traceparent: 00-$(openssl rand -hex 16)-$(openssl rand -hex 8)-01" ${t:+-H "Authorization: Bearer $t"} ${o:+-H "Origin: $o"} \
    ${b:+-H 'Content-Type: application/json' -d "$b"})
  cat "$W/g.json" >> "$W/all-responses.txt"
  # Every answer is kept as an example for the frontend: request and status in the name, ids replaced, no token; the
  # status and the headers that matter next to the body.
  mkdir -p "$OUT/examples"; EXN=$(( $(cat "$OUT/examples/.n" 2>/dev/null || echo 0) + 1 )); echo "$EXN" > "$OUT/examples/.n"
  local np; np=$(sed -E 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/{id}/g' <<<"$p")
  local slug; slug=$(sed -E 's/\?.*//; s/[{}]//g; s#^/##; s#/#-#g' <<<"$np"); slug=${slug:-groups}
  EXFILE=$(printf '%s/examples/%03d-%s-%s-%s.json' "$OUT" "$EXN" "$m" "$slug" "$H")
  jq -n --arg m "$m" --arg p "$np" --argjson h "${H:-0}" --arg o "${o:+sent}" --slurpfile b "$W/g.json" \
    --rawfile hd "$W/g.h" '{request:{method:$m,path:("'"$PREFIX"'"+$p),origin:(if $o=="sent" then "the portal" else "none" end)},
      status:$h,
      headers:($hd|split("\r\n")|map(select(test("^(content-type|retry-after|location|www-authenticate):";"i"))|capture("^(?<k>[^:]+):\\s*(?<v>.*)$")|{(.k|ascii_downcase):.v})|add // {}),
      body:($b[0] // null)}' > "$EXFILE" 2>/dev/null || rm -f "$EXFILE"
  [ -f "$EXFILE" ] && echo "$(basename "$EXFILE") $m $np -> $H" >> "$OUT/examples/index.txt"
}
J() { jq -r "$1" "$W/g.json"; }
# savelog: the service's log so far goes to $OUT/groups-log-all.txt; a pod is replaced by every upgrade, so this runs before each
savelog() { kubectl -n "$NS" logs deploy/identity-lifecycle-groups --all-containers --tail=-1 >> "$OUT/groups-log-all.txt" 2>&1 || true; }
want() { # want LABEL STATUS CODE-PREFIX
  local msg; msg=$(J '.message // empty')
  exnote "$1"
  if [ "$H" = "$2" ] && { [ -z "${3:-}" ] || [[ "$msg" == "$3"* ]]; }; then pass "$1"; else fail "$1 (got $H '${msg:0:90}', want $2 ${3:-})"; fi
}
eq() { [ "$1" = "$2" ] && pass "$3" || fail "$3 (got '$1', want '$2')"; }
# exnote LABEL: the line of the last example gets a label of its own (every example has a line in index.txt)
exnote() {
  [ -f "${EXFILE:-}" ] || return 0
  local b; b=$(basename "$EXFILE")
  grep -v "^$b " "$OUT/examples/index.txt" > "$OUT/examples/.idx" 2>/dev/null; echo "$b $1" >> "$OUT/examples/.idx"; mv "$OUT/examples/.idx" "$OUT/examples/index.txt"
}
cause() { jq -r --argjson i "$1" '.details.causes[$i] | "\(.reason)|\(.field)"' "$W/g.json"; }

# ===================================================================================================================
step "the audit plane: an OTLP collector that keeps the records"
kubectl create ns otel-sink >/dev/null 2>&1 || true
kubectl -n otel-sink apply -f - >/dev/null <<YAML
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
        - name: data
          emptyDir: {}
        - name: config
          configMap:
            name: otel-config
      containers:
        - name: collector
          image: $OTEL_IMAGE
          args:
            - --config=/etc/otel/config.yaml
          volumeMounts:
            - name: data
              mountPath: /data
            - name: config
              mountPath: /etc/otel
        - name: reader
          image: busybox:1.37
          command:
            - sleep
            - "86400"
          volumeMounts:
            - name: data
              mountPath: /data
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
      targetPort: 4318
YAML
kubectl -n otel-sink rollout status deploy/otel --timeout=300s >/dev/null && pass "OTLP collector up" || { fail "OTLP collector"; exit 1; }
audit_records() {
  kubectl -n otel-sink exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}), body: (.body.stringValue // "")}]'
}

step "Keycloak: the service's client (manage-users, view-identity-providers, kc-admin-api), the fixtures"
GSECRET=$(openssl rand -hex 16)
adm POST /clients "$(jq -nc --arg s "$GSECRET" '{clientId:"groups",secret:$s,enabled:true,publicClient:false,serviceAccountsEnabled:true,standardFlowEnabled:false,directAccessGrantsEnabled:false,fullScopeAllowed:false}')" >/dev/null
GCID=$(adm GET "/clients?clientId=groups" | jq -r '.[0].id')
KSID=$(adm GET /client-scopes | jq -r '[.[]|select(.name=="kc-admin-api")][0].id // empty')
[ -n "$KSID" ] && adm PUT "/clients/$GCID/default-client-scopes/$KSID" >/dev/null && info "client scope kc-admin-api added" || info "no kc-admin-api scope in this Keycloak"
RM=$(adm GET "/clients?clientId=realm-management" | jq -r '.[0].id')
REPS=$(for r in manage-users view-identity-providers; do adm GET "/clients/$RM/roles/$r"; done | jq -sc '.')
adm POST "/clients/$GCID/scope-mappings/clients/$RM" "$REPS" >/dev/null
SAU=$(adm GET "/clients/$GCID/service-account-user" | jq -r .id)
adm POST "/users/$SAU/role-mappings/clients/$RM" "$REPS" >/dev/null
kubectl -n "$NS" create secret generic groups-idp --from-literal=secret="$GSECRET" >/dev/null && pass "client groups and its Secret (made here, never printed)"

# users: erin has no rights; dave and frank are the people the tests move around
mkuser erin totp >/dev/null; for u in dave frank; do mkuser "$u" >/dev/null; done
# erin is in a group that carries no rights: her token has a full name, so the refusal is "not an administrator"
PLAIN=$(mkgroup plain); adm PUT "/users/$(uid_of erin)/groups/$PLAIN" >/dev/null
ADMINS=$(mkgroup admins); TENANTS=$(mkgroup tenants); LEGACY=$(mkgroup legacy "$TENANTS"); E2E=$(mkgroup e2e)
BIG=$(mkgroup big)
adm PUT "/users/$(uid_of frank)/groups/$TENANTS" >/dev/null
adm PUT "/users/$(uid_of dave)/groups/$ADMINS" >/dev/null
for i in $(seq 1 120); do
  u=$(printf 'bulk%03d' "$i")
  adm POST /users "$(jq -nc --arg u "$u" '{username:$u,enabled:true,firstName:"Bulk",lastName:$u}')" >/dev/null
done
info "120 bulk users; adding them to /big"
adm GET "/users?search=bulk&max=200" | jq -r '.[].id' | while read -r id; do adm PUT "/users/$id/groups/$BIG" >/dev/null; done
eq "$(adm GET "/groups/$BIG/members?max=500" | jq length)" 120 "fixture: /big has 120 members"

# a sign-in provider with rules: an OIDC IdP with an advanced group mapper (two conditions), FORCE
adm POST /identity-provider/instances '{"alias":"corp","displayName":"Corporate","providerId":"oidc","enabled":true,"config":{"clientId":"x","clientSecret":"y","authorizationUrl":"https://idp.example.com/auth","tokenUrl":"https://idp.example.com/token","syncMode":"IMPORT"}}' >/dev/null
adm POST /identity-provider/instances/corp/mappers "$(jq -nc '{name:"orders-rule",identityProviderAlias:"corp",identityProviderMapper:"oidc-advanced-group-idp-mapper",config:{syncMode:"FORCE",group:"/e2e",claims:"[{\"key\":\"dept\",\"value\":\"orders\"},{\"key\":\"region\",\"value\":\"eu\"}]","are.claim.values.regex":"false"}}')" >/dev/null
adm POST "/users/$(uid_of dave)/federated-identity/corp" '{"identityProvider":"corp","userId":"dave-upstream","userName":"dave-upstream"}' >/dev/null
eq "$ADM_CODE" 204 "fixture: dave is linked to the sign-in provider corp"

step "identity-lifecycle (this tree): CRDs, the groups service, stand-ins for the keycloak-config-kog kinds, RBAC for the devs group"
for k in KeycloakGroup KeycloakSubGroup KeycloakUserGroupMembership; do
p=$(tr '[:upper:]' '[:lower:]' <<<"$k")
kubectl apply -f - >/dev/null <<YAML
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: ${p}s.keycloak.ogen.krateo.io
spec:
  group: keycloak.ogen.krateo.io
  scope: Namespaced
  names:
    kind: $k
    plural: ${p}s
    singular: $p
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          x-kubernetes-preserve-unknown-fields: true
YAML
done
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
    name: /devs
    apiGroup: rbac.authorization.k8s.io
  - kind: Group
    name: devs
    apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: e2e-uses-e2e-orders
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - kind: Group
    name: /e2e/held
    apiGroup: rbac.authorization.k8s.io
YAML
# the declarations of the installation: /tenants and /tenants/legacy, and frank's membership of /tenants
kubectl -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: keycloak.ogen.krateo.io/v1
kind: KeycloakGroup
metadata:
  name: tenants
spec:
  name: tenants
---
apiVersion: keycloak.ogen.krateo.io/v1
kind: KeycloakSubGroup
metadata:
  name: legacy
spec:
  parent: /tenants
  name: legacy
---
apiVersion: keycloak.ogen.krateo.io/v1
kind: KeycloakUserGroupMembership
metadata:
  name: frank-tenants
spec:
  group: /tenants
  username: frank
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
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.otel-sink.svc.cluster.local:4318
groups:
  enabled: true
  provider: keycloak
  allowedOrigin: $ORIGIN
  protected:
    - /admins
  token:
    jwksUrl: http://authn.$NS.svc.cluster.local:8082/.well-known/jwks.json
  effectiveWithinSeconds: 3600
  limits:
    readsPerMinute: 100000
    changesPerMinute: 100000
  keycloak:
    url: http://keycloak.$NS.svc:8080
    realm: $REALM
    clientId: groups
    clientSecretRef:
      name: groups-idp
      key: secret
  networkPolicy:
    enabled: false
  route:
    parentRef:
      name: ""
      namespace: ""
YAML
helm install il-crds "$W/crds" -n "$NS" --wait > "$W/crds.log" 2>&1 && pass "identity-lifecycle-crds" || { fail "crds chart: $(tail -3 "$W/crds.log")"; exit 1; }
helm install il "$W/chart" -n "$NS" -f "$W/values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 && pass "identity-lifecycle (groups.enabled)" || { fail "app chart: $(tail -5 "$W/il.log")"; exit 1; }
kubectl -n "$NS" rollout status deploy/identity-lifecycle-groups --timeout=180s >/dev/null && pass "the groups service is Ready" || { fail "groups service not Ready"; kubectl -n "$NS" logs deploy/identity-lifecycle-groups --tail=30; exit 1; }
kubectl -n "$NS" port-forward svc/identity-lifecycle-groups 18091:80 > "$W/pf-groups.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:18091/healthz && break; sleep 1; done
curl -sf -o /dev/null http://127.0.0.1:18091/healthz && pass "the service answers on /healthz" || { fail "no answer on /healthz"; exit 1; }

# ===================================================================================================================
step "tokens from the real authn: a session token, a step-up token, and POST /exchange for krateo-groups"
signin alice; SESSION=$TOK
[ -n "$SESSION" ] && pass "alice: session token" || { fail "alice cannot sign in"; exit 1; }
[ "$(jwt "$SESSION" | jq -r '(.aud // "none")|tostring')" = none ] && pass "the session token has no aud" || fail "the session token has an aud"
stepup_token alice; STEPUP=$TOK
STEPUP_AT=$(date +%s)
[ -n "$STEPUP" ] && jwt "$STEPUP" | jq -e '.groups|index("krateo:loa:2")' >/dev/null && pass "alice: step-up token (krateo:loa:2)" || { fail "no step-up token"; exit 1; }
exchange "$STEPUP" "$AUD"; EXCH=$TOK
[ "$XCODE" = 200 ] && [ -n "$EXCH" ] && pass "/exchange for $AUD answers 200" || { fail "/exchange $XCODE $(cat "$W/exch.json")"; exit 1; }
eq "$(jwt "$EXCH" | jq -c '.aud')" "[\"$AUD\"]" "the exchanged token has aud [$AUD]"
exchange "$STEPUP" krateo-other; OTHER=$TOK
eq "$XCODE" 200 "/exchange for krateo-other (another audience) answers 200"
MAY_REFUSE=1 exchange "$STEPUP" not-listed >/dev/null; [ "$XCODE" != 200 ] && pass "/exchange refuses an audience that is not listed ($XCODE)" || fail "/exchange served an unlisted audience"
signin erin; ERIN=$TOK
stepup_token erin; ERIN_STEPUP=$TOK
exchange "$ERIN_STEPUP" "$AUD"; ERIN_EXCH=$TOK
ARMED=0

# ===================================================================================================================
step "who may call"
G GET "" "";                      want "no token" 401 not_signed_in
G GET "" "garbage";               want "garbage token" 401 not_signed_in
G GET "" "$OTHER";                want "a token made for another audience cannot read" 401 not_signed_in
G POST "" "$OTHER" "$ORIGIN" '{"name":"x"}'; want "a token for another audience cannot change" 401 not_signed_in
G POST "" "$SESSION" "$ORIGIN" '{"name":"x"}'; want "a session token cannot change" 401 not_signed_in
G POST "" "$STEPUP" "$ORIGIN" '{"name":"x"}';  want "a step-up token (no audience) cannot change" 401 not_signed_in
G GET "" "$SESSION";              eq "$H" 200 "a session token reads"
G GET "" "$EXCH";                 eq "$H" 200 "a token for $AUD also reads"
G GET "" "$ERIN";                 want "erin has no rights: read refused" 403 not_an_administrator
G POST "" "$ERIN_EXCH" "$ORIGIN" '{"name":"erin-group"}'; want "erin has no rights: change refused" 403 not_an_administrator
G POST "" "$EXCH" "" '{"name":"x"}';           want "no Origin" 403 wrong_origin
G POST "" "$EXCH" "https://evil.example.com" '{"name":"x"}'; want "another Origin" 403 wrong_origin
G POST "" "$EXCH" "$ORIGIN.evil.example.com" '{"name":"x"}'; want "a lookalike Origin" 403 wrong_origin

# The served OpenAPI document: the file of this tree, and its paths and methods are the ones the running service routes.
openapi_rows "the configured prefix" env OPENAPI_TOKEN="$SESSION" OPENAPI_OTHER_TOKEN="$ERIN" python3 "$HERE/openapi-served.py" "${GURL%"$PREFIX"}" "$PREFIX/openapi.json" "$HERE/../internal/groups/openapi.json"

step "reading"
G GET "?limit=500" "$SESSION"
eq "$H" 200 "list answers 200"
eq "$(J '.nested')" true "list: nested"; eq "$(J '.nameRule')" '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$' "list: nameRule"
eq "$(J '.effectiveWithinSeconds')" 3600 "list: effectiveWithinSeconds"; eq "$(J '.can.change')" true "list: can.change for devs"; eq "$(J '.top.create')" true "list: top.create"
eq "$(J '[.items[].name]|map(select(startswith("/tenants")))|join(",")')" "/tenants,/tenants/legacy" "list: a parent comes directly before its children"
eq "$(J '[.items[]|select(.name=="/big")][0]|"\(.people) \(.peopleMore)"')" "100 true" "list: /big shows 100 and peopleMore"; exnote "a list with a capped number of people (people 100, peopleMore true)"
eq "$(J '[.items[]|select(.name=="/admins")][0]|"\(.protected) \(.allows|length)"')" "true 0" "list: /admins is protected, allows nothing"
eq "$(J '[.items[]|select(.name=="/tenants")][0]|"\(.fromInstallation) \(.allows|join(","))"')" "true people,createInside" "list: /tenants is the installation's"
eq "$(J '[.items[]|select(.name=="/e2e")][0].allows|join(",")')" "people,describe,delete,createInside" "list: a plain group allows all four"
eq "$(J '[.items[]|select(.name=="/e2e")][0].description|tojson')" '""' "list: a group with no description has an empty one"
G GET "?limit=2" "$SESSION"; N1=$(J '.next'); [ -n "$N1" ] && pass "list: limit 2 gives a next cursor" || fail "list: no cursor"
G GET "?limit=2&after=$N1" "$SESSION"; eq "$H" 200 "list: the cursor is accepted"
G GET "?limit=0" "$SESSION"; want "list: limit 0" 400 bad_request
G GET "?after=***" "$SESSION"; want "list: a cursor that is not ours" 400 bad_request
BIGID=$(J '.' >/dev/null; G GET "?limit=500" "$SESSION"; J '[.items[]|select(.name=="/big")][0].id')
G GET "/$BIGID" "$SESSION"
eq "$(J '"\(.people) \(.peopleMore)"')" "120 false" "detail: /big has exactly 120 people"
G GET "/$BIGID/people" "$SESSION"; eq "$(J '.items|length')" 100 "people: the default page is 100"
G GET "/$BIGID/people?limit=501" "$SESSION"; want "people: limit 501 is refused" 400 bad_request
G GET "/$BIGID/people?limit=500" "$SESSION"; eq "$(J '.items|length')" 120 "people: limit 500 returns all 120"
G GET "/$BIGID/people?limit=10" "$SESSION"
eq "$(J '.items|length')" 10 "people: 10 on a page"; eq "$(J '.total')" 120 "people: total 120"; [ -n "$(J '.next')" ] && pass "people: a next cursor" || fail "people: no cursor"
eq "$(J '[.items[]|has("email")]|any')" false "people: no e-mail address"
E2EID=$(G GET "?limit=500" "$SESSION"; J '[.items[]|select(.name=="/e2e")][0].id')
G GET "/$E2EID" "$SESSION"
eq "$(J '.rules|length')" 1 "detail: /e2e has one rule"
eq "$(J '.rules[0]|"\(.provider.name) \(.provider.displayName) \(.match) \(.decides) \(.conditions|length)"')" "corp Corporate exact true 2" "detail: the rule, with its two conditions, FORCE decides"
eq "$(J '.rules[0].conditions|map("\(.attribute)=\(.value)")|join(",")')" "dept=orders,region=eu" "detail: the conditions"
DAVE=$(uid_of dave)
G GET "/nope" "$SESSION"; want "detail: unknown group" 404 not_found

step "creating, describing, and the checks"
G POST "" "$EXCH" "$ORIGIN" "{\"parentId\":\"$E2EID\",\"name\":\"team-a\",\"description\":\"The first team\"}"
eq "$H" 201 "create /e2e/team-a (nested, with a description)"; TA=$(J .id); eq "$(J .name)" /e2e/team-a "create: the full name"
eq "$(J .description)" "The first team" "create: the description"
G GET "/$TA" "$SESSION"; eq "$(J '.description|tojson')" '"The first team"' "one group: the description"
G GET "?limit=500" "$SESSION"; eq "$(J '[.items[]|select(.name=="/e2e/team-a")][0].description|tojson')" '"The first team"' "list: a group's description"
G GET "/$E2EID" "$SESSION"; eq "$(J '.description|tojson')" '""' "one group: no description is an empty one"
G GET "/$TA" "$SESSION"
G POST "" "$EXCH" "$ORIGIN" "{\"parentId\":\"$E2EID\",\"name\":\"team-a\"}"; want "create: the same name again" 409 already_exists
for n in Upper a/b "" -x "$(printf 'a%.0s' $(seq 1 64))" "a b"; do
  G POST "" "$EXCH" "$ORIGIN" "$(jq -nc --arg n "$n" '{name:$n}')"; want "create: invalid name '${n:0:12}'" 422 invalid_name
done
D5=$(mkgroup d1 "$E2EID"); D5=$(mkgroup d2 "$D5"); D5=$(mkgroup d3 "$D5"); D5=$(mkgroup d4 "$D5")
G POST "" "$EXCH" "$ORIGIN" "{\"parentId\":\"$D5\",\"name\":\"six\"}"; want "create: a sixth level" 422 invalid_name
G POST "" "$EXCH" "$ORIGIN" '{"name":"admins"}'; want "create: a protected top-level name" 403 protected_group
G POST "" "$EXCH" "$ORIGIN" "{\"parentId\":\"$ADMINS\",\"name\":\"inside\"}"; want "create: inside a protected group" 403 protected_group
G POST "" "$EXCH" "$ORIGIN" '{"name":"tenants"}'; want "create: a name the installation declares" 403 from_installation_settings
G POST "" "$EXCH" "$ORIGIN" '{"name":"a","bogus":1}'; want "create: an unknown field" 400 bad_request
G POST "" "$EXCH" "$ORIGIN" "{\"name\":\"a\",\"description\":\"$(printf 'x%.0s' $(seq 1 256))\"}"; want "create: a description of 256 characters (never a 500)" 400 bad_request
G POST "" "$EXCH" "$ORIGIN" "{\"name\":\"a\",\"description\":\"$(printf 'x%.0s' $(seq 1 9000))\"}"; want "create: a body over 8 KiB" 400 bad_request
G POST "" "$EXCH" "$ORIGIN" '{"parentId":"nope","name":"a"}'; want "create: an unknown parent" 404 not_found
D255=$(python3 -c 'print("é"*255)')
G PATCH "/$TA" "$EXCH" "$ORIGIN" "$(jq -nc --arg d "$D255" '{description:$d}')"; eq "$H" 200 "describe: 255 characters (counted as characters, 510 bytes)"
eq "$(adm GET "/groups/$TA" | jq -r .description | python3 -c 'import sys;print(len(sys.stdin.read().rstrip("\n")))')" 255 "describe: Keycloak holds all 255"
G PATCH "/$TA" "$EXCH" "$ORIGIN" '{"description":""}'; eq "$H" 200 "describe: cleared"
eq "$(adm GET "/groups/$TA" | jq -r '.description // "" | if .=="" then "none" else . end')" none "describe: the description is gone at Keycloak"
G PATCH "/$TA" "$EXCH" "$ORIGIN" '{}'; want "describe: no description key" 400 bad_request
G PATCH "/$TA" "$EXCH" "$ORIGIN" '{"description":"d","name":"y"}'; want "describe: another field" 400 bad_request
G PATCH "/$ADMINS" "$EXCH" "$ORIGIN" '{"description":"d"}'; want "describe: a protected group" 403 protected_group
G PATCH "/$TENANTS" "$EXCH" "$ORIGIN" '{"description":"d"}'; want "describe: a group of the installation" 403 from_installation_settings
G PATCH "/nope" "$EXCH" "$ORIGIN" '{"description":"d"}'; want "describe: unknown group" 404 not_found

step "people"
G POST "/$TA/people" "$EXCH" "$ORIGIN" '{"username":"frank"}'; eq "$H" 200 "add frank to /e2e/team-a"
eq "$(J '.username')" frank "add: the person"; eq "$(J '.atNextSignIn')" stays "add: stays at the next sign-in"
G POST "/$TA/people" "$EXCH" "$ORIGIN" '{"username":"frank"}'; eq "$H" 200 "add: again is 200"; eq "$(J '.alreadyMember')" true "add: again says the person is a member"
eq "$(held frank)" '["/e2e/team-a","/tenants"]' "Keycloak: frank is in /e2e/team-a once"
G POST "/$TA/people" "$EXCH" "$ORIGIN" '{"username":"nobody-here"}'; want "add: unknown username" 404 person_not_found
G POST "/$ADMINS/people" "$EXCH" "$ORIGIN" '{"username":"frank"}'; want "add: to a protected group" 403 protected_group
G GET "/$TA/people" "$SESSION"; FRANKID=$(J '.items[0].id'); eq "$(J '.items[0].removable')" true "people: removable"
G POST "/$TA/people" "$EXCH" "$ORIGIN" "{\"username\":\"frank\",\"personId\":\"$FRANKID\"}"; eq "$H" 200 "add with personId: the same account"; eq "$(J '.alreadyMember')" true "add with personId: already a member"
G POST "/$TA/people" "$EXCH" "$ORIGIN" '{"username":"frank","personId":"another-account"}'; want "add with personId: another account" 409 person_changed
G POST "/$E2EID/people" "$EXCH" "$ORIGIN" '{"username":"dave"}'; eq "$(J '.atNextSignIn')" ruleDecides "add dave to /e2e: a deciding rule (FORCE, dave is linked to corp) says ruleDecides"
G GET "/$E2EID/people" "$SESSION"; eq "$(J '.items[]|select(.username=="dave")|.atNextSignIn')" ruleDecides "people: ruleDecides, from one idpAlias listing"
G GET "/$TENANTS/people" "$SESSION"; TF=$(J '.items[]|select(.username=="frank")|.id'); eq "$(J '.items[]|select(.username=="frank")|.removable')" false "people: a declared membership is not removable"
G DELETE "/$TENANTS/people/$TF" "$EXCH" "$ORIGIN"; want "remove: a declared membership" 403 from_installation_settings
G DELETE "/$ADMINS/people/$FRANKID" "$EXCH" "$ORIGIN"; want "remove: from a protected group" 403 protected_group
G DELETE "/$TA/people/$FRANKID" "$EXCH" "$ORIGIN"; eq "$H" 204 "remove frank from /e2e/team-a"
G DELETE "/$TA/people/$FRANKID" "$EXCH" "$ORIGIN"; eq "$H" 204 "remove: again is 204"
G DELETE "/$TA/people/not-a-person" "$EXCH" "$ORIGIN"; want "remove: unknown person" 404 person_not_found
eq "$(held frank)" '["/tenants"]' "Keycloak: frank is out of /e2e/team-a, still in /tenants"

step "a real sign-in before and after a change (the person's token, the group claim)"
mkgroup signin-grp "$E2EID" >/dev/null; SG=$(adm GET "/groups/$E2EID/children" | jq -r '[.[]|select(.name=="signin-grp")][0].id')
signin dave; jwt "$TOK" | jq -e '.groups|index("/e2e/signin-grp")' >/dev/null && fail "before: dave's token already has signin-grp" || pass "before: dave's token has no signin-grp"
G POST "/$SG/people" "$EXCH" "$ORIGIN" '{"username":"dave"}'; eq "$H" 200 "add dave to signin-grp"
signin dave; jwt "$TOK" | jq -e '.groups|index("/e2e/signin-grp")' >/dev/null && pass "after: dave's next sign-in carries signin-grp" || fail "after: no signin-grp in dave's token"
G DELETE "/$SG/people/$DAVE" "$EXCH" "$ORIGIN"; eq "$H" 204 "remove dave from signin-grp"
signin dave; jwt "$TOK" | jq -e '.groups|index("/e2e/signin-grp")' >/dev/null && fail "after removal: signin-grp is still in dave's token" || pass "after removal: dave's next sign-in no longer carries it"

step "deleting: in use, people changed, protected, the installation's"
G DELETE "/$TA?people=0" "$EXCH" "$ORIGIN"; eq "$H" 204 "delete /e2e/team-a (empty, nothing holds it)"
G DELETE "/$TA?people=0" "$EXCH" "$ORIGIN"; want "delete: again" 404 not_found
G DELETE "/$E2EID?people=0" "$EXCH" "$ORIGIN"; want "delete: a group with groups inside" 409 in_use
eq "$(J '[.details.causes[].reason]|index("Group") != null')" true "delete: a Group is among the causes"
eq "$(J '[.details.causes[]|select(.reason=="Group")|.field]|map(select(startswith("/e2e/")))|length > 0')" true "delete: the cause names the full path of a group inside"
eq "$(J '[.details.causes[]|select(.reason=="Rule")|.field]|join(",")')" corp "delete: a sign-in rule holds /e2e (Rule, the provider's name)"
KG=$(mkgroup held "$E2EID")
kubectl create clusterrolebinding e2e-holds-held --clusterrole=view --group="/e2e/held" >/dev/null
kubectl -n default create rolebinding e2e-holds-held --clusterrole=view --group="/e2e/held" >/dev/null
G DELETE "/$KG?people=0" "$EXCH" "$ORIGIN"; want "delete: a bound group" 409 in_use
eq "$(J '[.details.causes[]|"\(.reason)|\(.field)"]|sort|join(",")')" "ClusterRoleBinding|e2e-holds-held,ClusterRoleBinding|e2e-uses-e2e-orders,RoleBinding|default/e2e-holds-held" "delete: causes name the bindings (ns/name, name)"
G GET "/$KG" "$SESSION"; eq "$(J '.boundTo|length')" 3 "detail: boundTo lists the bindings"; eq "$(J .bindings)" 3 "detail: bindings is 3"
kubectl delete clusterrolebinding e2e-holds-held >/dev/null; kubectl -n default delete rolebinding e2e-holds-held >/dev/null; kubectl delete clusterrolebinding e2e-uses-e2e-orders >/dev/null
OLDER=$(mkgroup people-grp "$E2EID")
for u in dave frank; do adm PUT "/users/$(uid_of $u)/groups/$OLDER" >/dev/null; done
G DELETE "/$OLDER?people=1" "$EXCH" "$ORIGIN"; want "delete: two people, the caller saw one" 409 people_changed
eq "$(cause 0)" "FieldValueInvalid|people" "delete: people_changed causes[0].field is people"; eq "$(J '.details.causes[0].message')" 2 "delete: people_changed message is the new number"
G DELETE "/$OLDER" "$EXCH" "$ORIGIN"; want "delete: no people parameter" 400 bad_request
G DELETE "/$OLDER?people=x" "$EXCH" "$ORIGIN"; want "delete: people not a number" 400 bad_request
G DELETE "/$ADMINS?people=1" "$EXCH" "$ORIGIN"; want "delete: a protected group" 403 protected_group
G DELETE "/$LEGACY?people=0" "$EXCH" "$ORIGIN"; want "delete: a group of the installation" 403 from_installation_settings
G DELETE "/$OLDER?people=2" "$EXCH" "$ORIGIN"; eq "$H" 204 "delete: with the right number of people"
eq "$(adm GET "/groups/$OLDER" >/dev/null; echo $ADM_CODE)" 404 "Keycloak: the group is gone"
G DELETE "/$BIGID?people=120" "$EXCH" "$ORIGIN"; eq "$H" 204 "delete /big with 120 people (the count, past the list's 100)"

step "an access request's membership ends with the person's removal; a Helm-owned one is refused"
G POST "" "$EXCH" "$ORIGIN" '{"name":"requested"}'; RQ=$(J .id)
G POST "/$RQ/people" "$EXCH" "$ORIGIN" '{"username":"frank"}'; eq "$H" 200 "frank joins /requested"
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: frank-requested
  namespace: $NS
spec:
  username: frank
  group: /requested
  identityProvider:
    realm: $REALM
YAML
kubectl -n "$NS" get groupmembership frank-requested >/dev/null 2>&1 && pass "a GroupMembership for frank in /requested exists" || fail "cannot create the GroupMembership fixture"
G DELETE "/$RQ/people/$(uid_of frank)" "$EXCH" "$ORIGIN"; eq "$H" 204 "remove frank from /requested"
kubectl -n "$NS" get groupmembership frank-requested >/dev/null 2>&1 && fail "the GroupMembership is still there" || pass "the GroupMembership object ended with the removal"
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: frank-requested-helm
  namespace: $NS
  labels:
    app.kubernetes.io/managed-by: Helm
spec:
  username: frank
  group: /requested
  identityProvider:
    realm: $REALM
YAML
G POST "/$RQ/people" "$EXCH" "$ORIGIN" '{"username":"frank"}'
G DELETE "/$RQ/people/$(uid_of frank)" "$EXCH" "$ORIGIN"; want "remove: a Helm-owned GroupMembership is the installation's" 403 from_installation_settings
kubectl -n "$NS" delete groupmembership frank-requested-helm >/dev/null

step "a membership that carries only the account id is the person's under the name the provider reports; one whose name is not known is nobody's"
# The GroupMembership controller is off in this suite, so the status the provider's name would have filled is written as the fixture.
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: frank-requested-id
  namespace: $NS
spec:
  accountId: "$(uid_of frank)"
  group: /requested
  identityProvider:
    realm: $REALM
YAML
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: erin-requested-id-unnamed
  namespace: $NS
spec:
  accountId: "$(uid_of erin)"
  group: /requested
  identityProvider:
    realm: $REALM
YAML
kubectl -n "$NS" patch groupmembership frank-requested-id --subresource=status --type=merge -p '{"status":{"username":"frank"}}' >/dev/null && pass "the name the provider reports is on the object by account id" || fail "cannot write the fixture's status"
G POST "/$RQ/people" "$EXCH" "$ORIGIN" '{"username":"frank"}'
G DELETE "/$RQ/people/$(uid_of frank)" "$EXCH" "$ORIGIN"; eq "$H" 204 "remove frank from /requested, whose only object is by account id"
kubectl -n "$NS" get groupmembership frank-requested-id >/dev/null 2>&1 && fail "the object by account id is still there" || pass "the object by account id ended with the removal, listed under the name the provider reports"
kubectl -n "$NS" get groupmembership erin-requested-id-unnamed >/dev/null 2>&1 && pass "control: an object by account id whose name is not known is nobody's: it was left alone" || fail "control: an object whose name is not known was ended"
kubectl -n "$NS" delete groupmembership erin-requested-id-unnamed >/dev/null 2>&1

step "review round: ids, realm, exact bindings, rules that are not understood, people limit, the chart's refusals"
RG=$(mkgroup review)
G GET "/a.b" "$SESSION";                          want "an id that is not an id is not_found" 404 not_found
G DELETE "/$RG/people/a.b" "$EXCH" "$ORIGIN";     want "a person id that is not an id is person_not_found" 404 person_not_found
G GET "/count" "$SESSION";                        [ "$H" -ge 400 ] && pass "an id that names another provider path is never served as a group ($H)" || fail "GET /count answered $H"
# a group of another realm declared by the installation does not make this realm's group declared
kubectl -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: keycloak.ogen.krateo.io/v1
kind: KeycloakGroup
metadata:
  name: foreign
spec:
  realm: another-realm
  name: foreign
---
apiVersion: keycloak.ogen.krateo.io/v1
kind: KeycloakGroup
metadata:
  name: mine
spec:
  realm: $REALM
  name: mine
YAML
FO=$(mkgroup foreign); MI=$(mkgroup mine)
G DELETE "/$MI?people=0" "$EXCH" "$ORIGIN";      want "realm: a group declared for this realm is the installation's" 403 from_installation_settings
G DELETE "/$FO?people=0" "$EXCH" "$ORIGIN";      eq "$H" 204 "realm: a group declared for another realm does not count here"
# a membership of another realm is not ended with this realm's removal
RC=$(mkgroup realmcheck); G POST "/$RC/people" "$EXCH" "$ORIGIN" '{"username":"frank"}'
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: frank-realmcheck-other
  namespace: $NS
spec:
  username: frank
  group: /realmcheck
  identityProvider:
    realm: another-realm
YAML
G DELETE "/$RC/people/$(uid_of frank)" "$EXCH" "$ORIGIN"; eq "$H" 204 "realm: frank removed from /realmcheck"
kubectl -n "$NS" get groupmembership frank-realmcheck-other >/dev/null 2>&1 && pass "realm: another realm's GroupMembership was left alone" || fail "realm: another realm's GroupMembership was ended"
kubectl -n "$NS" delete groupmembership frank-realmcheck-other >/dev/null 2>&1
# a binding that names the bare name is not the group's
BN=$(mkgroup barename); kubectl create clusterrolebinding e2e-bare --clusterrole=view --group=barename >/dev/null
G DELETE "/$BN?people=0" "$EXCH" "$ORIGIN";      eq "$H" 204 "bindings: a binding naming the bare name does not hold the group"
kubectl delete clusterrolebinding e2e-bare >/dev/null
# a mapper that names a group but cannot be read blocks the deletion
UN=$(mkgroup unclear)
adm POST /identity-provider/instances/corp/mappers "$(jq -nc '{name:"unclear-rule",identityProviderAlias:"corp",identityProviderMapper:"oidc-advanced-group-idp-mapper",config:{syncMode:"FORCE",group:"/unclear",claims:"not json"}}')" >/dev/null
if [ "$ADM_CODE" = 201 ]; then
  G GET "/$UN" "$SESSION"; eq "$(J '.rules[0].match')" other "rules: the detail shows match other"; exnote "a group with a rule of match other"
  G DELETE "/$UN?people=0" "$EXCH" "$ORIGIN"; want "rules: a rule that is not understood blocks the deletion" 409 in_use
  eq "$(J '[.details.causes[]|select(.reason=="Rule")|.message]|join("|")')" "a rule of another kind" "rules: the cause message is the contract's"
else info "Keycloak refused a group mapper with unreadable claims ($ADM_CODE): the not-understood rule is covered by unit tests only"; fi
# the chart's refusals
helm template il "$W/chart" -f "$W/values.yaml" --set-json 'groups.protected=[]' > "$W/t1.out" 2>&1 && fail "chart: rendered with no protected group" || { grep -q 'groups.protected is required' "$W/t1.out" && pass "chart: no protected group refuses to render, naming groups.protected" || fail "chart: wrong refusal: $(tail -2 "$W/t1.out")"; }
helm template il "$W/chart" -f "$W/values.yaml" --set groups.keycloak.insecure=true > "$W/t2.out" 2>&1 && fail "chart: keycloak.insecure accepted" || pass "chart: keycloak.insecure does not exist"

step "a brokered sign-in with a FORCE rule: a removed person is back, a hand-added person is gone, and atNextSignIn said so"
# A second realm of the same Keycloak is the upstream OIDC provider; the rule is one FORCE mapper on the claim
# preferred_username (so the two upstream users differ without any attribute). The sign-in is made at Keycloak
# directly, through a client of its own, with the same curl-driven login as authn's harness.
admr() { # admr METHOD PATH [BODY]: any realm's admin path, fixtures only
  local m=$1 p=$2 b=${3-}
  curl -sS "${CURL_X[@]}" -o /dev/null -w '%{http_code}' -X "$m" -H "Authorization: Bearer $(admtok)" -H 'Content-Type: application/json' "$KC_URL/admin/realms$p" ${b:+-d "$b"}
}
UPSECRET=$(openssl rand -hex 12)
admr POST "" '{"realm":"upstream","enabled":true,"sslRequired":"none"}' >/dev/null
admr POST /upstream/clients "$(jq -nc --arg s "$UPSECRET" '{clientId:"upstream-broker",secret:$s,enabled:true,publicClient:false,standardFlowEnabled:true,redirectUris:["*"]}')" >/dev/null
for u in brokered outsider; do
  admr POST /upstream/users "$(jq -nc --arg u "$u" --arg p "$TEST_PASSWORD" '{username:$u,enabled:true,email:"\($u)@example.com",emailVerified:true,firstName:$u,lastName:"Example",credentials:[{type:"password",value:$p,temporary:false}]}')" >/dev/null
done
adm POST /identity-provider/instances "$(jq -nc --arg s "$UPSECRET" --arg k "$KC_URL" '{alias:"upstream",displayName:"Upstream",providerId:"oidc",enabled:true,config:{clientId:"upstream-broker",clientSecret:$s,clientAuthMethod:"client_secret_post",
  authorizationUrl:($k+"/realms/upstream/protocol/openid-connect/auth"),tokenUrl:($k+"/realms/upstream/protocol/openid-connect/token"),userInfoUrl:($k+"/realms/upstream/protocol/openid-connect/userinfo"),
  defaultScope:"openid profile email",validateSignature:"false",syncMode:"FORCE"}}')" >/dev/null
eq "$ADM_CODE" 201 "fixture: the upstream OIDC provider (a second realm) is a sign-in provider, syncMode FORCE"
adm POST /identity-provider/instances/upstream/mappers "$(jq -nc '{name:"brokered-rule",identityProviderAlias:"upstream",identityProviderMapper:"oidc-advanced-group-idp-mapper",config:{syncMode:"FORCE",group:"/brokered",claims:"[{\"key\":\"preferred_username\",\"value\":\"brokered\"}]","are.claim.values.regex":"false"}}')" >/dev/null
eq "$ADM_CODE" 201 "fixture: one FORCE mapper on the claim preferred_username"
BR=$(mkgroup brokered)
adm POST /clients "$(jq -nc --arg r "$REDIRECT_URI" '{clientId:"brokered-portal",enabled:true,publicClient:true,standardFlowEnabled:true,directAccessGrantsEnabled:false,redirectUris:[$r]}')" >/dev/null
BURL="$KC_URL/realms/$REALM/protocol/openid-connect/auth?client_id=brokered-portal&response_type=code&scope=openid&kc_idp_hint=upstream&redirect_uri=$(jq -rn --arg u "$REDIRECT_URI" '$u|@uri')"
brokered_signin() {
  TEST_USER=$1
  authorize "$W/jar-broker-$1-$RANDOM" "$BURL" && return 0
  echo "  the last page: inputs [$(grep -oE '<input[^>]*name="[^"]*"' "$W/b.html" | grep -oE 'name="[^"]*"' | tr '\n' ' ')] messages [$(grep -oE '(kc-feedback-text|pf-m-error|alert|instruction|error)[^>]*>[^<]{3,}' "$W/b.html" | head -4 | tr '\n' '|')] headers [$(head -4 "$W/h.txt" | tr -d '\r' | tr '\n' '|')]"; return 1
}
# tokens of this step (the earlier ones may be old by now)
signin alice; SESSION=$TOK; stepup_token alice; STEPUP=$TOK; STEPUP_AT=$(date +%s); exchange "$STEPUP" "$AUD"; EXCH=$TOK
[ "$XCODE" = 200 ] && pass "fresh tokens for the brokered step" || fail "no fresh exchange token ($XCODE)"
brokered_signin outsider && pass "outsider signs in through the upstream provider (first broker login)" || fail "outsider cannot sign in through the upstream provider"
brokered_signin brokered && pass "brokered signs in through the upstream provider" || fail "brokered cannot sign in through the upstream provider"
eq "$(held brokered)" '["/brokered"]' "the rule put brokered into /brokered at the sign-in"
eq "$(held outsider)" '[]' "the rule did not put outsider there"
G GET "/$BR" "$SESSION"; eq "$(J '.rules[0]|"\(.provider.name) \(.decides) \(.conditions[0].attribute)=\(.conditions[0].value)"')" "upstream true preferred_username=brokered" "detail: the rule decides, on the claim"
G GET "/$BR/people" "$SESSION"; eq "$(J '.items[]|select(.username=="brokered")|.atNextSignIn')" ruleDecides "people: brokered is atNextSignIn ruleDecides (said beforehand)"
G DELETE "/$BR/people/$(uid_of brokered)" "$EXCH" "$ORIGIN"; eq "$H" 204 "remove brokered from /brokered by hand"
eq "$(held brokered)" '[]' "brokered is out of /brokered right after the removal"
brokered_signin brokered && pass "brokered signs in again" || fail "brokered cannot sign in again"
eq "$(held brokered)" '["/brokered"]' "after the next sign-in the removed person is back (the rule decides)"
G POST "/$BR/people" "$EXCH" "$ORIGIN" '{"username":"outsider"}'; eq "$H" 200 "add outsider to /brokered by hand"
eq "$(J '.atNextSignIn')" ruleDecides "add: the answer says the rule decides at the next sign-in"
eq "$(held outsider)" '["/brokered"]' "outsider is in /brokered until the next sign-in"
brokered_signin outsider && pass "outsider signs in again" || fail "outsider cannot sign in again"
eq "$(held outsider)" '[]' "after the next sign-in the hand-added person is gone"
exnote "a person whose membership a FORCE rule decides (atNextSignIn ruleDecides)"

step "contract 1.10: declared objects (a tenant's chart), reserved names, full group names"
# A group like a tenant platform's: a KeycloakGroup in another namespace, with a Helm-owned GroupMembership for its owner.
for n in tenant-a tenant-b; do kubectl create ns "$n" >/dev/null 2>&1; done
TG=$(mkgroup "child:owner.one:member"); OWNER=$(mkuser owner-one)
adm PUT "/users/$OWNER/groups/$TG" >/dev/null
kubectl apply -f - >/dev/null <<YAML
apiVersion: keycloak.ogen.krateo.io/v1
kind: KeycloakGroup
metadata:
  name: child-owner-one-member
  namespace: tenant-a
spec:
  name: "child:owner.one:member"
---
apiVersion: keycloak.ogen.krateo.io/v1
kind: KeycloakGroup
metadata:
  name: second-declaration
  namespace: tenant-b
spec:
  name: "child:owner.one:member"
---
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: owner-one-member
  namespace: tenant-a
  labels:
    app.kubernetes.io/managed-by: Helm
spec:
  username: owner-one
  group: "/child:owner.one:member"
  identityProvider:
    realm: $REALM
YAML
G GET "/$TG" "$SESSION"
eq "$(J '[.declaredBy[]|"\(.kind) \(.namespace)/\(.name)"]|join(",")')" "KeycloakGroup tenant-a/child-owner-one-member,KeycloakGroup tenant-b/second-declaration" "detail: declaredBy names both objects that declare the group"
exnote "a group that two objects declare (declaredBy with two entries)"
eq "$(J '.allows|join(",")')" "people,createInside" "detail: a declared group allows people and createInside"
G DELETE "/$TG?people=1" "$EXCH" "$ORIGIN"; want "delete: a declared group is refused" 403 from_installation_settings
eq "$(J '[.details.causes[]|"\(.reason) \(.field)"]|join(",")')" "KeycloakGroup tenant-a/child-owner-one-member,KeycloakGroup tenant-b/second-declaration" "delete: the objects are in causes[]"
eq "$(J '.message')" "from_installation_settings: /child:owner.one:member is declared by KeycloakGroup tenant-a/child-owner-one-member and KeycloakGroup tenant-b/second-declaration: change it there" "delete: the sentence names the objects (the contract's 'code: sentence')"
G DELETE "/$TG/people/$OWNER" "$EXCH" "$ORIGIN"; want "take out: a declared membership is refused, naming the object" 403 from_installation_settings
eq "$(J '[.details.causes[]|"\(.reason) \(.field)"]|join(",")')" "GroupMembership tenant-a/owner-one-member" "take out: the GroupMembership is in causes[]"
exnote "the refusal when a declared membership is taken out, with the object in causes[]"
G POST "/$TG/people" "$EXCH" "$ORIGIN" '{"username":"dave"}'; eq "$H" 200 "add: a person by hand into a declared group"
G DELETE "/$TG/people/$(uid_of dave)" "$EXCH" "$ORIGIN"; eq "$H" 204 "take out: a person who was added by hand works"

# a reserved name: authn's harness realm has /krateo:pam:x (frank is in it)
RES=$(gid "krateo:pam:x")
G GET "/$RES" "$SESSION"; eq "$(J '.allows|join(",")')" "removePeople,describe,delete" "detail: a reserved name allows removePeople, describe, delete"
exnote "a group whose allows has removePeople (a reserved name)"
G POST "/$RES/people" "$EXCH" "$ORIGIN" '{"username":"dave"}'; want "add: to a reserved group" 403 reserved_group
exnote "the refusal reserved_group"
G POST "" "$EXCH" "$ORIGIN" "{\"parentId\":\"$RES\",\"name\":\"inside\"}"; want "create inside a reserved group" 403 reserved_group
G POST "" "$EXCH" "$ORIGIN" '{"name":"krateo:mine"}'; want "create a reserved name" 422 invalid_name
G DELETE "/$RES/people/$(uid_of frank)" "$EXCH" "$ORIGIN"; eq "$H" 204 "take out: a person of a reserved group can be taken out (repair a lock-out)"
eq "$(adm GET "/users/$(uid_of frank)/groups" | jq -c '[.[].path]|index("/krateo:pam:x")')" null "Keycloak: frank is out of /krateo:pam:x"

# a sign-in that sends bare group names (the harness's own client): the service refuses to change anything
OIDC=$OIDC_BARE
signin alice; BARE_SESSION=$TOK; stepup_token alice; BARE_STEPUP=$TOK; exchange "$BARE_STEPUP" "$AUD"; BARE_EXCH=$TOK
OIDC=groups-fp
[ "$XCODE" = 200 ] && pass "a token whose groups are bare names (authn's own config)" || fail "no bare-name exchange token ($XCODE)"
eq "$(jwt "$BARE_EXCH" | jq -c '[.groups[]|select(startswith("krateo:")|not)]')" '["devs"]' "the bare token carries bare names"
G GET "" "$BARE_SESSION"; eq "$H" 200 "list: a bare-name token may read"
eq "$(J '.can.change')" false "list: can.change is false" ; eq "$(J '.can.reason')" full_names_needed "list: can.reason is full_names_needed"
exnote "a list with can.reason full_names_needed"
G GET "/$TG" "$BARE_SESSION"; eq "$(J '.can.reason')" full_names_needed "detail: can.reason is full_names_needed"
G POST "" "$BARE_EXCH" "$ORIGIN" '{"name":"bare-names"}'; want "a change with bare names" 403 full_names_needed
exnote "the refusal full_names_needed"
G DELETE "/$TG/people/$OWNER" "$BARE_EXCH" "$ORIGIN"; want "taking out with bare names is refused as well" 403 full_names_needed

step "changing a description touches nothing else of the group (attributes, role mappings): an attribute may soon switch on the second factor"
AG=$(mkgroup attr-group)
adm PUT "/groups/$AG" "$(jq -nc '{name:"attr-group",attributes:{owner:["example-team"],"krateo.loa":["2"]}}')" >/dev/null
adm GET "/groups/$AG" | jq -c '.attributes.manual=["set-by-hand"]' > "$W/ag.json"; adm PUT "/groups/$AG" "$(cat "$W/ag.json")" >/dev/null
adm POST /roles "$(jq -nc '{name:"attr-role",description:"a role of the group"}')" >/dev/null
adm POST "/groups/$AG/role-mappings/realm" "[$(adm GET /roles/attr-role)]" >/dev/null
BEFORE=$(adm GET "/groups/$AG"); RBEFORE=$(adm GET "/groups/$AG/role-mappings/realm")
eq "$(jq -cS '.attributes' <<<"$BEFORE")" '{"krateo.loa":["2"],"manual":["set-by-hand"],"owner":["example-team"]}' "the fixture: a group with three attributes"
eq "$(jq -r '.[0].name' <<<"$RBEFORE")" attr-role "the fixture: a group with a role mapping"
G PATCH "/$AG" "$EXCH" "$ORIGIN" '{"description":"a new description"}'; eq "$H" 200 "the description is changed"
AFTER=$(adm GET "/groups/$AG"); RAFTER=$(adm GET "/groups/$AG/role-mappings/realm")
eq "$(jq -r .description <<<"$AFTER")" "a new description" "the group has the new description"
eq "$(jq -S 'del(.description)' <<<"$AFTER")" "$(jq -S 'del(.description)' <<<"$BEFORE")" "the whole group is as before, except the description"
eq "$(jq -S . <<<"$RAFTER")" "$(jq -S . <<<"$RBEFORE")" "the role mappings are as before"

step "no e-mail address anywhere in an answer"
if grep -q '@example.com' "$W/all-responses.txt"; then fail "an e-mail address in an answer: $(grep -o '.\{60\}@example.com' "$W/all-responses.txt" | head -1)"; else pass "no answer carries an e-mail address"; fi

step "the audit records"
sleep 6
audit_records > "$W/records.json"
CNT() { jq --arg a "$1" --arg o "$2" '[.[]|select(.a["krateo.action"]==$a and .a["krateo.audit.outcome"]==$o)]|length' "$W/records.json"; }
for a in group.create group.describe group.delete membership.join membership.leave; do
  INT=$(jq --arg a "$a" '[.[]|select(.a["krateo.action"]==$a and .a["krateo.audit.record_phase"]=="intent")]|length' "$W/records.json")
  [ "$(CNT $a success)" -ge 1 ] && [ "$INT" -ge 1 ] && pass "audit: $a has an intent and a result" || fail "audit: $a has $INT intents and $(CNT $a success) success results"
done
[ "$(CNT group.delete denied)" -ge 1 ] && pass "audit: a refused delete is recorded (denied)" || fail "audit: no denied delete"
jq -e 'any(.[]; .a["user.name"]=="alice")' "$W/records.json" >/dev/null && pass "audit: the actor is the person" || fail "audit: no record names alice"
jq -e 'any(.[]; .a["krateo.audit.membership.group"]!=null)' "$W/records.json" >/dev/null && pass "audit: membership records name the group" || fail "audit: no membership.group"
if grep -q '@example.com' "$W/records.json"; then fail "audit: an e-mail address in a record: $(grep -o '.\{60\}@example.com' "$W/records.json" | head -1)"; else pass "audit: no e-mail address in any record"; fi
echo "records by action: $(jq -c 'group_by(.a["krateo.action"])|map({(.[0].a["krateo.action"]//"-"):length})|add' "$W/records.json")"

step "a stale second factor: a step-up token older than 5 minutes, accepted by authn for 15, refused here"
SINCE=$(( $(date +%s) - STEPUP_AT )); [ -z "${E2E_SKIP_STALE_WAIT:-}" ] && [ "$SINCE" -lt 330 ] && { echo "waiting $((330 - SINCE))s"; sleep $((330 - SINCE)); }
MAY_REFUSE=1 exchange "$STEPUP" "$AUD"; OLDEX=$TOK
if [ "$XCODE" = 200 ]; then
  G POST "" "$OLDEX" "$ORIGIN" '{"name":"too-late"}'
  [ "$H" = 403 ] && jq -e '.message|startswith("krateo:step-up-required acr=gold capability=identity.groups.change;")' "$W/g.json" >/dev/null \
    && pass "second_factor_needed with the platform marker, for an auth_time older than 5 minutes" || fail "stale auth_time: $H $(cat "$W/g.json")"
else info "authn refused the exchange of a $SINCE s old step-up token ($XCODE): its stepUpMaxAge for $AUD is below the service's 5 minutes, so the service's own check cannot be reached from here (unit-tested)"; fi

step "tokens again (the earlier ones are older than their lifetime now)"
signin alice; SESSION=$TOK
stepup_token alice; STEPUP=$TOK
exchange "$STEPUP" "$AUD"; EXCH=$TOK
[ "$XCODE" = 200 ] && pass "fresh tokens" || fail "no fresh exchange token ($XCODE)"

step "10,000 people in one deletion, and 10,001 refused (a real Keycloak: one partial import of 10,001 people)"
B0=$(mkgroup big-10000); B1=$(mkgroup big-10001)
CONNECT_TO=""; [ "${CURL_X[0]:-}" = "--connect-to" ] && CONNECT_TO=${CURL_X[1]:-}
bulk() { # bulk TSV: lines "METHOD<TAB>PATH<TAB>BODY", run in chunks (a fresh admin token each, they live 60 s); prints the number of answers that are not 2xx
  local f=$1 bad=0 n part out; rm -f "$W"/chunk-*; split -l 2000 "$f" "$W/chunk-"
  for part in "$W"/chunk-??*; do
    case $part in *.cfg|*.out) continue;; esac
    ADM=$(admtok); ADM_AT=$(date +%s)
    awk -F'\t' -v url="$KC_URL/admin/realms/$REALM" -v tok="$ADM" -v ct="$CONNECT_TO" '{ if (NR > 1) print "next"; printf "url = \"%s%s\"\nrequest = \"%s\"\nheader = \"Authorization: Bearer %s\"\nheader = \"Content-Type: application/json\"\noutput = \"/dev/null\"\nwrite-out = \"%%{http_code}\\n\"\n", url, $2, $1, tok
      if (ct != "") printf "connect-to = \"%s\"\n", ct
      if ($3 != "") { b = $3; gsub(/\\/, "\\\\", b); gsub(/"/, "\\\"", b); printf "data = \"%s\"\n", b } }' "$part" > "$part.cfg"
    out=$(curl -sS --max-time 600 -K "$part.cfg" 2>&1) || true
    n=$(grep -vcE '^(2[0-9][0-9]|409)$' <<<"$out" || true); bad=$(( bad + n ))
    # what the answers were, by code (a code or a curl error line), for whoever reads the run
    { echo "$(basename "$f") $(basename "$part"): $(sort <<<"$out" | uniq -c | sort -rn | head -6 | tr '\n' ';')"; } >> "$OUT/bulk-codes.txt"
  done
  echo "$bad"
}
jq -rn '[range(0;10001) as $i | "POST\t/users\t{\"username\":\"bulk\($i)\",\"enabled\":true}"] | .[]' > "$W/bulk-users.tsv"
T0=$(date +%s)
eq "$(bulk "$W/bulk-users.tsv")" 0 "10,001 people created in Keycloak ($(( $(date +%s) - T0 )) s)"
ADM=$(admtok); ADM_AT=$(date +%s)
adm GET "/users?search=bulk&max=11000&briefRepresentation=true" | jq -r --arg b0 "$B0" --arg b1 "$B1" '[.[]|select(.username|test("^bulk[0-9]+$"))|{n:(.username[4:]|tonumber),id}] | unique_by(.n)[]
  | ("PUT\t/users/\(.id)/groups/\($b1)\t"), (if .n < 10000 then "PUT\t/users/\(.id)/groups/\($b0)\t" else empty end)' > "$W/bulk-members.tsv"
info "bulk users listed: $(jq -n --rawfile f "$W/bulk-members.tsv" '$f|split("\n")|map(select(length>0))|length') membership lines, $(cut -f2 "$W/bulk-members.tsv" | cut -d/ -f3 | sort -u | wc -l | tr -d ' ') distinct users"
eq "$(wc -l < "$W/bulk-members.tsv" | tr -d ' ')" 20001 "20,001 memberships to make"
T0=$(date +%s)
eq "$(bulk "$W/bulk-members.tsv")" 0 "10,000 and 10,001 people put into the two groups ($(( $(date +%s) - T0 )) s)"
# what Keycloak itself says (one request, and the same paging the service uses), so that a disagreement is visible
info "Keycloak: users matching bulk: $(adm GET '/users/count?search=bulk'); members of big-10000 in one request: $(adm GET "/groups/$B0/members?max=20000&briefRepresentation=true" | jq 'length'); distinct: $(adm GET "/groups/$B0/members?max=20000&briefRepresentation=true" | jq '[.[].id]|unique|length')"
PAGED=$(for f in 0 1000 2000 3000 4000 5000 6000 7000 8000 9000 10000 11000; do adm GET "/groups/$B0/members?first=$f&max=1000&briefRepresentation=true" | jq -r '.[].id'; done)
info "Keycloak: members of big-10000 paged by 1000: $(wc -l <<<"$PAGED" | tr -d ' ') ids, $(sort -u <<<"$PAGED" | wc -l | tr -d ' ') distinct"
signin alice; SESSION=$TOK; stepup_token alice; STEPUP=$TOK; exchange "$STEPUP" "$AUD"; EXCH=$TOK
G GET "/$B0" "$SESSION"; eq "$(J '.people')" 10000 "detail: big-10000 has 10000 people"
G DELETE "/$B1?people=10000" "$EXCH" "$ORIGIN"; want "delete: 10,001 people are refused" 409 too_many_people
exnote "a group with more than 10,000 people: delete refused (too_many_people)"
eq "$(adm GET "/groups/$B1" | jq -r .name)" big-10001 "the refused deletion left the group"
T0=$(date +%s)
G DELETE "/$B0?people=10000" "$EXCH" "$ORIGIN"; eq "$H" 204 "delete: exactly 10,000 people (10,001 intents and one result, all accepted)"
exnote "the deletion of a group with exactly 10,000 people"
info "the deletion of 10,000 people took $(( $(date +%s) - T0 )) s"
adm GET "/groups/$B0" >/dev/null; eq "$ADM_CODE" 404 "Keycloak: the group is gone"
signin alice; SESSION=$TOK; stepup_token alice; STEPUP=$TOK; exchange "$STEPUP" "$AUD"; EXCH=$TOK

step "a proxy in front of Keycloak that swallows one answer: a change that went through and was never confirmed"
kubectl -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata:
  name: kc-proxy
data:
  proxy.py: |
    import http.client, http.server, socketserver, threading
    UP = ("keycloak", 8080)
    SWALLOW = {"armed": False}
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def handle_any(self):
            if self.path == "/__swallow":
                SWALLOW["armed"] = True
                self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers(); return
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else None
            c = http.client.HTTPConnection(UP[0], UP[1], timeout=60)
            hdr = {k: v for k, v in self.headers.items() if k.lower() not in ("connection", "keep-alive")}
            c.request(self.command, self.path, body, hdr)
            r = c.getresponse(); data = r.read()
            if SWALLOW["armed"] and self.command in ("PUT", "POST", "DELETE", "PATCH") and "/groups" in self.path and "/token" not in self.path:
                # the change went through; the answer is dropped and the connection cut
                SWALLOW["armed"] = False
                self.close_connection = True
                self.connection.shutdown(2)
                return
            self.send_response(r.status)
            for k, v in r.getheaders():
                if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_any
    class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
    S(("0.0.0.0", 8080), H).serve_forever()
---
apiVersion: v1
kind: Pod
metadata:
  name: kc-proxy
  labels:
    app: kc-proxy
spec:
  containers:
    - name: proxy
      image: ${PROXY_IMAGE:-python:3.13-alpine}
      command:
        - python3
        - /app/proxy.py
      volumeMounts:
        - name: app
          mountPath: /app
  volumes:
    - name: app
      configMap:
        name: kc-proxy
---
apiVersion: v1
kind: Service
metadata:
  name: kc-proxy
spec:
  selector:
    app: kc-proxy
  ports:
    - port: 8080
      targetPort: 8080
YAML
kubectl -n "$NS" wait --for=condition=Ready pod/kc-proxy --timeout=180s >/dev/null && pass "the Keycloak proxy is Ready" || fail "proxy not Ready"
cat > "$W/proxy.yaml" <<YAML
groups:
  keycloak:
    url: http://kc-proxy.$NS.svc:8080
YAML
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" --wait --timeout 5m > "$W/il3.log" 2>&1 && pass "the service now reaches Keycloak through the proxy" || fail "upgrade to the proxy: $(tail -3 "$W/il3.log")"
kubectl -n "$NS" rollout status deploy/identity-lifecycle-groups --timeout=180s >/dev/null
kill "${PIDS[@]: -1}" 2>/dev/null; sleep 1
kubectl -n "$NS" port-forward svc/identity-lifecycle-groups 18091:80 > "$W/pf-groups2.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:18091/healthz && break; sleep 1; done
UK=$(mkgroup unknown-outcome)
kubectl -n "$NS" exec kc-proxy -- python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/__swallow')" >/dev/null 2>&1 && pass "the proxy is armed to swallow the next change's answer" || fail "cannot arm the proxy"
G PATCH "/$UK" "$EXCH" "$ORIGIN" '{"description":"set through the proxy"}'
want "an answer lost after the change: 503 outcome_unknown" 503 outcome_unknown
exnote "a change that ends in outcome_unknown (503, causes[0].reason OutcomeUnknown, no Retry-After)"
eq "$(J '.details.causes[0].reason')" OutcomeUnknown "causes[0].reason is OutcomeUnknown"
grep -qi '^retry-after:' "$W/g.h" && fail "outcome_unknown carries Retry-After" || pass "outcome_unknown carries no Retry-After"
eq "$(adm GET "/groups/$UK" | jq -r '.description // empty')" "set through the proxy" "the change had in fact been made (unknown means unknown)"
sleep 4; audit_records > "$W/records-unknown.json"
jq -e 'any(.[]; .a["krateo.action"]=="group.describe" and (.a["krateo.audit.outcome"]=="unknown"))' "$W/records-unknown.json" >/dev/null && pass "audit: the record says the outcome is unknown" || fail "audit: no unknown record"

step "NetworkPolicy enforced: the Gateway and the portal's backend reach the service, any other pod does not"
cat > "$W/netpol.yaml" <<YAML
groups:
  networkPolicy:
    enabled: true
    extraFrom:
      - podSelector:
          matchLabels:
            app: portal-backend
  route:
    parentRef:
      name: gw
      namespace: gw-system
YAML
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" --wait --timeout 5m > "$W/il2.log" 2>&1 && pass "upgrade with groups.networkPolicy.enabled and the portal backend as extraFrom" || { fail "upgrade: $(tail -3 "$W/il2.log")"; }
kubectl -n "$NS" get networkpolicy identity-lifecycle-groups >/dev/null 2>&1 && pass "the NetworkPolicy exists" || fail "no NetworkPolicy"
CURLIMG=${CURL_IMAGE:-curlimages/curl:8.11.1}
kubectl -n "$NS" run reader-allowed --image="$CURLIMG" --labels=app=portal-backend --restart=Never --command -- sleep 900 >/dev/null
kubectl -n "$NS" run reader-other --image="$CURLIMG" --restart=Never --command -- sleep 900 >/dev/null
kubectl -n "$NS" wait --for=condition=Ready pod/reader-allowed pod/reader-other --timeout=180s >/dev/null && pass "two reader pods are Ready" || fail "reader pods not Ready"
SVC="http://identity-lifecycle-groups.$NS.svc.cluster.local$PREFIX"
RA=$(kubectl -n "$NS" exec reader-allowed -- curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SESSION" "$SVC")
eq "$RA" 200 "a read from the portal's backend (extraFrom peer) reaches the service"
RO=$(kubectl -n "$NS" exec reader-other -- curl -s --max-time 6 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SESSION" "$SVC" 2>/dev/null)
eq "$RO" 000 "a read from any other pod is blocked by the policy"
kubectl -n "$NS" delete pod reader-allowed reader-other --wait=false >/dev/null 2>&1

step "rate limit: changes per minute per person"
cat > "$W/limits.yaml" <<YAML
groups:
  limits:
    changesPerMinute: 2
YAML
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" -f "$W/limits.yaml" --wait --timeout 5m > "$W/il4.log" 2>&1 && pass "upgrade with changesPerMinute 2" || fail "upgrade: $(tail -3 "$W/il4.log")"
kubectl -n "$NS" rollout status deploy/identity-lifecycle-groups --timeout=180s >/dev/null
kill "${PIDS[@]: -1}" 2>/dev/null; sleep 1
kubectl -n "$NS" port-forward svc/identity-lifecycle-groups 18091:80 > "$W/pf-groups3.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:18091/healthz && break; sleep 1; done
G PATCH "/$UK" "$EXCH" "$ORIGIN" '{"description":"one"}'; eq "$H" 200 "change 1 of 2 in the minute"
G PATCH "/$UK" "$EXCH" "$ORIGIN" '{"description":"two"}'; eq "$H" 200 "change 2 of 2 in the minute"
G PATCH "/$UK" "$EXCH" "$ORIGIN" '{"description":"three"}'; want "change 3: too many requests" 429 too_many_requests
grep -qi '^retry-after:' "$W/g.h" && pass "429 carries Retry-After" || fail "429 without Retry-After"
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" --wait --timeout 5m > "$W/il5.log" 2>&1 && pass "limits back to the test's values" || fail "upgrade back: $(tail -3 "$W/il5.log")"
kubectl -n "$NS" rollout status deploy/identity-lifecycle-groups --timeout=180s >/dev/null
kill "${PIDS[@]: -1}" 2>/dev/null; sleep 1
kubectl -n "$NS" port-forward svc/identity-lifecycle-groups 18091:80 > "$W/pf-groups4.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:18091/healthz && break; sleep 1; done

step "a disabled person, with userLifecycle.providerGroups off and then on"
# regroups: the pod of the current values serves: the rollout done, the pod before it gone, a new port-forward.
regroups() {
  kubectl -n "$NS" rollout status deploy/identity-lifecycle-groups --timeout=180s >/dev/null
  local sel; sel=$(kubectl -n "$NS" get deploy identity-lifecycle-groups -o json | jq -r '.spec.selector.matchLabels|to_entries|map("\(.key)=\(.value)")|join(",")')
  for _ in $(seq 1 90); do [ "$(kubectl -n "$NS" get pods -l "$sel" -o name | wc -l | tr -d ' ')" = 1 ] && break; sleep 2; done
  kill "${PIDS[@]: -1}" 2>/dev/null; sleep 1
  kubectl -n "$NS" port-forward svc/identity-lifecycle-groups 18091:80 > "$W/pf-groups-disabled.log" 2>&1 & PIDS+=($!)
  for _ in $(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:18091/healthz && break; sleep 1; done
}
in_group() { adm GET "/users/$1/groups" | jq -r --arg p "$2" '[.[].path]|index($p) != null'; } # as Keycloak says it
GINA=$(mkuser gina); HUGO=$(mkuser hugo)
adm PUT "/users/$GINA" "$(adm GET "/users/$GINA" | jq -c '.enabled=false')" >/dev/null
eq "$(adm GET "/users/$GINA" | jq -r .enabled)" false "fixture: gina is disabled at Keycloak"
DG1=$(mkgroup disabled-one); DG2=$(mkgroup disabled-two)
signin alice; SESSION=$TOK; stepup_token alice; STEPUP=$TOK; exchange "$STEPUP" "$AUD"; EXCH=$TOK
G POST "/$DG1/people" "$EXCH" "$ORIGIN" '{"username":"gina"}'; eq "$H" 200 "control, switch off: a disabled person can be added to a group"
eq "$(in_group "$GINA" /disabled-one)" true "control, switch off: Keycloak has them in the group"
G POST "/$DG1/people" "$EXCH" "$ORIGIN" '{"username":"hugo"}'; eq "$H" 200 "an enabled person in the same group"
G GET "/$DG1/people" "$SESSION"
eq "$(J '.items[]|select(.username=="gina")|has("disabled")')" false "control, switch off: the list does not say disabled"
# A GroupMembership left by an earlier step goes first: the GroupMembership controller, which the switch needs, then has nothing to act on.
kubectl -n tenant-a delete groupmembership owner-one-member >/dev/null
eq "$(kubectl get groupmembership -A -o name | wc -l | tr -d ' ')" 0 "no GroupMembership is left"
cat > "$W/providergroups.yaml" <<YAML
groupMemberships:
  enabled: true
  kog:
    configurationRef:
      name: keycloak-admin
      namespace: $NS
userLifecycle:
  providerGroups:
    enabled: true
YAML
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" -f "$W/providergroups.yaml" --wait --timeout 5m > "$W/il6.log" 2>&1 && pass "upgrade with userLifecycle.providerGroups" || fail "upgrade: $(tail -3 "$W/il6.log")"
regroups
signin alice; SESSION=$TOK; stepup_token alice; STEPUP=$TOK; exchange "$STEPUP" "$AUD"; EXCH=$TOK
G POST "/$DG2/people" "$EXCH" "$ORIGIN" '{"username":"gina"}'; want "switch on: adding a disabled person is refused" 409 person_disabled
exnote "the refusal person_disabled"
eq "$(in_group "$GINA" /disabled-two)" false "switch on: Keycloak does not have them in that group"
G GET "/$DG1/people" "$SESSION"
eq "$(J '.items[]|select(.username=="gina")|.disabled')" true "switch on: the list shows the disabled person as disabled"
eq "$(J '.items[]|select(.username=="hugo")|has("disabled")')" false "switch on: and says nothing of the enabled one"
exnote "a list of people with a disabled one"
G DELETE "/$DG1/people/$GINA" "$EXCH" "$ORIGIN"; eq "$H" 204 "switch on: a disabled person can be taken out"
eq "$(in_group "$GINA" /disabled-one)" false "switch on: Keycloak has them out of the group"
G POST "/$DG2/people" "$EXCH" "$ORIGIN" '{"username":"hugo"}'; eq "$H" 200 "control, switch on: an enabled person can still be added"
eq "$(in_group "$HUGO" /disabled-two)" true "control, switch on: Keycloak has them in the group"
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" --wait --timeout 5m > "$W/il7.log" 2>&1 && pass "back to the values before" || fail "upgrade back: $(tail -3 "$W/il7.log")"
regroups

step "a refused read is recorded, at most ten times an hour per person and group"
# The service counts per replica and in memory: a new pod starts from nothing.
kubectl -n "$NS" rollout restart deploy/identity-lifecycle-groups >/dev/null; regroups
signin alice; SESSION=$TOK; signin erin; ERIN=$TOK
reads() { sleep 6; audit_records | jq -c --arg u "$1" '[.[]|select(.a["krateo.action"]=="group.read" and .a["user.name"]==$u)]'; }
ER0=$(reads erin | jq length); AL0=$(reads alice | jq length)
G GET "" "$ERIN"; want "erin reads the list" 403 not_an_administrator
ER1=$(reads erin)
eq "$(( $(jq length <<<"$ER1") - ER0 ))" 1 "audit: one group.read record for the refused read"
eq "$(jq -c '[.[]|[.a["krateo.audit.record_phase"],.a["krateo.audit.outcome"],.a["krateo.audit.denial_reason"],.a["krateo.audit.verb"],(.a["krateo.audit.membership.group"]//"-")]]|unique' <<<"$ER1")" \
  '[["result","denied","not_administrator","get","-"]]' "audit: it is a result, denied, not_administrator, verb get, no group"
G GET "" "$SESSION"; eq "$H" 200 "control: alice reads the list"
eq "$(reads alice | jq length)" "$AL0" "audit: a read that is answered leaves no group.read record"
for _ in $(seq 2 12); do G GET "" "$ERIN"; done
eq "$H" 403 "the twelfth read is refused as the first"
eq "$(( $(reads erin | jq length) - ER0 ))" 10 "audit: twelve refused reads within the hour leave ten records"

step "another groups.prefix: the served document carries it, and its paths are the ones routed"
OTHER_PREFIX=/team/v2/groups
printf 'groups:\n  prefix: %s\n' "$OTHER_PREFIX" > "$W/prefix.yaml"
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" -f "$W/prefix.yaml" --wait --timeout 5m > "$W/il8.log" 2>&1 && pass "upgrade with groups.prefix $OTHER_PREFIX" || fail "upgrade: $(tail -3 "$W/il8.log")"
regroups
signin alice && SESSION=$TOK
signin erin && ERIN=$TOK
openapi_rows "another prefix" env OPENAPI_TOKEN="$SESSION" OPENAPI_OTHER_TOKEN="$ERIN" python3 "$HERE/openapi-served.py" "${GURL%"$PREFIX"}" "$OTHER_PREFIX/openapi.json" "$HERE/../internal/groups/openapi.json"
eq "$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SESSION" "$GURL/openapi.json")" 404 "openapi with another prefix: nothing is at the default one"
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" --wait --timeout 5m > "$W/il9.log" 2>&1 && pass "the prefix back to the test's" || fail "upgrade back: $(tail -3 "$W/il9.log")"
regroups

step "two copies of the service: the changes of one group are made one after the other"
for u in order-a order-b order-c order-d; do mkuser "$u" >/dev/null; done
# twocopies LABEL: the two pods of the release are ready, each with an address of its own in COPIES; G asks the first
COPY_PIDS=(); ONE_COPY=$GURL
kill "${PIDS[@]: -1}" 2>/dev/null # the port-forward to the one pod before
twocopies() {
  local sel pods p port=18092
  kubectl -n "$NS" rollout status deploy/identity-lifecycle-groups --timeout=180s >/dev/null
  sel=$(kubectl -n "$NS" get deploy identity-lifecycle-groups -o json | jq -r '.spec.selector.matchLabels|to_entries|map("\(.key)=\(.value)")|join(",")')
  for _ in $(seq 1 90); do [ "$(kubectl -n "$NS" get pods -l "$sel" -o name | wc -l | tr -d ' ')" = 2 ] && break; sleep 2; done
  for p in "${COPY_PIDS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done
  COPY_PIDS=(); COPIES=""; pods=$(kubectl -n "$NS" get pods -l "$sel" -o name)
  sleep 1
  for p in $pods; do
    kubectl -n "$NS" port-forward "$p" "$port:8091" > "$W/pf-copy-$port.log" 2>&1 & COPY_PIDS+=($!); PIDS+=($!)
    for _ in $(seq 1 30); do curl -sf -o /dev/null "http://127.0.0.1:$port/healthz" && break; sleep 1; done
    COPIES="$COPIES http://127.0.0.1:$port$PREFIX"; port=$((port + 1))
  done
  GURL=http://127.0.0.1:18092$PREFIX
  [ "$port" = 18094 ] && pass "$1" || fail "$1: $((port - 18092)) pods"
}
# rounds FILE: ORDER_ROUNDS rounds of each kind, 30 at a time: each part has a second factor of its own, which counts for five minutes
ORDER_ROUNDS=${ORDER_ROUNDS:-60}
rounds() {
  local part
  : > "$1.parts"
  for part in $(seq 1 $((ORDER_ROUNDS / 30))); do
    stepup_token alice; STEPUP=$TOK; exchange "$STEPUP" "$AUD"; EXCH=$TOK
    CONNECT_TO="$CONNECT_TO" COPIES="$COPIES" TOKEN="$EXCH" ORIGIN="$ORIGIN" KC="$KC_URL/admin/realms/$REALM" KC_TOKEN_URL="$KC_URL/realms/master/protocol/openid-connect/token" \
      KC_ADMIN_USER="$KC_ADMIN_USER" KC_ADMIN_PASSWORD="$KC_ADMIN_PASSWORD" USERS="order-a order-b order-c order-d" ROUNDS=30 SEED=$part \
      python3 "$HERE/e2e-groups-order.py" >> "$1.parts" 2> "$1.err" || { fail "the rounds did not run: $(tail -1 "$1.err" | cut -c1-200)"; return 1; }
  done
  jq -s 'reduce .[] as $p ({}; reduce ($p|keys[]) as $k (.; .[$k].rounds += $p[$k].rounds | .[$k].inOrder += $p[$k]["in order"] | .[$k].others += $p[$k].others | .[$k].spans += [$p[$k].span]
    | .[$k].answers = reduce ($p[$k].answers|to_entries[]) as $a (.[$k].answers // {}; .[$a.key] += $a.value)))' "$1.parts" > "$1"
  jq -r 'to_entries[]|"\(.key): \(.value.rounds) rounds, \(.value.inOrder) one after the other, answers \(.value.answers|tojson), lags from \([.value.spans[][0]]|min) to \([.value.spans[][1]]|max) ms"' "$1" | while read -r l; do info "$l"; done
}
# a run may look at something else with two copies first; what it sources leaves the release as it likes
[ -z "${BEFORE_TWO_COPIES:-}" ] || . "$BEFORE_TWO_COPIES"
printf 'groups:\n  replicas: 2\n' > "$W/two.yaml"
savelog
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" -f "$W/two.yaml" --wait --timeout 5m > "$W/il10.log" 2>&1 && pass "upgrade with groups.replicas 2" || fail "upgrade: $(tail -3 "$W/il10.log")"
twocopies "two copies answer, each at its own address"
SA=system:serviceaccount:$NS:identity-lifecycle-groups
cani() { kubectl -n "$NS" auth can-i "$@" --as "$SA" 2>/dev/null; }
eq "$(cani update leases.coordination.k8s.io/identity-lifecycle-groups-changes-15)" yes "the service may update a Lease of its changes"
eq "$(cani update leases.coordination.k8s.io/another)" no "the service may not update another Lease"
eq "$(cani create leases.coordination.k8s.io)" no "the service may not create a Lease"
eq "$(kubectl -n "$NS" get leases -o name | grep -c '/identity-lifecycle-groups-changes-')" 16 "the chart made the 16 Leases"
if rounds "$OUT/order.json"; then
  for k in add+delete add+add; do
    eq "$(jq -c --arg k "$k" '.[$k]|[.rounds,.inOrder]' "$OUT/order.json")" "[$ORDER_ROUNDS,$ORDER_ROUNDS]" "two copies, $k at once: every round is one after the other"
    jq -r --arg k "$k" '.[$k].others[:5][]' "$OUT/order.json" | while read -r l; do info "$l"; done
  done
  eq "$(jq -r '.["add+delete"].answers|[has("404 204"), has("200 409")]|tojson' "$OUT/order.json")" '[true,true]' "both orders were met: the deletion first, and the addition first"
else
  for k in add+delete add+add; do fail "two copies, $k at once: NOT TESTED, the rounds did not run to their end"; done
fi
held_leases() { kubectl -n "$NS" get leases -o json | jq '[.items[]|select(.metadata.name|startswith("identity-lifecycle-groups-changes-"))|select((.spec.holderIdentity // "") != "")]|length'; }
eq "$(held_leases)" 0 "no Lease is held once the changes are over"
# A copy that died in the middle of a change: its Lease is held, and nobody renews it.
OG=$(mkgroup order-died)
for i in $(seq -w 0 15); do
  kubectl -n "$NS" patch lease "identity-lifecycle-groups-changes-$i" --type merge -p "$(jq -nc --arg t "$(date -u +%Y-%m-%dT%H:%M:%S.000000Z)" '{spec:{holderIdentity:"a copy that died",leaseDurationSeconds:12,acquireTime:$t,renewTime:$t}}')" >/dev/null
done
eq "$(held_leases)" 16 "control: every Lease is held by a copy that is not there"
T0=$(date +%s); G GET "/$OG" "$SESSION"; eq "$H $(( $(date +%s) - T0 < 5 ))" "200 1" "a read does not wait for it"
T0=$(date +%s); G PATCH "/$OG" "$EXCH" "$ORIGIN" '{"description":"after it"}'; T1=$(( $(date +%s) - T0 ))
[ "$H" = 200 ] && [ "$T1" -ge 10 ] && [ "$T1" -le 17 ] && pass "a change waits until the Lease has run out, and is made ($T1 s)" || fail "a change with a Lease nobody gives back: $H after $T1 s"
T0=$(date +%s); G PATCH "/$OG" "$EXCH" "$ORIGIN" '{"description":"the next"}'; eq "$H $(( $(date +%s) - T0 < 5 ))" "200 1" "the next change of the group does not wait"
# somebody who goes on renewing it: refused, with Retry-After
( while :; do for i in $(seq -w 0 15); do kubectl -n "$NS" patch lease "identity-lifecycle-groups-changes-$i" --type merge -p "$(jq -nc --arg t "$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)" '{spec:{holderIdentity:"a long change",leaseDurationSeconds:12,acquireTime:$t,renewTime:$t}}')" >/dev/null 2>&1; done; sleep 1; done ) & RENEW=$!
for _ in $(seq 1 30); do [ "$(held_leases)" = 16 ] && break; sleep 1; done
G PATCH "/$OG" "$EXCH" "$ORIGIN" '{"description":"no turn"}'; want "a turn that does not come: refused" 503 provider_unavailable
grep -qi '^retry-after: 5' "$W/g.h" && pass "and the answer carries Retry-After" || fail "no Retry-After"
eq "$(adm GET "/groups/$OG" | jq -r .description)" "the next" "and nothing was changed"
kill "$RENEW" 2>/dev/null; wait "$RENEW" 2>/dev/null
for p in $(kubectl -n "$NS" get pods -o name | grep identity-lifecycle-groups); do kubectl -n "$NS" logs "$p" --tail=-1 >> "$OUT/groups-log-all.txt" 2>&1; done
helm upgrade il "$W/chart" -n "$NS" -f "$W/values.yaml" -f "$W/proxy.yaml" -f "$W/netpol.yaml" --wait --timeout 5m > "$W/il11.log" 2>&1 && pass "back to one copy" || fail "upgrade back: $(tail -3 "$W/il11.log")"
kill "${COPY_PIDS[@]}" 2>/dev/null; GURL=$ONE_COPY
regroups
signin alice; SESSION=$TOK; stepup_token alice; STEPUP=$TOK; exchange "$STEPUP" "$AUD"; EXCH=$TOK

step "the identity provider is down: nothing is read as empty"
kubectl -n "$NS" scale deploy/keycloak --replicas=0 >/dev/null; sleep 8
G GET "" "$SESSION"; want "read with Keycloak down" 503 provider_unavailable
grep -qi '^retry-after:' "$W/g.h" && pass "503 carries Retry-After" || fail "503 without Retry-After"
G DELETE "/$RQ?people=0" "$EXCH" "$ORIGIN"; want "delete with Keycloak down" 503 provider_unavailable
kubectl -n "$NS" scale deploy/keycloak --replicas=1 >/dev/null; kubectl -n "$NS" rollout status deploy/keycloak --timeout=300s >/dev/null

step "the records of this run, read back from the collector, checked with the library's own check"
sleep 6
# The raw log records of the action scope (OTLP/JSON), for the library's check (run.sh does it after this script with the
# tool of the audit module: go tool auditschema check -writer action).
kubectl -n otel-sink exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines \
  | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | select(.scope.name == "github.com/krateo-platformops/identity-lifecycle/audit/action") | .logRecords[]?]' > "$OUT/action-records.json"
audit_records > "$W/records-final.json"
eq "$(jq 'length' "$OUT/action-records.json")" "$(jq '[.[]|select(.a["krateo.action"]|test("^(group|membership)\\."))]|length' "$W/records-final.json")" "every record of the groups actions is in the action scope"
# pairs: every request id has at least one result; a denied result has no intent; no record carries a gap marker
eq "$(jq '[group_by(.a["krateo.audit.request_id"])[] | select(any(.[]; .a["krateo.audit.record_phase"]=="intent") and (any(.[]; .a["krateo.audit.record_phase"]=="result")|not))]|length' "$W/records-final.json")" 0 "audit: no intent is left without its result"
eq "$(jq '[group_by(.a["krateo.audit.request_id"])[] | select(any(.[]; .a["krateo.audit.outcome"]=="denied") and any(.[]; .a["krateo.audit.record_phase"]=="intent"))]|length' "$W/records-final.json")" 0 "audit: a refusal is one record, no intent"
eq "$(jq '[.[]|select(.a["krateo.audit.incomplete"]!=null)]|length' "$W/records-final.json")" 0 "audit: no record is marked incomplete"
eq "$(jq '[.[]|select(.a["krateo.audit.record_phase"]==null or .a["krateo.audit.request_id"]==null)]|length' "$W/records-final.json")" 0 "audit: every record has a phase and a request id"
BIGID=$(jq -r '[.[]|select(.a["krateo.action"]=="group.delete" and .a["krateo.audit.record_phase"]=="result" and .a["krateo.audit.group.member_count"]=="10000")][0].a["krateo.audit.request_id"] // empty' "$W/records-final.json")
[ -n "$BIGID" ] && pass "audit: the deletion of 10,000 people has its result with member_count 10000" || fail "audit: no group.delete result with member_count 10000"
eq "$(jq --arg id "$BIGID" '[.[]|select(.a["krateo.audit.request_id"]==$id and .a["krateo.audit.record_phase"]=="intent")]|length' "$W/records-final.json")" 10001 "audit: that request has 10,001 intents (the group and one membership.leave per person)"
eq "$(jq --arg id "$BIGID" '[.[]|select(.a["krateo.audit.request_id"]==$id and .a["krateo.audit.record_phase"]=="result")]|length' "$W/records-final.json")" 1 "audit: and ONE result"

step "the log of the service names no person"
savelog
[ "$(wc -l < "$OUT/groups-log-all.txt" | tr -d ' ')" -gt 20 ] && pass "the log of the service was read ($(wc -l < "$OUT/groups-log-all.txt" | tr -d ' ') lines)" || fail "the log of the service is empty: the check below proves nothing"
for u in alice bob carol dave erin frank owner-one bulk1 bulk9999; do
  if grep -qiw -- "$u" "$OUT/groups-log-all.txt"; then fail "the log of the service names $u: $(grep -iw -- "$u" "$OUT/groups-log-all.txt" | head -1 | cut -c1-200)"; else pass "the log of the service does not name $u"; fi
done
# a positive control: the same search finds a name where one is: the audit records of the run name alice
grep -qiw alice "$OUT/action-records.json" && pass "control: the same search finds alice in the audit records" || fail "control: the search does not find alice where she is"

echo
echo "SUMMARY FAILS=${#FAILS[@]}"
[ "${#FAILS[@]}" -eq 0 ]
