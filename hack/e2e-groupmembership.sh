#!/usr/bin/env bash
# GroupMembership end to end on a disposable kind cluster: identity-lifecycle (this tree's charts and a CI-built
# image) creating the KeycloakUserGroupMembership of keycloak-config-kog for each GroupMembership, against a real
# Keycloak and the KOG's full delegation stack (snowplow + authn wired into the rest-dynamic-controller).
#
#   usage: KUBECONFIG=<disposable cluster> EXPECT_CONTEXT=<its context> ARM=fresh|upgrade \
#          IL_IMAGE=identity-lifecycle:e2e KOG_CHART=<keycloak-config-kog .tgz> \
#          [UPGRADE_FROM=<released identity-lifecycle version>] [OASGEN_VERSION=..] hack/e2e-groupmembership.sh
#
# The fixtures (users, groups, the subgroups) are made through the Keycloak admin API with the bootstrap client
# of the in-cluster Keycloak: the KOG's KeycloakGroup has no parent before 0.24.0, and nothing here is a platform
# resource. The admin API is otherwise used to READ the membership (the detector every assertion uses) and, in the
# upgrade arm, to read the realm's admin events. Every membership is written by the KOG; identity-lifecycle writes
# none. Credentials are generated or copied inside the cluster and never printed.
#
# ARM=fresh   every assertion below, with a positive and a negative control each:
#   a. a membership by PATH into /org-a/dev joins that group and does not touch /org-b/dev (same name, other parent)
#   b. status: phase Member, status.groupPath, the KOG object (owner, spec, same namespace and name)
#   c. a bare-name GroupMembership resolves to the one group that has the name: top-level, and a subgroup (the
#      lookup it always had); an ambiguous bare name creates nothing
#   d. deleting a GroupMembership leaves the group (and only that one), and the KOG object goes with it
#   e. the leaver: a UserLifecycle that deactivates the user removes the user's memberships; the control user keeps his
#   f. audit: membership.join / membership.leave records, with the object and the cause
#   g. the namespace allowlist: a GroupMembership in an admitted namespace joins, in another it is refused and says so
#      (Admitted=False NotAdmitted, the refusal verbatim); g2: a ValidatingAdmissionPolicy of this test denies the kind
#      in one namespace: NotAdmitted shows, a control namespace never does, and lifting the policy converges to Member
#   h. immutability: spec.group / spec.username / identityProvider.realm refuse an edit; the same value is accepted
#   i. RBAC: exactly get/list/watch/create/delete on the KOG kind, no update, no patch
# ARM=upgrade the released identity-lifecycle (UPGRADE_FROM) with memberships it wrote itself, then this tree:
#   the membership is sampled once a second from before the upgrade to after it, the realm's admin events are
#   counted, and the new objects are created: no sample reads "not a member", no DELETE reaches Keycloak.
# Output: PASS / FAIL lines and one SUMMARY FAILS=N; exit status 1 on N > 0.
set -uo pipefail

ARM=${ARM:?ARM=fresh|upgrade}
IL_IMAGE=${IL_IMAGE:?IL_IMAGE}
KOG_CHART=${KOG_CHART:?KOG_CHART (a keycloak-config-kog chart .tgz)}
EXPECT_CONTEXT=${EXPECT_CONTEXT:?EXPECT_CONTEXT}
UPGRADE_FROM=${UPGRADE_FROM:-}
OASGENV=${OASGEN_VERSION:-1.15.0} AUTHNV=${AUTHN_VERSION:-0.61.0} SNOWV=${SNOWPLOW_VERSION:-1.12.90} KCCHARTV=${KC_CHART_VERSION:-0.4.2}
OTEL_IMAGE=${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/audit-lines.sh"
ROOT=$(cd "$HERE/.." && pwd)
OUT=$(mkdir -p "${OUT:-./out}" && cd "${OUT:-./out}" && pwd)
W=$(mktemp -d)
export HELM_CONFIG_HOME=$W/helm/config HELM_CACHE_HOME=$W/helm/cache HELM_DATA_HOME=$W/helm/data
[ "$(kubectl config current-context)" = "$EXPECT_CONTEXT" ] || { echo "wrong context: $(kubectl config current-context), want $EXPECT_CONTEXT"; exit 2; }
[ "$ARM" = upgrade ] && [ -z "$UPGRADE_FROM" ] && { echo "ARM=upgrade needs UPGRADE_FROM"; exit 2; }

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
FAILS=0; PASSES=0
pass() { echo "PASS  $*"; PASSES=$((PASSES+1)); }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
fatal() { fail "$*"; echo "SUMMARY FAILS=$FAILS PASSES=$PASSES"; exit 1; }
kc() { kubectl "$@"; }
until_cmd() { # until_cmd TRIES SLEEP CMD...: a poll, success on the first zero exit
  local t=$1 s=$2; shift 2
  for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep "$s"; done
  return 1
}

KC_PUBLIC_URL=https://keycloak.example.com
KC_URL=http://keycloak-service.keycloak-system.svc.cluster.local:8080
AUTHN_URL=http://authn.krateo-system.svc.cluster.local:8082
LOCAL=http://127.0.0.1:18080
NS=krateo-system
REALM=master
KM=keycloakusergroupmemberships.keycloak.ogen.krateo.io
GM=groupmemberships.identity.krateo.io
PF_PID=
SAMPLER_PID=
diagnose() {
  kc get pods -A -o wide > "$OUT/final-pods.txt" 2>&1
  kc -n $NS get restdefinition,$KM,$GM,userlifecycles.identity.krateo.io -o yaml 2>&1 | sed -E 's/(password|secret)[^ ]*: .*/\1: [redacted]/I' > "$OUT/crs.yaml"
  kc -n $NS logs deploy/identity-lifecycle-controller --tail=-1 > "$OUT/il.log" 2>&1
  for d in $(kc -n $NS get deploy -o name 2>/dev/null | grep -E -- '-usergroupmembership-controller$'); do
    kc -n $NS logs "$d" --tail=-1 > "$OUT/log-$(basename "$d").txt" 2>&1
  done
  kc -n $NS logs deploy/oasgen-provider --tail=300 > "$OUT/oasgen.log" 2>&1
  kc -n $NS logs deploy/snowplow --tail=300 > "$OUT/snowplow.log" 2>&1
  kc get events -A --sort-by=.lastTimestamp 2>&1 | tail -100 > "$OUT/events.txt"
  kc -n otel-sink exec deploy/otel -c reader -- cat /data/logs.json > "$OUT/otel-logs.json" 2>/dev/null
}
cleanup() {
  rc=$?
  echo "== cleanup rc=$rc $(now)"
  [ -n "$SAMPLER_PID" ] && kill "$SAMPLER_PID" 2>/dev/null
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null
  diagnose
  df -h / | tail -1
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# ---------------------------------------------------------------------------------------------------------------
step "stack: ESO, Postgres, Keycloak $KCCHARTV, authn $AUTHNV, snowplow $SNOWV, oasgen-provider $OASGENV, the KOG chart"
echo "start $(now) load: $(uptime); helm $(helm version --short)"
mkdir -p $W/pull && cd $W/pull
: > $OUT/versions.txt
pull() { helm pull "$1" --version "$2" > $W/pull.log 2>&1 || { fail "pull $1"; cat $W/pull.log; exit 1; }; echo "$1 $2 $(grep -i '^Digest' $W/pull.log)" | tee -a $OUT/versions.txt; }
P=oci://ghcr.io/krateo-platformops/charts
pull $P/oasgen-provider-crds $OASGENV; pull $P/oasgen-provider $OASGENV
pull $P/authn-crds $AUTHNV; pull $P/authn $AUTHNV
pull $P/snowplow-crds $SNOWV; pull $P/snowplow $SNOWV
pull oci://ghcr.io/krateo-blueprints/charts/keycloak-operator $KCCHARTV
pull oci://ghcr.io/krateo-blueprints/charts/keycloak $KCCHARTV
pull oci://ghcr.io/external-secrets/charts/external-secrets 2.15.0
cp "$KOG_CHART" $W/pull/kog.tgz && echo "keycloak-config-kog $(basename "$KOG_CHART") $(sha256sum "$KOG_CHART" 2>/dev/null | cut -c1-16)" | tee -a $OUT/versions.txt

kc create ns krateo-system >/dev/null; kc create ns keycloak-system >/dev/null
helm install external-secrets ./external-secrets-2.15.0.tgz -n external-secrets --create-namespace --set installCRDs=true --wait --timeout 8m > $W/eso.log 2>&1 \
  && pass "external-secrets 2.15.0" || { fail "ESO"; tail -20 $W/eso.log; exit 1; }

# credentials are generated and piped straight into Secrets: never echoed, never held by this shell
openssl rand -hex 16 | tr -d '\n' | kc -n keycloak-system create secret generic keycloak-db --from-literal=username=keycloak --from-file=password=/dev/stdin >/dev/null
kc -n keycloak-system apply -f - >/dev/null <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: keycloak-postgres
spec:
  selector:
    matchLabels:
      app: keycloak-postgres
  template:
    metadata:
      labels:
        app: keycloak-postgres
    spec:
      containers:
        - name: postgres
          image: postgres:17-alpine
          env:
            - name: POSTGRES_USER
              value: keycloak
            - name: POSTGRES_DB
              value: keycloak
            - name: POSTGRES_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: keycloak-db
                  key: password
            - name: PGDATA
              value: /var/lib/postgresql/data/pgdata
          ports:
            - containerPort: 5432
          volumeMounts:
            - name: data
              mountPath: /var/lib/postgresql/data
      volumes:
        - name: data
          emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: keycloak-postgres
spec:
  selector:
    app: keycloak-postgres
  ports:
    - port: 5432
YAML
kc -n keycloak-system rollout status deploy/keycloak-postgres --timeout=300s >/dev/null && pass "postgres" || { fail "postgres"; exit 1; }
helm install keycloak-operator ./keycloak-operator-$KCCHARTV.tgz -n keycloak-system --set watchNamespaces=keycloak-system --set startupProbe.failureThreshold=60 > $W/kcop.log 2>&1 \
  && pass "keycloak-operator chart" || { fail "kc operator"; tail $W/kcop.log; exit 1; }
kc -n keycloak-system rollout status deploy/keycloak-operator --timeout=600s >/dev/null && pass "keycloak operator Ready" || { fail "operator not Ready"; kc -n keycloak-system get pods; exit 1; }
helm install keycloak ./keycloak-$KCCHARTV.tgz -n keycloak-system \
  --set keycloak.hostname=$KC_PUBLIC_URL --set keycloak.ingress.enabled=false \
  --set db.provider=external --set db.host=keycloak-postgres --set db.secret.create=false --set db.secret.name=keycloak-db > $W/kc.log 2>&1 \
  && pass "keycloak chart $KCCHARTV" || { fail "keycloak chart"; tail -20 $W/kc.log; exit 1; }
until_cmd 48 5 kc -n keycloak-system wait --for=condition=Ready keycloak/keycloak --timeout=5s && pass "Keycloak CR Ready" || { fail "Keycloak not Ready"; kc -n keycloak-system get pods,keycloak; exit 1; }
kc -n keycloak-system get pods -o json | jq -r '.items[]|.metadata.name as $n|.status.containerStatuses[]?|[$n,.image,.imageID]|@tsv' | tee -a $OUT/versions.txt

openssl genrsa 2048 2>/dev/null | kc -n krateo-system create secret generic authn-jwt-signing-key --from-file=private.pem=/dev/stdin >/dev/null
helm install authn-crds ./authn-crds-$AUTHNV.tgz -n krateo-system --wait > $W/a1.log 2>&1 && pass "authn-crds" || { fail "authn-crds"; tail $W/a1.log; exit 1; }
helm install authn ./authn-$AUTHNV.tgz -n krateo-system > $W/a2.log 2>&1 && pass "authn chart" || { fail "authn chart"; tail $W/a2.log; exit 1; }
kc -n krateo-system patch deploy authn --type json -p '[{"op":"add","path":"/spec/template/spec/containers/0/livenessProbe/initialDelaySeconds","value":90}]' >/dev/null 2>&1 || echo "(authn liveness patch n/a)"
kc -n krateo-system rollout status deploy/authn --timeout=600s >/dev/null && pass "authn Ready" || { fail "authn not Ready"; kc -n krateo-system get pods; kc -n krateo-system logs deploy/authn --tail=40; exit 1; }
helm install snowplow-crds ./snowplow-crds-$SNOWV.tgz -n krateo-system --wait > $W/s1.log 2>&1 && pass "snowplow-crds" || { fail "snowplow-crds"; tail $W/s1.log; exit 1; }
helm install snowplow ./snowplow-$SNOWV.tgz -n krateo-system --set service.type=ClusterIP \
  --set resources.limits.cpu=2 --set resources.limits.memory=2Gi --set resources.requests.cpu=1 --set resources.requests.memory=512Mi > $W/s2.log 2>&1 \
  && pass "snowplow chart" || { fail "snowplow chart"; tail $W/s2.log; exit 1; }
kc -n krateo-system rollout status deploy/snowplow --timeout=900s >/dev/null && pass "snowplow Ready" || { fail "snowplow not Ready"; kc -n krateo-system get pods; kc -n krateo-system logs deploy/snowplow --tail=40; exit 1; }
cat > $W/oasgen-values.yaml <<YAML
rdc:
  env:
    URL_SNOWPLOW: http://snowplow.krateo-system.svc.cluster.local:8081
    URL_AUTHN: $AUTHN_URL
  volumes:
    - name: authn-token
      projected:
        sources:
          - serviceAccountToken:
              audience: authn
              expirationSeconds: 3600
              path: token
  volumeMounts:
    - name: authn-token
      mountPath: /var/run/secrets/krateo.io/serviceaccount
      readOnly: true
YAML
helm install oasgen-provider-crds ./oasgen-provider-crds-$OASGENV.tgz -n krateo-system --wait > $W/o1.log 2>&1 && pass "oasgen-provider-crds" || { fail "oasgen crds"; tail $W/o1.log; exit 1; }
helm install oasgen-provider ./oasgen-provider-$OASGENV.tgz -n krateo-system -f $W/oasgen-values.yaml --wait --timeout 10m > $W/o2.log 2>&1 && pass "oasgen-provider" || { fail "oasgen"; tail $W/o2.log; exit 1; }

# The KOG: only the membership kind. admission.allowedNamespaces admits il-members; il-denied is left out on purpose.
kc create ns il-members >/dev/null; kc create ns il-denied >/dev/null; kc create ns il-vap >/dev/null
only_kinds() { helm show values "$1" | python3 -c "
import sys, yaml
v = yaml.safe_load(sys.stdin)
print(' '.join('--set restDefinitions.%s.enabled=false' % k for k in v['restDefinitions'] if k != 'usergroupmembership'))"; }
helm install keycloak-config-kog ./kog.tgz -n $NS $(only_kinds ./kog.tgz) \
  --set keycloak.baseUrl=$KC_URL --set auth.bootstrap.enabled=true --set auth.bootstrap.namespace=keycloak-system \
  --set 'admission.allowedNamespaces={il-members,il-vap}' > $W/k1.log 2>&1 \
  && pass "keycloak-config-kog installed (kind KeycloakUserGroupMembership only; admission.allowedNamespaces=[il-members,il-vap]; il-vap is refused by a policy of this test only, below)" || { fail "KOG chart"; tail -20 $W/k1.log; exit 1; }
until_cmd 24 5 kc -n $NS get secret keycloak-admin-token && pass "admin token Secret exists (ESO)" || { fail "ESO did not mint keycloak-admin-token"; kc -n $NS get externalsecret,secretstore; exit 1; }
until_cmd 36 5 kc -n $NS wait --for=condition=Ready restdefinition --all --timeout=5s && pass "every RestDefinition Ready" || { fail "RDs not Ready"; kc -n $NS get restdefinitions; exit 1; }
until_cmd 12 5 kc get crd $KM && pass "the KeycloakUserGroupMembership CRD is served" || { fail "CRD missing"; kc get crd | grep -i keycloak; exit 1; }
kc apply -f - >/dev/null <<YAML
apiVersion: keycloak.ogen.krateo.io/v1alpha1
kind: KeycloakUserGroupMembershipConfiguration
metadata:
  name: keycloak-admin
  namespace: $NS
spec:
  authentication:
    bearer:
      tokenRef:
        name: keycloak-admin-token
        namespace: $NS
        key: token
YAML
until_cmd 24 5 kc -n $NS wait --for=condition=Ready pods --all --timeout=5s || kc -n $NS get pods

# ---------------------------------------------------------------------------------------------------------------
step "Keycloak admin API (read, and the fixtures), the OTLP sink, the idp Secret"
kc -n keycloak-system port-forward svc/keycloak-service 18080:8080 > $W/pf.log 2>&1 & PF_PID=$!
until_cmd 24 5 curl -fsS "$LOCAL/realms/master/.well-known/openid-configuration" && pass "port-forward serves Keycloak" || { fail "port-forward"; cat $W/pf.log; exit 1; }
admin_token() {
  local id sec
  id=$(kc -n keycloak-system get secret keycloak-bootstrap-service -o jsonpath='{.data.client-id}' | base64 -d)
  sec=$(kc -n keycloak-system get secret keycloak-bootstrap-service -o jsonpath='{.data.client-secret}' | base64 -d)
  curl -fsS "$LOCAL/realms/master/protocol/openid-connect/token" -d grant_type=client_credentials \
    --data-urlencode "client_id=$id" --data-urlencode "client_secret=$sec" | jq -r .access_token
}
[ -n "$(admin_token)" ] && pass "admin token minted from the bootstrap service account" || { fail "no admin token"; exit 1; }
api() { # api METHOD PATH [curl args]
  local m=$1 p=$2; shift 2
  curl -sS -X "$m" -H "Authorization: Bearer $(admin_token)" -H 'Content-Type: application/json' "$LOCAL/admin/realms/$REALM$p" "$@"
}
uid_of() { api GET "/users?username=$1&exact=true" | jq -r '.[0].id // empty'; }
user_enabled() { api GET "/users?username=$1&exact=true" | jq -r '.[0].enabled'; }
held() { api GET "/users/$(uid_of "$1")/groups" | jq -c '[.[].path] | sort'; } # a user's groups as sorted paths
in_group() { held "$1" | jq -e --arg p "$2" 'index($p) != null' >/dev/null; }
gid_by_path() { api GET "/group-by-path/$(echo "$1" | sed 's|^/||')" | jq -r '.id // empty'; }
mk_user() { api POST /users -d "{\"username\":\"$1\",\"enabled\":true}" -o /dev/null -w '%{http_code}'; }
mk_group() { # mk_group NAME [PARENT_PATH]
  if [ -z "${2:-}" ]; then api POST /groups -d "{\"name\":\"$1\"}" -o /dev/null -w '%{http_code}'
  else api POST "/groups/$(gid_by_path "$2")/children" -d "{\"name\":\"$1\"}" -o /dev/null -w '%{http_code}'; fi
}
# Admin events: the detector for "no DELETE reached Keycloak". operation DELETE|CREATE on a user's membership, since ms epoch.
api PUT "" -d "$(api GET "" | jq -c '. + {adminEventsEnabled: true, adminEventsDetailsEnabled: false}')" -o /dev/null -w ''
membership_events() { # membership_events OPERATION SINCE_MS USERNAME...  (count of admin events on those users' memberships)
  local op=$1 since=$2; shift 2
  local ids; ids=$(for u in "$@"; do uid_of "$u"; done | jq -R . | jq -s -c .)
  api GET "/admin-events?resourceTypes=GROUP_MEMBERSHIP&operationTypes=$op&max=2000" \
    | jq --argjson ids "$ids" --argjson since "$since" '[.[] | select(.time >= $since) | select(.resourcePath as $p | any($ids[]; . as $i | $p | startswith("users/" + $i + "/")))] | length'
}
now_ms() { echo $(( $(date +%s) * 1000 )); }

# fixtures: users, groups; /org-a/dev and /org-b/dev share the name "dev"
for u in il-alice il-bob il-carol il-dave il-erin il-frank il-leaver il-stays il-denied-user il-vap-user il-ctl-user; do [ "$(mk_user $u)" = 201 ] || fatal "cannot create user $u"; done
for g in org-a org-b il-flat tenants dup1 dup2; do [ "$(mk_group $g)" = 201 ] || fatal "cannot create group /$g"; done
for g in "dev /org-a" "dev /org-b" "il-sub /tenants" "dup /dup1" "dup /dup2"; do set -- $g; [ "$(mk_group "$1" "$2")" = 201 ] || fatal "cannot create group $2/$1"; done
[ -n "$(gid_by_path /org-a/dev)" ] && [ -n "$(gid_by_path /org-b/dev)" ] && [ "$(gid_by_path /org-a/dev)" != "$(gid_by_path /org-b/dev)" ] \
  && pass "fixtures: /org-a/dev and /org-b/dev are two groups of the same name" || fatal "the two dev groups are not two groups"
# Diagnostic (informational): how this Keycloak answers group-by-path for a nested path, the way the KOG's RESTActions build it
# (the segments joined by "/", and with the slash percent-encoded), so a failure of a nested path can be told from a Keycloak answer.
for q in "org-a/dev" "org-a%2Fdev" "org-a/no-such"; do
  echo "INFO  KC group-by-path/$q -> HTTP $(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(admin_token)" "$LOCAL/admin/realms/$REALM/group-by-path/$q")"
done
[ -z "$(gid_by_path /org-a/no-such)" ] && pass "negative control: a path that was never created is not found by the same read" || fail "the group read finds a path that does not exist"
[ "$(held il-alice)" = '[]' ] && pass "precondition: il-alice holds no group" || fail "il-alice holds groups before the test: $(held il-alice)"

# the identity-provider client IL is configured with (the realm admin's bootstrap client; the Secret never printed)
kc -n keycloak-system get secret keycloak-bootstrap-service -o json \
  | jq '{apiVersion:"v1",kind:"Secret",metadata:{name:"identity-lifecycle-idp",namespace:"krateo-system"},data:{clientSecret:.data["client-secret"],clientID:.data["client-id"]}}' \
  | kc apply -f - >/dev/null && pass "Secret identity-lifecycle-idp (copied inside the cluster)" || fatal "idp Secret"
IDP_CLIENT_ID=$(kc -n krateo-system get secret identity-lifecycle-idp -o jsonpath='{.data.clientID}' | base64 -d)

kc create ns otel-sink >/dev/null
kc -n otel-sink apply -f - >/dev/null <<EOF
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
          ports:
            - containerPort: 4318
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
EOF
kc -n otel-sink rollout status deploy/otel --timeout=300s >/dev/null && pass "OTLP collector up" || { fail "OTLP collector"; kc -n otel-sink describe pods | tail -20; exit 1; }
audit_records() { # every audit record received, as {a: attributes, body}
  kc -n otel-sink exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}), body: (.body.stringValue // "")}]'
}
await_record() { # await_record ACTION USERNAME: wait for the first audit record of the action for the user
  # A record is exported by the controller's log batch processor (1s) and written by the collector's file exporter (flush 1s),
  # so it can trail the event it records by about two seconds: a read right after the event must wait, not sample once.
  until_cmd 24 5 eval 'test "$(records_for '"$1 $2"')" -ge 1'
}
records_for() { # records_for ACTION USERNAME -> count
  audit_records | jq --arg a "$1" --arg u "$2" '[.[] | select(.a["krateo.action"] == $a and .a["krateo.audit.affected_user.name"] == $u)] | length'
}

# ---------------------------------------------------------------------------------------------------------------
# identity-lifecycle
helm_values_common() { cat <<YAML
controller:
  pollInterval: 15s
identityProvider:
  secretRefs:
    - namespace: krateo-system
      name: identity-lifecycle-idp
YAML
}
render_tree_chart() {
  for c in identity-lifecycle-crds identity-lifecycle; do
    rm -rf "$W/$c"; cp -R "$ROOT/helm/$c" "$W/$c"
    sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
  done
}
tree_values() { # the values of this tree: image, KOG wiring, OTLP
  { helm_values_common; cat <<YAML
image:
  repository: "${IL_IMAGE%%:*}"
  tag: "${IL_IMAGE#*:}"
  pullPolicy: IfNotPresent
groupMemberships:
  kog:
    configurationRef:
      name: keycloak-admin
      namespace: $NS
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.otel-sink.svc:4318
YAML
  }
}
gm_yaml() { # gm_yaml NAME NAMESPACE USERNAME GROUP [REALM]  (the identityProvider block is what a pre-path release required)
  cat <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: $1
  namespace: $2
  labels:
    identity.krateo.io/user: $3
spec:
  username: $3
  group: "$4"
  identityProvider:
    realm: ${5:-$REALM}
    baseURL: $KC_URL
    clientID: $IDP_CLIENT_ID
    clientSecretRef:
      name: identity-lifecycle-idp
      namespace: krateo-system
      key: clientSecret
YAML
}
gm_path_yaml() { # a path-valued GroupMembership: the realm only
  cat <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: $1
  namespace: $2
  labels:
    identity.krateo.io/user: $3
spec:
  username: $3
  group: "$4"
  identityProvider:
    realm: ${5:-$REALM}
YAML
}
gm_field() { kc -n "${3:-$NS}" get $GM "$1" -o jsonpath="{$2}" 2>/dev/null; }
gm_phase() { gm_field "$1" .status.phase "${2:-$NS}"; }
gm_gone() { [ -z "$(kc -n "${2:-$NS}" get $GM "$1" -o name 2>/dev/null)" ]; }
kog_gone() { [ -z "$(kc -n "${2:-$NS}" get $KM "$1" -o name 2>/dev/null)" ]; }
phase_is() { [ "$(gm_phase "$1" "${3:-$NS}")" = "$2" ]; }
il_ready() { [ "$(kc -n $NS get deploy identity-lifecycle-controller -o jsonpath='{.status.readyReplicas}' 2>/dev/null)" = 1 ]; }

if [ "$ARM" = upgrade ]; then
  # -------------------------------------------------------------------------------------------------------------
  step "U1. the released identity-lifecycle $UPGRADE_FROM (charts from the registry), memberships written by it"
  helm install il-crds oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds --version "$UPGRADE_FROM" -n $NS --wait > $W/ucrds.log 2>&1 \
    && pass "identity-lifecycle-crds $UPGRADE_FROM" || fatal "released CRDs chart: $(tail -3 $W/ucrds.log)"
  helm_values_common > $W/old-values.yaml
  helm install il oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$UPGRADE_FROM" -n $NS -f $W/old-values.yaml --wait --timeout 5m > $W/uil.log 2>&1 \
    && pass "identity-lifecycle $UPGRADE_FROM (it writes memberships itself)" || fatal "released app chart: $(tail -3 $W/uil.log)"
  expect "$(kc -n $NS get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "ghcr.io/krateo-platformops/identity-lifecycle:$UPGRADE_FROM" "control: the released image runs"
  # the three kinds of object a release before paths could hold: a top-level bare name, a bare name of a subgroup, and a second member
  gm_yaml up-flat $NS il-alice il-flat | kc apply -f - >/dev/null
  gm_yaml up-sub $NS il-bob il-sub | kc apply -f - >/dev/null
  gm_yaml up-flat2 $NS il-carol il-flat | kc apply -f - >/dev/null
  for g in up-flat up-sub up-flat2; do until_cmd 48 5 phase_is $g Member && pass "$g is Member on $UPGRADE_FROM" || fatal "$g is not Member on $UPGRADE_FROM: $(gm_phase $g)"; done
  in_group il-alice /il-flat && in_group il-bob /tenants/il-sub && in_group il-carol /il-flat && pass "precondition: the three users are in their groups (read from Keycloak)" || fatal "precondition: memberships missing: $(held il-alice) $(held il-bob) $(held il-carol)"
  expect "$(kc get $KM -A -o name 2>/dev/null | wc -l | tr -d ' ')" 0 "control: no KOG membership object exists before the upgrade"
  in_group il-dave /il-flat && fail "negative control: il-dave is in /il-flat" || pass "negative control: il-dave (no GroupMembership) is not in /il-flat"

  step "U2. sample the membership once a second, and count the realm's DELETE events, across the upgrade"
  cat > $W/sampler.sh <<'SAMPLER'
#!/usr/bin/env bash
# lines: <epoch> <user> <group path> <in group 1|0> <GroupMembership phase>
set -u
LOCAL=$1; NSX=$2; OUTF=$3; KUBECONFIG_=$4
tok=""; tokat=0
gettok() {
  local id sec
  id=$(kubectl -n keycloak-system get secret keycloak-bootstrap-service -o jsonpath='{.data.client-id}' | base64 -d)
  sec=$(kubectl -n keycloak-system get secret keycloak-bootstrap-service -o jsonpath='{.data.client-secret}' | base64 -d)
  tok=$(curl -fsS "$LOCAL/realms/master/protocol/openid-connect/token" -d grant_type=client_credentials --data-urlencode "client_id=$id" --data-urlencode "client_secret=$sec" | jq -r .access_token); tokat=$(date +%s)
}
while :; do
  [ $(( $(date +%s) - tokat )) -ge 40 ] && gettok
  for t in "il-alice il-flat up-flat" "il-bob il-sub up-sub" "il-carol il-flat up-flat2"; do
    set -- $t
    uid=$(curl -fsS -H "Authorization: Bearer $tok" "$LOCAL/admin/realms/master/users?username=$1&exact=true" | jq -r '.[0].id // empty')
    inn=$(curl -fsS -H "Authorization: Bearer $tok" "$LOCAL/admin/realms/master/users/$uid/groups" 2>/dev/null | jq --arg n "$2" '[.[] | select(.name == $n)] | length')
    ph=$(kubectl -n "$NSX" get groupmemberships.identity.krateo.io "$3" -o jsonpath='{.status.phase}' 2>/dev/null)
    echo "$(date +%s) $1 $2 ${inn:-err} ${ph:-none}" >> "$OUTF"
  done
  sleep 1
done
SAMPLER
  chmod +x $W/sampler.sh; : > $OUT/samples.txt
  T_EVENTS=$(now_ms)
  PRE_DEL=$(membership_events DELETE 0 il-alice il-bob il-carol); PRE_PUT=$(membership_events CREATE 0 il-alice il-bob il-carol)
  echo "admin events before the upgrade (all time): DELETE=$PRE_DEL CREATE=$PRE_PUT"
  $W/sampler.sh $LOCAL $NS $OUT/samples.txt x > $W/sampler.log 2>&1 & SAMPLER_PID=$!
  until_cmd 30 2 eval 'test "$(wc -l < $OUT/samples.txt)" -ge 9' && pass "the sampler runs ($(wc -l < $OUT/samples.txt) samples before the upgrade)" || fail "the sampler produced no samples: $(cat $W/sampler.log)"

  step "U3. helm upgrade: the CRDs chart first, then the app chart, to this tree (the full values file, never --reuse-values)"
  render_tree_chart
  T_UP=$(date +%s)
  helm upgrade il-crds "$W/identity-lifecycle-crds" -n $NS --wait --timeout 5m > $W/up1.log 2>&1 && pass "helm upgrade il-crds ($UPGRADE_FROM -> this tree)" || fatal "CRDs upgrade: $(tail -3 $W/up1.log)"
  # No silent stop on upgrade: the same upgrade without the configurationRef is REFUSED at render, naming the key,
  # and the running release (joins and leavers) is untouched.
  tree_values | yq 'del(.groupMemberships)' > $W/values-noref.yaml
  REV_BEFORE=$(helm -n $NS history il -o json | jq 'length')
  if helm upgrade il "$W/identity-lifecycle" -n $NS -f $W/values-noref.yaml --timeout 2m > $W/up-noref.log 2>&1; then
    fail "an upgrade without groupMemberships.kog.configurationRef was accepted"
  else
    grep -qF 'groupMemberships.kog.configurationRef.name is required' $W/up-noref.log && pass "an upgrade without groupMemberships.kog.configurationRef is refused, naming the key" || fail "refused, but not for the key: $(tail -3 $W/up-noref.log)"
  fi
  expect "$(helm -n $NS history il -o json | jq 'length')" "$REV_BEFORE" "the refused upgrade created no release revision"
  tree_values > $W/values.yaml
  helm upgrade il "$W/identity-lifecycle" -n $NS -f $W/values.yaml --wait --timeout 5m > $W/up2.log 2>&1 && pass "helm upgrade il ($UPGRADE_FROM -> this tree)" || fatal "app upgrade: $(tail -3 $W/up2.log)"
  expect "$(kc -n $NS get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "$IL_IMAGE" "the image of this tree runs"
  for g in up-flat up-sub up-flat2; do
    until_cmd 72 5 kc -n $NS get $KM $g && pass "the KOG object $g was created for the existing membership" || fail "no KOG object $g after the upgrade"
  done
  # the KOG reports (its first reconcile is the idempotent join) and IL reads it
  for g in up-flat up-sub up-flat2; do
    until_cmd 72 5 eval "test \"\$(kc -n $NS get $KM $g -o jsonpath='{.status.member}' 2>/dev/null)\" = true" && pass "the KOG reports status.member=true for $g" || fail "the KOG never reported member=true for $g: $(kc -n $NS get $KM $g -o jsonpath='{.status}' 2>/dev/null)"
  done
  sleep 20 # a few more samples after the KOG's first observation
  kill "$SAMPLER_PID" 2>/dev/null; SAMPLER_PID=

  step "U4. the samples, and the events"
  N=$(wc -l < $OUT/samples.txt | tr -d ' '); BAD=$(awk '$4 != 1' $OUT/samples.txt | wc -l | tr -d ' '); BADPH=$(awk '$5 != "Member"' $OUT/samples.txt | wc -l | tr -d ' ')
  echo "samples: $N (first $(head -1 $OUT/samples.txt | cut -d' ' -f1), last $(tail -1 $OUT/samples.txt | cut -d' ' -f1), upgrade started at $T_UP); per user:"
  for u in il-alice il-bob il-carol; do echo "  $u: $(awk -v u=$u '$2==u' $OUT/samples.txt | wc -l) samples, in group: $(awk -v u=$u '$2==u && $4==1' $OUT/samples.txt | wc -l), GroupMembership phase Member: $(awk -v u=$u '$2==u && $5=="Member"' $OUT/samples.txt | wc -l)"; done
  AFTER=$(awk -v t=$T_UP '$1 >= t' $OUT/samples.txt | wc -l | tr -d ' ')
  [ "$N" -ge 60 ] && [ "$AFTER" -ge 30 ] && pass "enough samples: $N in all, $AFTER from the start of the upgrade" || fail "too few samples: $N in all, $AFTER during and after the upgrade"
  expect "$BAD" 0 "membership continuously true: no sample reads a user outside the group (of $N)"
  expect "$BADPH" 0 "the GroupMembership stays Member in every sample (of $N)"
  awk '$4 != 1' $OUT/samples.txt | head -3
  # negative control for the sampler: a user who is in no group reads 0 through the same read
  [ "$(api GET "/users/$(uid_of il-dave)/groups" | jq '[.[] | select(.name == "il-flat")] | length')" = 0 ] && pass "negative control: the sampler's read answers 0 for a user who is not in the group" || fail "the sampler's read answers non-zero for il-dave"
  POST_DEL=$(membership_events DELETE 0 il-alice il-bob il-carol); POST_PUT=$(membership_events CREATE 0 il-alice il-bob il-carol)
  echo "admin events on these users' memberships (all time): DELETE=$POST_DEL (before the upgrade $PRE_DEL) CREATE=$POST_PUT (before $PRE_PUT; an extra PUT is the KOG's idempotent join)"
  expect "$POST_DEL" "$PRE_DEL" "no DELETE of these memberships reached Keycloak across the upgrade"
  expect "$(membership_events DELETE $T_EVENTS il-alice il-bob il-carol)" 0 "(same, by time) no DELETE event since the sampler started"
  # positive control for the detector: a real DELETE does show
  CT=$(now_ms); api DELETE "/users/$(uid_of il-carol)/groups/$(gid_by_path /il-flat)" -o /dev/null
  [ "$(membership_events DELETE $CT il-carol)" -ge 1 ] && pass "positive control: the event detector counts a DELETE made by hand" || fail "the event detector did not see a DELETE made by hand"
  api PUT "/users/$(uid_of il-carol)/groups/$(gid_by_path /il-flat)" -o /dev/null # put il-carol back
  # the records: the hand-over is not a join
  expect "$(records_for membership.join il-alice)" 0 "audit: no membership.join record for an upgraded membership (it was a member already)"
  expect "$(records_for membership.leave il-alice)" 0 "audit: no membership.leave record at the upgrade"

  step "U5. after the upgrade: a new path membership joins, a deleted one leaves, through the KOG"
  gm_path_yaml up-new $NS il-dave /org-a/dev | kc apply -f - >/dev/null
  until_cmd 72 5 phase_is up-new Member && pass "a new path GroupMembership is Member" || fail "up-new: $(gm_phase up-new)"
  in_group il-dave /org-a/dev && ! in_group il-dave /org-b/dev && pass "il-dave is in /org-a/dev and not in /org-b/dev" || fail "il-dave holds $(held il-dave)"
  await_record membership.join il-dave
  expect "$(records_for membership.join il-dave)" 1 "audit: one membership.join record for the new membership (positive control for the zero above)"
  expect "$(audit_records | jq -r '[.[] | select(.a["krateo.action"] == "membership.join" and .a["krateo.audit.affected_user.name"] == "il-dave")][0].a["krateo.audit.membership.group"]')" /org-a/dev "audit: the membership.join record names the group by its full path"
  kc -n $NS delete $GM up-flat --wait=false >/dev/null
  until_cmd 72 5 gm_gone up-flat && pass "deleting the upgraded GroupMembership up-flat completes" || fail "up-flat not released"
  in_group il-alice /il-flat && fail "il-alice is still in /il-flat after her GroupMembership was deleted" || pass "the upgraded membership left the group (il-alice is out of /il-flat)"
  in_group il-bob /tenants/il-sub && in_group il-carol /il-flat && pass "positive control: the other upgraded memberships are untouched" || fail "another upgraded membership was touched"
  kog_gone up-flat && pass "the KOG object went with it" || fail "the KOG object up-flat remains"
  await_record membership.leave il-alice
  expect "$(records_for membership.leave il-alice)" 1 "audit: one membership.leave record for il-alice"
  expect "$(audit_records | jq -r '[.[] | select(.a["krateo.action"] == "membership.leave" and .a["krateo.audit.affected_user.name"] == "il-alice")][0].a["krateo.audit.membership.group"]')" /il-flat "audit: the membership.leave record names the group by its full path"
  echo "SUMMARY FAILS=$FAILS PASSES=$PASSES"
  [ "$FAILS" = 0 ]; exit $?
fi

# =================================================================================================================
step "F0. identity-lifecycle from this tree"
render_tree_chart
helm install il-crds "$W/identity-lifecycle-crds" -n $NS --wait > $W/crds.log 2>&1 && pass "identity-lifecycle-crds (this tree)" || fatal "CRDs chart: $(tail -3 $W/crds.log)"
tree_values > $W/values.yaml
helm install il "$W/identity-lifecycle" -n $NS -f $W/values.yaml --wait --timeout 5m > $W/il.log 2>&1 && pass "identity-lifecycle (this tree, image $IL_IMAGE)" || fatal "app chart: $(tail -5 $W/il.log)"
until_cmd 24 5 il_ready && pass "identity-lifecycle is Ready" || fatal "identity-lifecycle not Ready"
sleep 5
kc -n $NS logs deploy/identity-lifecycle-controller 2>&1 | grep -q "GroupMembership controller starting" && pass "the GroupMembership controller started (the KOG kind is served)" || fail "the GroupMembership controller did not start: $(kc -n $NS logs deploy/identity-lifecycle-controller 2>&1 | grep -i groupmembership | tail -3)"

step "a/b. a membership by PATH into /org-a/dev joins that group only; the status follows the KOG"
gm_path_yaml il-alice-dev $NS il-alice /org-a/dev | kc apply -f - >/dev/null
gm_path_yaml il-bob-dev $NS il-bob /org-b/dev | kc apply -f - >/dev/null
joined() { in_group il-alice /org-a/dev; }
until_cmd 72 5 joined && pass "JOIN: il-alice is in /org-a/dev: $(held il-alice)" || fail "JOIN: il-alice is not in /org-a/dev within 6 min: $(held il-alice)"
in_group il-alice /org-b/dev && fail "JOIN (negative control): il-alice is in /org-b/dev, which only il-bob's membership names" || pass "JOIN (negative control): il-alice is NOT in /org-b/dev (same name, other parent)"
in_group il-alice /org-a && fail "JOIN (negative control): il-alice is in the parent /org-a" || pass "JOIN (negative control): il-alice is not in the parent /org-a"
[ "$(held il-alice)" = '["/org-a/dev"]' ] && pass "il-alice holds exactly [/org-a/dev]" || fail "il-alice holds $(held il-alice)"
until_cmd 72 5 in_group il-bob /org-b/dev && pass "il-bob is in /org-b/dev: $(held il-bob)" || fail "il-bob is not in /org-b/dev: $(held il-bob)"
in_group il-bob /org-a/dev && fail "il-bob is in /org-a/dev" || pass "(negative control) il-bob is not in /org-a/dev: il-alice's membership did not touch /org-b/dev, il-bob's did not touch /org-a/dev"
until_cmd 72 5 phase_is il-alice-dev Member && pass "GroupMembership il-alice-dev: phase Member" || fail "il-alice-dev phase $(gm_phase il-alice-dev)"
expect "$(gm_field il-alice-dev .status.groupPath)" /org-a/dev "status.groupPath is the path"
expect "$(gm_field il-alice-dev .status.member)" true "status.member is true"
expect "$(gm_field il-alice-dev '.status.conditions[?(@.type=="Ready")].status')" True "Ready is True"
expect "$(gm_field il-alice-dev .status.userId)" "$(uid_of il-alice)" "status.userId is il-alice's Keycloak id"
expect "$(gm_field il-alice-dev .status.groupId)" "$(gid_by_path /org-a/dev)" "status.groupId is /org-a/dev's id"
[ "$(gm_field il-alice-dev .status.groupId)" != "$(gid_by_path /org-b/dev)" ] && pass "(negative control) status.groupId is not /org-b/dev's id" || fail "status.groupId is /org-b/dev's"
GMUID=$(gm_field il-alice-dev .metadata.uid)
KOGJ=$(kc -n $NS get $KM il-alice-dev -o json 2>/dev/null)
expect "$(echo "$KOGJ" | jq -r '.spec.group + " " + .spec.username + " " + .spec.realm')" "/org-a/dev il-alice $REALM" "the KOG object exists: same name and namespace, spec group/username/realm"
expect "$(echo "$KOGJ" | jq -r '.metadata.ownerReferences[0] | .kind + " " + .uid + " " + (.controller|tostring)')" "GroupMembership $GMUID true" "the KOG object is controller-owned by the GroupMembership"
expect "$(echo "$KOGJ" | jq -r '.spec.configurationRef | .name + "/" + .namespace')" "keycloak-admin/$NS" "the KOG object names the configuration of the chart value"
expect "$(echo "$KOGJ" | jq -r '.metadata.annotations["krateo.io/deletion-policy"] // "none"')" none "no deletion-policy annotation (it would orphan the membership)"
expect "$(kc -n $NS get $KM il-alice-dev -o jsonpath='{.status.member}')" true "the KOG's own status.member is true"
expect "$(kc get crd $KM -o jsonpath='{.spec.versions[0].name}')" v1 "the KOG kind is served as v1"
# no IL secret read is needed for a path: the realm is all IL used
expect "$(gm_field il-alice-dev .spec.identityProvider.baseURL)" "" "the path-valued GroupMembership carries no baseURL (identityProvider is deprecated except for the realm)"

step "c. bare names: a top-level group, a subgroup (the lookup it always had), an ambiguous name"
gm_yaml il-carol-flat $NS il-carol il-flat | kc apply -f - >/dev/null
gm_yaml il-erin-sub $NS il-erin il-sub | kc apply -f - >/dev/null
gm_yaml il-frank-dup $NS il-frank dup | kc apply -f - >/dev/null
until_cmd 72 5 in_group il-carol /il-flat && pass "bare name il-flat: il-carol is in /il-flat: $(held il-carol)" || fail "bare il-flat: $(held il-carol)"
until_cmd 72 5 in_group il-erin /tenants/il-sub && pass "bare name il-sub (a subgroup of /tenants): il-erin is in /tenants/il-sub: $(held il-erin)" || fail "bare il-sub: $(held il-erin)"
expect "$(gm_field il-erin-sub .status.groupPath)" /tenants/il-sub "status.groupPath is the path the bare name resolved to (the behaviour change a top-level-only rule would have been)"
in_group il-erin /tenants && fail "il-erin is in the parent /tenants" || pass "(negative control) il-erin is not in the parent /tenants"
until_cmd 24 5 eval 'test -n "$(gm_field il-frank-dup ".status.conditions[?(@.type==\"Synced\")].message")"'
SY=$(gm_field il-frank-dup '.status.conditions[?(@.type=="Synced")].message')
echo "$SY" | grep -q ambiguous && pass "ambiguous bare name dup (/dup1/dup and /dup2/dup): refused as before: ${SY:0:140}" || fail "no ambiguity message for dup: '$SY'"
[ "$(held il-frank)" = '[]' ] && pass "ambiguous bare name: il-frank joined nothing" || fail "il-frank holds $(held il-frank)"
kog_gone il-frank-dup && pass "ambiguous bare name: no KOG object was created" || fail "a KOG object exists for the ambiguous name"
kc -n $NS delete $GM il-frank-dup --wait=false >/dev/null; until_cmd 24 5 gm_gone il-frank-dup && pass "the refused GroupMembership can be deleted (finalizer released)" || fail "il-frank-dup stuck"

step "g. the namespace allowlist: il-members is admitted, il-denied is not"
gm_path_yaml ns-ok il-members il-dave /org-b/dev | kc apply -f - >/dev/null
gm_path_yaml ns-denied il-denied il-denied-user /org-b/dev | kc apply -f - >/dev/null
until_cmd 72 5 in_group il-dave /org-b/dev && pass "a GroupMembership in the admitted namespace il-members joins: $(held il-dave)" || fail "il-members membership did not join: $(held il-dave)"
[ -n "$(kc -n il-members get $KM ns-ok -o name 2>/dev/null)" ] && pass "its KOG object is in il-members too (same namespace and name)" || fail "no KOG object in il-members"
until_cmd 24 5 eval 'test -n "$(gm_field ns-denied ".status.conditions[?(@.type==\"Synced\")].message" il-denied)"'
SY=$(gm_field ns-denied '.status.conditions[?(@.type=="Synced")].message' il-denied)
echo "$SY" | grep -q il-denied && pass "a GroupMembership in a namespace the KOG does not admit reports why: ${SY:0:200}" || fail "no admission message for il-denied: '$SY'"
expect "$(gm_field ns-denied '.status.conditions[?(@.type=="Synced")].status' il-denied)" False "its Synced condition is False"
expect "$(gm_field ns-denied '.status.conditions[?(@.type=="Admitted")].status' il-denied)" False "its Admitted condition is False"
expect "$(gm_field ns-denied '.status.conditions[?(@.type=="Admitted")].reason' il-denied)" NotAdmitted "its Admitted reason is NotAdmitted"
AM=$(gm_field ns-denied '.status.conditions[?(@.type=="Admitted")].message' il-denied)
echo "$AM" | grep -q il-denied && pass "the Admitted message carries the API server's refusal verbatim: ${AM:0:240}" || fail "Admitted message lacks the refusal: '$AM'"
expect "$(gm_phase ns-denied il-denied)" NotAdmitted "its phase is NotAdmitted"
expect "$(gm_field ns-ok '.status.conditions[?(@.type=="Admitted")].status' il-members)" "" "(negative control) the GroupMembership in the admitted namespace has no Admitted=False"
kog_gone ns-denied il-denied && pass "no KOG object exists in il-denied" || fail "a KOG object exists in il-denied"
in_group il-denied-user /org-b/dev && fail "il-denied-user joined from a namespace the KOG does not admit" || pass "(negative control) il-denied-user is not in /org-b/dev"
kc -n il-denied delete $GM ns-denied --wait=false >/dev/null; until_cmd 24 5 gm_gone ns-denied il-denied && pass "the refused GroupMembership can be deleted" || fail "ns-denied stuck"

step "g2. a refusal by an admission policy of this test (not the KOG's): NotAdmitted shows, and clears once it is lifted"
# il-vap is admitted by the KOG's own policy; a ValidatingAdmissionPolicy created here denies the kind there.
kc apply -f - >/dev/null <<'YAML'
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: il-e2e-deny-membership
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: ["keycloak.ogen.krateo.io"]
        apiVersions: ["*"]
        operations: ["CREATE"]
        resources: ["keycloakusergroupmemberships"]
  validations:
    - expression: "false"
      message: "il-e2e-deny-membership: this kind is not admitted here"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: il-e2e-deny-membership
spec:
  policyName: il-e2e-deny-membership
  validationActions: ["Deny"]
  matchResources:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: il-vap
YAML
gm_path_yaml vap-gm il-vap il-vap-user /org-b/dev | kc apply -f - >/dev/null
gm_path_yaml vap-ctl il-members il-ctl-user /org-b/dev | kc apply -f - >/dev/null
adm() { gm_field "$1" '.status.conditions[?(@.type=="Admitted")].'"$2" "$3"; }
until_cmd 36 5 eval '[ "$(adm vap-gm status il-vap)" = False ]' && pass "il-vap: Admitted=False is stored (the runtime's Ready=Creating did not drop it)" || fail "il-vap: no stored Admitted=False: $(gm_field vap-gm .status.conditions il-vap)"
expect "$(adm vap-gm reason il-vap)" NotAdmitted "il-vap: Admitted reason NotAdmitted"
AM=$(adm vap-gm message il-vap)
echo "$AM" | grep -qF "il-e2e-deny-membership: this kind is not admitted here" && pass "il-vap: the message carries the policy's own words: ${AM:0:260}" || fail "il-vap: message lacks the policy's words: '$AM'"
expect "$(gm_phase vap-gm il-vap)" NotAdmitted "il-vap: phase NotAdmitted"
kog_gone vap-gm il-vap && pass "il-vap: no KOG object" || fail "il-vap: a KOG object exists"
in_group il-vap-user /org-b/dev && fail "il-vap-user joined while refused" || pass "(negative control) il-vap-user is not in /org-b/dev while refused"
# the control, in the namespace the policy does not cover, never shows NotAdmitted and joins
until_cmd 72 5 in_group il-ctl-user /org-b/dev && pass "control: the same GroupMembership in il-members joins: $(held il-ctl-user)" || fail "control did not join: $(held il-ctl-user)"
[ "$(adm vap-ctl status il-members)" != False ] && pass "control: never Admitted=False" || fail "control shows Admitted=False"
# lift the policy: it converges to Member and the condition clears
kc delete validatingadmissionpolicybinding il-e2e-deny-membership >/dev/null
until_cmd 72 5 in_group il-vap-user /org-b/dev && pass "binding deleted: il-vap-user joins /org-b/dev (self-heals with backoff): $(held il-vap-user)" || fail "il-vap-user did not join after the policy was lifted: $(held il-vap-user) $(gm_field vap-gm .status il-vap | cut -c1-300)"
until_cmd 24 5 phase_is vap-gm Member il-vap && pass "il-vap: phase Member" || fail "il-vap: phase $(gm_phase vap-gm il-vap)"
[ "$(adm vap-gm status il-vap)" != False ] && pass "il-vap: Admitted is no longer False ($(adm vap-gm status il-vap))" || fail "il-vap: Admitted still False"
kc delete validatingadmissionpolicy il-e2e-deny-membership >/dev/null

step "h. immutability and RBAC"
out=$(kc -n $NS patch $GM il-alice-dev --type merge -p '{"spec":{"group":"/org-b/dev"}}' 2>&1); rc=$?
[ $rc != 0 ] && echo "$out" | grep -q "group is immutable" && pass "spec.group change is refused: $(echo "$out" | tr '\n' ' ' | cut -c1-200)" || fail "spec.group change was not refused (rc=$rc): $out"
out=$(kc -n $NS patch $GM il-alice-dev --type merge -p '{"spec":{"username":"il-bob"}}' 2>&1); rc=$?
[ $rc != 0 ] && echo "$out" | grep -q "username is immutable" && pass "spec.username change is refused" || fail "spec.username change was not refused (rc=$rc): $out"
out=$(kc -n $NS patch $GM il-alice-dev --type merge -p '{"spec":{"identityProvider":{"realm":"other"}}}' 2>&1); rc=$?
[ $rc != 0 ] && echo "$out" | grep -q "realm is immutable" && pass "spec.identityProvider.realm change is refused" || fail "realm change was not refused (rc=$rc): $out"
kc -n $NS patch $GM il-alice-dev --type merge -p "{\"spec\":{\"group\":\"/org-a/dev\",\"username\":\"il-alice\",\"identityProvider\":{\"realm\":\"$REALM\"}}}" >/dev/null 2>&1 \
  && pass "positive control: patching the same values is accepted" || fail "patching the same values was refused"
out=$(gm_yaml bad-bare $NS il-dave nosuchgroup | sed '/baseURL/d' | kc apply -f - 2>&1); rc=$?
[ $rc != 0 ] && echo "$out" | grep -q "bare name" && pass "a bare-name group without the credentials to resolve it is refused at admission" || fail "bare name without credentials was not refused (rc=$rc): $out"
SA=system:serviceaccount:$NS:identity-lifecycle-controller
can() { kc auth can-i "$1" "$2.keycloak.ogen.krateo.io" --as "$SA" -n $NS 2>/dev/null; }
for v in get list watch create delete; do expect "$(can $v keycloakusergroupmemberships)" yes "RBAC: the controller may $v keycloakusergroupmemberships"; done
for v in update patch deletecollection; do expect "$(can $v keycloakusergroupmemberships)" no "RBAC: the controller may NOT $v keycloakusergroupmemberships"; done
expect "$(can create keycloakusers)" no "RBAC (negative control): the controller may not create another KOG kind (keycloakusers)"

step "d. deleting a GroupMembership leaves the group, and only that one"
until_cmd 72 5 in_group il-dave /org-b/dev
in_group il-alice /org-a/dev && pass "delete precondition: il-alice is in /org-a/dev" || fail "delete precondition"
kc -n $NS delete $GM il-alice-dev --wait=false >/dev/null
until_cmd 120 5 gm_gone il-alice-dev && pass "LEAVE: the GroupMembership is gone (the finalizer was released once the KOG object went)" || { fail "il-alice-dev was not released in 10 min"; kc -n $NS get $GM il-alice-dev -o yaml | tail -30; }
in_group il-alice /org-a/dev && fail "LEAVE: il-alice is still in /org-a/dev" || pass "LEAVE: il-alice is no longer in /org-a/dev: $(held il-alice)"
kog_gone il-alice-dev && pass "LEAVE: the KOG object is gone" || fail "the KOG object remains"
[ -n "$(uid_of il-alice)" ] && [ -n "$(gid_by_path /org-a/dev)" ] && pass "LEAVE (positive control): the user and the group still exist" || fail "the user or the group was deleted"
in_group il-bob /org-b/dev && in_group il-dave /org-b/dev && pass "LEAVE (positive control): the other members of /org-b/dev are untouched" || fail "another membership was touched"

step "e. the leaver: a UserLifecycle that deactivates il-leaver removes the memberships, il-stays keeps his"
gm_path_yaml lv-a $NS il-leaver /org-a/dev | kc apply -f - >/dev/null
gm_path_yaml lv-b $NS il-leaver /org-b/dev | kc apply -f - >/dev/null
# lv-bare is applied as `kubectl apply` of a bare manifest would: no identity.krateo.io/user label. The controller labels it on
# its next pass, which is what lets the leaver find it below (lv-a and lv-b carry the label from the start).
LVBARE=$(gm_yaml lv-bare $NS il-leaver il-flat | sed '/^  labels:$/d;/identity.krateo.io\/user:/d')
expect "$(grep -c 'identity.krateo.io/user' <<<"$LVBARE")" 0 "precondition: the lv-bare manifest carries no user label"
kc apply -f - <<<"$LVBARE" >/dev/null
gm_path_yaml st-a $NS il-stays /org-a/dev | kc apply -f - >/dev/null
lv_in() { in_group il-leaver /org-a/dev && in_group il-leaver /org-b/dev && in_group il-leaver /il-flat; }
until_cmd 72 5 lv_in && pass "precondition: il-leaver is in /org-a/dev, /org-b/dev and /il-flat: $(held il-leaver)" || fail "il-leaver memberships missing: $(held il-leaver)"
until_cmd 72 5 in_group il-stays /org-a/dev && pass "precondition: il-stays is in /org-a/dev" || fail "il-stays not in /org-a/dev"
lv_label() { gm_field "$1" '.metadata.labels.identity\.krateo\.io/user'; }
until_cmd 24 5 eval '[ "$(lv_label lv-bare)" = il-leaver ]' && pass "LABEL: the controller set identity.krateo.io/user=il-leaver on the unlabelled lv-bare" || fail "LABEL: lv-bare label is '$(lv_label lv-bare)'"
expect "$(lv_label lv-a)" il-leaver "LABEL (positive control): lv-a, applied with the label, keeps it"
expect "$(lv_label st-a)" il-stays "LABEL (positive control): st-a keeps its own user's label, none is overwritten"
[ "$(user_enabled il-leaver)" = true ] && pass "precondition: il-leaver is enabled" || fail "il-leaver is not enabled"
kc apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: il-leaver
spec:
  username: il-leaver
  state: Deactivated
  identityResources:
    - group: identity.krateo.io
      version: v1alpha1
      resource: groupmemberships
  identityProvider:
    type: keycloak
    baseURL: $KC_URL
    realm: $REALM
    clientID: $IDP_CLIENT_ID
    clientSecretRef:
      name: identity-lifecycle-idp
      namespace: krateo-system
      key: clientSecret
YAML
lv_out() { ! in_group il-leaver /org-a/dev && ! in_group il-leaver /org-b/dev && ! in_group il-leaver /il-flat; }
until_cmd 120 5 lv_out && pass "LEAVER: il-leaver is in none of the three groups: $(held il-leaver)" || fail "LEAVER: il-leaver still holds $(held il-leaver)"
# The deletion is asynchronous end to end (the KOG object goes, then the finalizer is released on the next pass of the
# controller): poll for it, as the LEAVE step above does, not a single read right after the user left the groups.
for g in lv-a lv-b lv-bare; do until_cmd 60 5 gm_gone $g && pass "LEAVER: GroupMembership $g was deleted" || fail "LEAVER: $g remains"; until_cmd 12 5 kog_gone $g && pass "LEAVER: its KOG object is gone" || fail "LEAVER: KOG object $g remains"; done
until_cmd 60 5 eval 'test "$(kc get userlifecycles.identity.krateo.io il-leaver -o jsonpath={.status.phase})" = Deprovisioned' && pass "LEAVER: the UserLifecycle is Deprovisioned" || fail "LEAVER: phase $(kc get userlifecycles.identity.krateo.io il-leaver -o jsonpath='{.status.phase}')"
[ "$(user_enabled il-leaver)" = false ] && pass "LEAVER: the account is disabled" || fail "the account is not disabled"
in_group il-stays /org-a/dev && gm_field st-a .metadata.name >/dev/null && pass "LEAVER (control): il-stays is still in /org-a/dev and his GroupMembership remains" || fail "LEAVER (control): il-stays lost his membership"
expect "$(gm_phase st-a)" Member "LEAVER (control): st-a is still Member"

step "f. audit records"
until_cmd 24 5 eval 'test "$(records_for membership.leave il-leaver)" -ge 3'
for a in "membership.join il-alice 1" "membership.leave il-alice 1" "membership.join il-leaver 3" "membership.leave il-leaver 3" "membership.join il-stays 1" "membership.leave il-stays 0" "membership.join il-bob 1"; do
  set -- $a; expect "$(records_for $1 $2)" "$3" "audit: $3 $1 record(s) for $2"
done
# krateo.audit.membership.group: every join and leave record names the group by its full path (also those written for a
# group given by bare name), and none is marked as missing it. The count of records is the positive control.
MREC='[.[] | select(.a["krateo.action"] == "membership.join" or .a["krateo.action"] == "membership.leave")]'
[ "$(audit_records | jq "$MREC | length")" -ge 1 ] && pass "positive control: the membership records were read" || fail "no membership record to check the group on"
echo "membership records without a full-path group (should be none):"; audit_records | jq -c "$MREC | map(select((.a[\"krateo.audit.membership.group\"] // \"\") | test(\"^/[^/]+(/[^/]+)*\$\") | not))[]" | cut -c1-1500
expect "$(audit_records | jq "$MREC | map(select((.a[\"krateo.audit.membership.group\"] // \"\") | test(\"^/[^/]+(/[^/]+)*\$\") | not)) | length")" 0 "audit: every membership.join / membership.leave record carries krateo.audit.membership.group as a full path"
expect "$(audit_records | jq "$MREC | map(select((.a[\"krateo.audit.incomplete\"] // \"\") | contains(\"membership_group\"))) | length")" 0 "audit: no membership record is marked membership_group"
REC=$(audit_records | jq -c '[.[] | select(.a["krateo.action"] == "membership.join" and .a["krateo.audit.affected_user.name"] == "il-alice")][0]')
expect "$(echo "$REC" | jq -r '.body')" "membership requested" "the join record's body is the closed-set text"
expect "$(echo "$REC" | jq -r '.a["krateo.audit.outcome"] + " " + .a["krateo.audit.verb"]')" "success create" "the join record: outcome success, verb create"
expect "$(echo "$REC" | jq -r '.a["krateo.audit.object_ref.name"] // empty')" il-alice-dev "the join record names the KOG object"
[ "$(audit_records | jq '[.[] | select(.a["krateo.action"] == "membership.join" and .a["krateo.audit.affected_user.name"] == "il-denied-user")] | length')" -ge 1 ] && pass "audit: the refused create is recorded as a failure (a write that was attempted; once per retry)" || fail "audit: the refused create is not recorded"
expect "$(audit_records | jq -r '[.[] | select(.a["krateo.action"] == "membership.join" and .a["krateo.audit.affected_user.name"] == "il-denied-user")][0].a["krateo.audit.outcome"]')" failure "audit: that record's outcome is failure"
expect "$(audit_records | jq '[.[] | select(.a["krateo.action"] == "membership.join" and .a["krateo.audit.affected_user.name"] == "il-frank")] | length')" 0 "audit (negative control): nothing is recorded for the ambiguous bare name (nothing was written)"
audit_records | jq -r '.[] | select(.a["krateo.action"] | startswith("membership.")) | "  \(.a["krateo.action"]) \(.a["krateo.audit.outcome"]) user=\(.a["krateo.audit.affected_user.name"]) body=\(.body)"' | sort | uniq -c | tee $OUT/audit-actions.txt

echo
echo "SUMMARY FAILS=$FAILS PASSES=$PASSES"
[ "$FAILS" = 0 ]
