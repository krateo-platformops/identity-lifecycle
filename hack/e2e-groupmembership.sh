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
#   i. RBAC: exactly get/list/watch/create/patch/delete on the KOG kind (patch only for the orphan annotation), no update
# ARM=upgrade the released identity-lifecycle (UPGRADE_FROM) with memberships it wrote itself, then this tree:
#   the membership is sampled once a second from before the upgrade to after it, the realm's admin events are
#   counted, and the new objects are created: no sample reads "not a member", no DELETE reaches Keycloak.
# Output: PASS / FAIL lines and one SUMMARY FAILS=N; exit status 1 on N > 0.
set -uo pipefail

ARM=${ARM:?ARM=fresh|upgrade|back}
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
[ "$ARM" = back ] && [ -z "$UPGRADE_FROM" ] && { echo "ARM=back needs UPGRADE_FROM"; exit 2; }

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
for u in il-alice il-bob il-carol il-gp il-tma il-tmb il-tmc il-dave il-erin il-frank il-leaver il-stays il-denied-user il-vap-user il-ctl-user il-idu il-rep il-rep2 il-gapctl2 il-wbctl il-twin1 il-twin2 il-twin3 il-gapctl il-up-id il.dot.user il-at@example.com il-at2@example.com rs.alpha rsalpha rs.beta rsbeta; do [ "$(mk_user $u)" = 201 ] || fatal "cannot create user $u"; done
for g in org-a org-b il-flat tenants dup1 dup2 child:owner.one:member child:owner.one:admin; do [ "$(mk_group $g)" = 201 ] || fatal "cannot create group /$g"; done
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
gm_id_yaml() { # gm_id_yaml NAME NAMESPACE ACCOUNT_ID GROUP: a membership by account id (no username, no label: the controller labels it)
  cat <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: $1
  namespace: $2
spec:
  accountId: "$3"
  group: "$4"
  identityProvider:
    realm: $REALM
YAML
}
# the status field of the KeycloakUserGroupMembership that carries the account's current name (by account id)
KOG_NAME_FIELD=.status.username
records_for_uid() { # records_for_uid ACTION ACCOUNT_ID -> count of audit records of the action about that account id
  audit_records | jq --arg a "$1" --arg u "$2" '[.[] | select(.a["krateo.action"] == $a and .a["krateo.audit.affected_user.uid"] == $u)] | length'
}
# watch_member USER GROUP_PATH OUTFILE: once a second, "<epoch> <1|0>" for "the user is in the group", until killed
cat > $W/watch.sh <<'WATCH'
#!/usr/bin/env bash
set -u
LOCAL=$1; USERNAME=$2; GROUP=$3; OUTF=$4
tok=""; tokat=0
gettok() {
  local id sec
  id=$(kubectl -n keycloak-system get secret keycloak-bootstrap-service -o jsonpath='{.data.client-id}' | base64 -d)
  sec=$(kubectl -n keycloak-system get secret keycloak-bootstrap-service -o jsonpath='{.data.client-secret}' | base64 -d)
  tok=$(curl -fsS "$LOCAL/realms/master/protocol/openid-connect/token" -d grant_type=client_credentials --data-urlencode "client_id=$id" --data-urlencode "client_secret=$sec" | jq -r .access_token); tokat=$(date +%s)
}
uid=""
while :; do
  [ $(( $(date +%s) - tokat )) -ge 40 ] && gettok
  [ -z "$uid" ] && uid=$(curl -fsS -H "Authorization: Bearer $tok" "$LOCAL/admin/realms/master/users?username=$USERNAME&exact=true" | jq -r '.[0].id // empty')
  inn=$(curl -fsS -H "Authorization: Bearer $tok" "$LOCAL/admin/realms/master/users/$uid/groups" 2>/dev/null | jq --arg p "$GROUP" '[.[] | select(.path == $p)] | length')
  echo "$(date +%s) ${inn:-err}" >> "$OUTF"
  sleep 1
done
WATCH
chmod +x $W/watch.sh
gm_field() { kc -n "${3:-$NS}" get $GM "$1" -o jsonpath="{$2}" 2>/dev/null; }
gm_phase() { gm_field "$1" .status.phase "${2:-$NS}"; }
gm_gone() { [ -z "$(kc -n "${2:-$NS}" get $GM "$1" -o name 2>/dev/null)" ]; }
kog_gone() { [ -z "$(kc -n "${2:-$NS}" get $KM "$1" -o name 2>/dev/null)" ]; }
phase_is() { [ "$(gm_phase "$1" "${3:-$NS}")" = "$2" ]; }
il_ready() { [ "$(kc -n $NS get deploy identity-lifecycle-controller -o jsonpath='{.status.readyReplicas}' 2>/dev/null)" = 1 ]; }

way_back() { # way_back BY_NAME_OBJECT (il-bob, /tenants/il-sub) DESCRIPTION: this tree back to the published UPGRADE_FROM
  step "W. the way back: this tree to the PUBLISHED $UPGRADE_FROM, with a membership by name ($2) and one by accountId"
  # Before: $1 (il-bob, by name, written by $UPGRADE_FROM) and w-id (il-up-id, by accountId, written by this tree).
  WP_ID=$(uid_of il-up-id)
  gm_id_yaml w-id $NS "$WP_ID" /il-flat | kc apply -f - >/dev/null
  until_cmd 72 5 phase_is w-id Member && in_group il-up-id /il-flat && pass "W. before: the object by accountId is Member and il-up-id is in /il-flat" || fail "W. before: w-id $(gm_phase w-id)"
  expect "$(gm_phase $1)" Member "W. before: the object by name is Member"
  expect "$(gm_field w-id .metadata.finalizers)" '["finalizer.managedresource.krateo.io"]' "W. before: an object created by this tree carries only the finalizer name the published release knows"
  LEAVE_BOB_BEFORE=$(records_for membership.leave il-bob)
  # The CRDs chart goes back with the app chart: the served schema is the old one again (no spec.accountId, spec.username required).
  helm upgrade il oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$UPGRADE_FROM" -n $NS -f $W/old-values.yaml --wait --timeout 5m > $W/wback.log 2>&1 \
    && pass "W. helm upgrade il back to the published $UPGRADE_FROM" || fail "W. helm upgrade il back: $(tail -3 $W/wback.log)"
  helm upgrade il-crds oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds --version "$UPGRADE_FROM" -n $NS --wait > $W/wbackcrds.log 2>&1 \
    && pass "W. helm upgrade il-crds back to the published $UPGRADE_FROM" || fail "W. helm upgrade il-crds back: $(tail -3 $W/wbackcrds.log)"
  until_cmd 24 5 il_ready && pass "W. the published $UPGRADE_FROM controller is Ready" || fail "W. the published $UPGRADE_FROM controller is not Ready"
  sleep 45
  # What happens, measured and printed. The object by name is the contract: it stays Member and its person stays in the group.
  expect "$(gm_phase $1)" Member "W. after: the object by name is still Member"
  in_group il-bob /tenants/il-sub && pass "W. after: il-bob (by name) is still in /tenants/il-sub" || fail "W. after: il-bob left /tenants/il-sub"
  expect "$(records_for membership.leave il-bob)" "$LEAVE_BOB_BEFORE" "W. after: no membership.leave record for il-bob"
  echo "W. INFO the object by accountId on $UPGRADE_FROM: phase=$(gm_phase w-id) spec=$(kc -n $NS get $GM w-id -o jsonpath='{.spec}' 2>&1 | cut -c1-200)"
  echo "W. INFO il-up-id holds $(held il-up-id); the KOG object of w-id: spec.accountId=$(kc -n $NS get $KM w-id -o jsonpath='{.spec.accountId}' 2>&1 | cut -c1-80)"
  echo "W. INFO controller log (errors about w-id): $(kc -n $NS logs deploy/identity-lifecycle-controller 2>&1 | grep -i 'w-id' | tail -3 | cut -c1-300)"
  # A new membership by name on the published version, as the control that the old controller works.
  gm_yaml w-new $NS il-erin il-flat | kc apply -f - >/dev/null
  until_cmd 72 5 phase_is w-new Member && in_group il-erin /il-flat && pass "W. control: a new membership by name is Member on $UPGRADE_FROM" || fail "W. control: w-new $(gm_phase w-new)"
  # The supported order: delete the objects by accountId BEFORE going back. Here it is done after, to show whether it still works.
  kc -n $NS delete $GM w-id --wait=false >/dev/null
  case "$UPGRADE_FROM" in
    0.2[0-3].*)   # the releases from 0.20.0 whose CRD has no spec.accountId (0.24.0 is the first with it)
      # MEASURED on the published 0.22.0 (CI, first run of this arm): the old CRD does not serve spec.accountId and requires spec.username, so
      # the old controller cannot write the object any more: it stays on its finalizer after the delete, saying so. The person has left
      # (the KOG object went), the objects by name are untouched. The way out is to delete the objects by accountId BEFORE going back, or to
      # take the finalizer off the stuck ones.
      sleep 90
      gm_gone w-id && fail "W. the object by accountId was released on $UPGRADE_FROM (expected it to stay on its finalizer: the old CRD requires spec.username)" \
        || pass "W. after: the object by accountId stays on its finalizer on $UPGRADE_FROM (delete these BEFORE going back)"
      # where the old controller writes the reason: the condition Synced (Ready only says Deleting)
      echo "W. INFO conditions of the stuck object: $(kc -n $NS get $GM w-id -o json | jq -c '[.status.conditions[]? | {type, reason, message: ((.message // "")[0:140])}]')"
      case "$(gm_field w-id '.status.conditions[?(@.type=="Synced")].message')" in
        *spec.username*) pass "W. after: its Synced condition says why: spec.username is required by the old CRD (Ready only says Deleting)";;
        *) fail "W. after: no spec.username reason in its Synced condition: $(gm_field w-id '.status.conditions[?(@.type=="Synced")].message' | cut -c1-200)";;
      esac
      in_group il-up-id /il-flat && fail "W. after: il-up-id is still in /il-flat although its KOG object went" || pass "W. after: il-up-id left /il-flat (the KOG object was deleted)"
      kc -n $NS patch $GM w-id --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1; until_cmd 12 5 gm_gone w-id && pass "W. recovery: taking the finalizer off releases the stuck object" || fail "W. recovery: w-id remains"
      LEAVE_UPID_BEFORE=$(records_for membership.leave il-up-id)
      # The order that keeps everybody in the group: forward to this tree again; for the person of the object by accountId an object BY
      # NAME is made and is a Member (with userId and groupPath); then the object by accountId is deleted (the person stays: the other one
      # holds the membership); then the way back. The person is sampled once a second through all of it, with a control that sees a gap.
      helm upgrade il-crds "$W/identity-lifecycle-crds" -n $NS --wait > $W/wfw1.log 2>&1 && helm upgrade il "$W/identity-lifecycle" -n $NS -f $W/values.yaml --wait --timeout 5m > $W/wfw2.log 2>&1 \
        && pass "W. forward again to this tree" || fail "W. forward again: $(tail -n 3 $W/wfw1.log) $(tail -n 3 $W/wfw2.log)"
      until_cmd 24 5 il_ready
      gm_id_yaml w-id2 $NS "$WP_ID" /il-flat | kc apply -f - >/dev/null
      until_cmd 72 5 phase_is w-id2 Member && in_group il-up-id /il-flat && pass "W. order: the object by accountId is Member again" || fail "W. order: w-id2 $(gm_phase w-id2)"
      api PUT "/users/$(uid_of il-wbctl)/groups/$(gid_by_path /il-flat)" -o /dev/null
      : > $OUT/watch-W.txt; : > $OUT/watch-W-ctl.txt
      $W/watch.sh $LOCAL il-up-id /il-flat $OUT/watch-W.txt > $W/watchw1.log 2>&1 & WW1=$!
      $W/watch.sh $LOCAL il-wbctl /il-flat $OUT/watch-W-ctl.txt > $W/watchw2.log 2>&1 & WW2=$!
      until_cmd 30 2 eval 'test "$(wc -l < $OUT/watch-W.txt)" -ge 5' && pass "W. order: the samplers run" || fail "W. order: no samples"
      gm_path_yaml w-bn $NS il-up-id /il-flat | kc apply -f - >/dev/null
      until_cmd 72 5 phase_is w-bn Member && pass "W. order: an object by name for the same person is Member" || fail "W. order: w-bn $(gm_phase w-bn)"
      [ "$(gm_field w-bn .status.userId)" = "$WP_ID" ] && [ -n "$(gm_field w-bn .status.groupPath)" ] && pass "W. order: it carries userId and groupPath" || fail "W. order: w-bn userId '$(gm_field w-bn .status.userId)' groupPath '$(gm_field w-bn .status.groupPath)'"
      sleep 3
      T_W=$(now_ms)
      kc -n $NS delete $GM w-id2 --wait=false >/dev/null
      api DELETE "/users/$(uid_of il-wbctl)/groups/$(gid_by_path /il-flat)" -o /dev/null   # the control loses its membership now
      until_cmd 120 5 gm_gone w-id2 && pass "W. order: the object by accountId is deleted" || fail "W. order: w-id2 stuck"
      in_group il-up-id /il-flat && pass "W. order: the person stays: the object by name holds the membership" || fail "W. order: il-up-id left"
      helm upgrade il oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$UPGRADE_FROM" -n $NS -f $W/old-values.yaml --wait --timeout 5m > $W/wback2.log 2>&1 \
        && helm upgrade il-crds oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds --version "$UPGRADE_FROM" -n $NS --wait > $W/wback2c.log 2>&1 \
        && pass "W. order: back to the published $UPGRADE_FROM, nothing by accountId left" || fail "W. order: back again: $(tail -3 $W/wback2.log)"
      until_cmd 24 5 il_ready; sleep 40
      kill $WW1 $WW2 2>/dev/null; wait $WW1 $WW2 2>/dev/null
      WN=$(wc -l < $OUT/watch-W.txt | tr -d ' '); WG=$(awk '$2 != 1' $OUT/watch-W.txt | wc -l | tr -d ' '); WC=$(awk '$2 != 1' $OUT/watch-W-ctl.txt | wc -l | tr -d ' ')
      echo "W. order: samples of the person: $WN, outside the group: $WG (control: $WC outside)"
      expect "$WG" 0 "W. order: the person is NEVER out of the group, through the deletion and the way back (of $WN samples)"
      [ "$WC" -ge 1 ] && pass "W. order: control: the same sampler sees $WC samples outside the group for a person who was removed" || fail "W. order: the control sampler saw no gap"
      expect "$(gm_phase w-bn)" Member "W. order: the object by name is still Member on the published $UPGRADE_FROM"
      expect "$(gm_phase $1)" Member "W. order: and the other object by name is still Member"
      expect "$(records_for membership.leave il-up-id)" "$LEAVE_UPID_BEFORE" "W. order: no membership.leave record for the person"
      ;;
    0.1[0-9].*)   # no spec.accountId either, and these write memberships themselves: what happens is printed, not asserted
      until_cmd 60 5 gm_gone w-id && echo "W. INFO the object by accountId was deleted on $UPGRADE_FROM" || echo "W. INFO w-id remains after deletion on $UPGRADE_FROM: $(kc -n $NS get $GM w-id -o jsonpath='{.metadata.finalizers} {.status.conditions}' 2>&1 | cut -c1-300)"
      echo "W. INFO after: il-up-id holds $(held il-up-id)";;
    *)
      until_cmd 60 5 gm_gone w-id && pass "W. the object by accountId can be deleted on $UPGRADE_FROM" || fail "W. w-id remains after deletion on $UPGRADE_FROM: $(kc -n $NS get $GM w-id -o jsonpath='{.metadata.finalizers} {.status.conditions}' 2>&1 | cut -c1-300)"
      echo "W. INFO after: il-up-id holds $(held il-up-id)";;
  esac
  in_group il-bob /tenants/il-sub && pass "W. end: il-bob is still in /tenants/il-sub" || fail "W. end: il-bob left"
}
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

  step "U6. objects of the released chart stay valid and Member; one is replaced by an object by accountId without the person leaving"
  for g in up-sub up-flat2 up-new; do expect "$(gm_phase $g)" Member "U6. $g (written by $UPGRADE_FROM or by this tree) is Member under the new CRD"; done
  expect "$(gm_field up-sub .spec.accountId)" "" "U6. an object of the released chart carries no accountId and was not changed by the upgrade"
  expect "$(gm_field up-sub .status.username)" il-bob "U6. status.username is filled for an object of the released chart"
  UP_ID=$(uid_of il-carol)
  gm_id_yaml up-id $NS "$UP_ID" /il-flat | kc apply -f - >/dev/null
  until_cmd 72 5 phase_is up-id Member && pass "U6. the object by accountId for il-carol is Member" || fail "U6. up-id: $(gm_phase up-id)"
  kc -n $NS delete $GM up-flat2 --wait=false >/dev/null
  until_cmd 120 5 gm_gone up-flat2 && pass "U6. the object written by $UPGRADE_FROM is deleted" || fail "U6. up-flat2 stuck"
  in_group il-carol /il-flat && pass "U6. il-carol is still in /il-flat: the object by accountId holds the membership" || fail "U6. il-carol left the group while another object declared it"
  expect "$(records_for membership.leave il-carol)" 0 "U6. audit: no membership.leave record for il-carol"
  kc -n $NS delete $GM up-id --wait=false >/dev/null; until_cmd 120 5 gm_gone up-id
  in_group il-carol /il-flat && fail "U6. il-carol is still in /il-flat after the last object" || pass "U6. the last object deleted: il-carol left"

  way_back up-sub "written by $UPGRADE_FROM"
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
kc -n $NS logs deploy/identity-lifecycle-controller 2>&1 | grep "GroupMembership controller starting" >/dev/null && pass "the GroupMembership controller started (the KOG kind is served)" || fail "the GroupMembership controller did not start: $(kc -n $NS logs deploy/identity-lifecycle-controller 2>&1 | grep -i groupmembership | tail -3)"

if [ "$ARM" = back ]; then
  # ARM=back: this tree is installed (above); it goes back to the published UPGRADE_FROM, which already delegates to the KOG.
  { helm_values_common; cat <<YAML
groupMemberships:
  kog:
    configurationRef:
      name: keycloak-admin
      namespace: $NS
YAML
  } > $W/old-values.yaml
  gm_yaml w-name $NS il-bob il-sub | kc apply -f - >/dev/null
  until_cmd 72 5 phase_is w-name Member && in_group il-bob /tenants/il-sub && pass "W. before: the object by name is Member and il-bob is in /tenants/il-sub" || fatal "W. before: w-name $(gm_phase w-name)"
  way_back w-name "written by this tree"
  echo "SUMMARY FAILS=$FAILS PASSES=$PASSES"
  [ "$FAILS" = 0 ]; exit $?
fi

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

step "c2. a bare group name changed to its path, by one helm upgrade: the person stays in the group the whole time"
# The membership is kept by a small helm release (as a user's own chart would keep it): a bare name with the connection fields, then ONE
# helm upgrade to the path without baseURL, clientID and clientSecretRef. The group is polled in Keycloak once a second from before the upgrade.
GC=$W/gm-chart; mkdir -p $GC/templates
cat > $GC/Chart.yaml <<'YAML'
apiVersion: v2
name: gmchart
version: 0.0.1
YAML
cat > $GC/templates/gm.yaml <<'YAML'
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: {{ .Values.name }}
  namespace: {{ .Release.Namespace }}
  labels:
    identity.krateo.io/user: {{ .Values.username }}
spec:
  username: {{ .Values.username }}
  group: {{ .Values.group | quote }}
  identityProvider:
    realm: {{ .Values.realm }}
{{- if .Values.connection }}
    baseURL: {{ .Values.baseURL }}
    clientID: {{ .Values.clientID }}
    clientSecretRef:
      name: identity-lifecycle-idp
      namespace: krateo-system
      key: clientSecret
{{- end }}
YAML
GV="--set name=il-gp-sub --set username=il-gp --set realm=$REALM --set baseURL=$KC_URL --set clientID=$IDP_CLIENT_ID"
helm install gmc $GC -n $NS $GV --set group=il-sub --set connection=true > $W/gmc.log 2>&1 && pass "c2. the membership by the bare name il-sub is installed by helm" || fatal "c2. helm install: $(tail -3 $W/gmc.log)"
until_cmd 72 5 phase_is il-gp-sub Member && in_group il-gp /tenants/il-sub && pass "c2. before: il-gp-sub is a Member and il-gp is in /tenants/il-sub" || fatal "c2. before: $(gm_phase il-gp-sub) $(held il-gp)"
C2UID=$(gm_field il-gp-sub .metadata.uid); C2KOG=$(kc -n $NS get $KM il-gp-sub -o jsonpath='{.metadata.uid}')
C2LEAVE=$(records_for membership.leave il-gp); C2JOIN=$(records_for membership.join il-gp); C2SINCE=$(( $(date +%s) * 1000 ))
expect "$(gm_field il-gp-sub .status.groupPath)" /tenants/il-sub "c2. before: status.groupPath is the path the bare name resolved to"
# refusals before the change (each by the real API server; the same value patched is the positive control)
for to in /org-a/dev /tenants/il-flat /il-flat il-flat; do
  out=$(kc -n $NS patch $GM il-gp-sub --type merge -p "{\"spec\":{\"group\":\"$to\"}}" 2>&1); rc=$?
  [ $rc != 0 ] && echo "$out" | grep -q "group is immutable" && pass "c2. the bare name il-sub cannot be changed to '$to'" || fail "c2. the change to '$to' was not refused (rc=$rc): $out"
done
kc -n $NS patch $GM il-gp-sub --type merge -p '{"spec":{"group":"il-sub"}}' >/dev/null 2>&1 && pass "c2. positive control: the same bare name is accepted" || fail "c2. the same bare name was refused"
rm -f $W/c2-stop; : > $W/c2-poll.txt
( while [ ! -e $W/c2-stop ]; do if in_group il-gp /tenants/il-sub; then echo ok; else echo MISS; fi; sleep 1; done ) > $W/c2-poll.txt 2>&1 &
C2POLL=$!
sleep 5
helm upgrade gmc $GC -n $NS $GV --set group=/tenants/il-sub --set connection=false > $W/gmc-up.log 2>&1 && pass "c2. ONE helm upgrade to the path, without baseURL, clientID and clientSecretRef" || fail "c2. helm upgrade: $(tail -4 $W/gmc-up.log)"
sleep 50 # more than three polls of the controller
expect "$(gm_field il-gp-sub .spec.group)" /tenants/il-sub "c2. spec.group is the path now"
expect "$(gm_field il-gp-sub .spec.identityProvider.baseURL)$(gm_field il-gp-sub .spec.identityProvider.clientID)$(gm_field il-gp-sub .spec.identityProvider.clientSecretRef.name)" "" "c2. baseURL, clientID and clientSecretRef are gone"
expect "$(gm_field il-gp-sub .metadata.uid)" "$C2UID" "c2. the GroupMembership has the same uid"
expect "$(kc -n $NS get $KM il-gp-sub -o jsonpath='{.metadata.uid}')" "$C2KOG" "c2. the provider's object has the same uid (it was not deleted and made again)"
expect "$(gm_field il-gp-sub .status.phase)" Member "c2. phase Member"
expect "$(gm_field il-gp-sub '.status.conditions[?(@.type=="Ready")].status')" True "c2. Ready True"
expect "$(gm_field il-gp-sub .status.groupPath)" /tenants/il-sub "c2. status.groupPath is the same"
expect "$(records_for membership.leave il-gp)" "$C2LEAVE" "c2. no membership.leave record was written"
expect "$(records_for membership.join il-gp)" "$C2JOIN" "c2. no membership.join record was written"
expect "$(membership_events DELETE $C2SINCE il-gp)" 0 "c2. no DELETE of il-gp's membership reached Keycloak"
for to in il-flat sub /org-a/dev /tenants/il-flat /tenants; do
  out=$(kc -n $NS patch $GM il-gp-sub --type merge -p "{\"spec\":{\"group\":\"$to\"}}" 2>&1); rc=$?
  [ $rc != 0 ] && echo "$out" | grep -q "group is immutable" && pass "c2. the path cannot be changed to '$to' (another name that is not its last part, or another path)" || fail "c2. the change to '$to' was not refused (rc=$rc): $out"
done
# the way back and forth, twice, in the same helm release (the chart set back to its older form is the bare name with the connection fields)
for round in 1 2; do
  helm upgrade gmc $GC -n $NS $GV --set group=il-sub --set connection=true > $W/gmc-bk$round.log 2>&1 && pass "c2. round $round: ONE helm upgrade back to the bare name with the connection fields" || fail "c2. round $round back: $(tail -4 $W/gmc-bk$round.log)"
  sleep 50
  expect "$(gm_field il-gp-sub .spec.group)" il-sub "c2. round $round: spec.group is the bare name"
  expect "$(gm_field il-gp-sub .status.groupPath)" /tenants/il-sub "c2. round $round: status.groupPath is the path"
  expect "$(gm_field il-gp-sub .metadata.uid)" "$C2UID" "c2. round $round (bare): the GroupMembership has the same uid"
  expect "$(kc -n $NS get $KM il-gp-sub -o jsonpath='{.metadata.uid}')" "$C2KOG" "c2. round $round (bare): the provider's object has the same uid"
  for k in 1 2 3; do [ "$(gm_field il-gp-sub '.status.conditions[?(@.type=="Ready")].status')" = True ] || break; sleep 5; done
  [ "$k" = 3 ] && [ "$(gm_field il-gp-sub '.status.conditions[?(@.type=="Ready")].status')" = True ] && pass "c2. round $round (bare): Ready stays True over 3 polls" || fail "c2. round $round (bare): Ready did not stay True"
  expect "$(kc -n $NS get $KM il-gp-sub -o jsonpath='{.spec.group}')" /tenants/il-sub "c2. round $round (bare): the provider's object still holds the path"
  helm upgrade gmc $GC -n $NS $GV --set group=/tenants/il-sub --set connection=false > $W/gmc-fw$round.log 2>&1 && pass "c2. round $round: ONE helm upgrade forward to the path" || fail "c2. round $round forward: $(tail -4 $W/gmc-fw$round.log)"
  sleep 50
  expect "$(gm_field il-gp-sub .spec.group)" /tenants/il-sub "c2. round $round: spec.group is the path again"
  expect "$(gm_field il-gp-sub '.status.conditions[?(@.type=="Ready")].status')" True "c2. round $round (path): Ready True"
  expect "$(gm_field il-gp-sub .metadata.uid)" "$C2UID" "c2. round $round (path): the GroupMembership has the same uid"
  expect "$(kc -n $NS get $KM il-gp-sub -o jsonpath='{.metadata.uid}')" "$C2KOG" "c2. round $round (path): the provider's object has the same uid"
done
touch $W/c2-stop; wait $C2POLL 2>/dev/null
n=$(grep -c . $W/c2-poll.txt); miss=$(grep -c MISS $W/c2-poll.txt)
[ "$miss" = 0 ] && [ "$n" -ge 150 ] && pass "c2. il-gp was in /tenants/il-sub at every one of $n samples across the change and the two rounds" || fail "c2. $miss of $n samples did not find il-gp in /tenants/il-sub"
expect "$(records_for membership.leave il-gp)" "$C2LEAVE" "c2. after the rounds: no membership.leave record"
expect "$(records_for membership.join il-gp)" "$C2JOIN" "c2. after the rounds: no membership.join record"
expect "$(membership_events DELETE $C2SINCE il-gp)" 0 "c2. after the rounds: no DELETE of il-gp's membership reached Keycloak"
# the controller back to the previous release and forward again: the object stays what it is, and so does the person
GP_BACK=${GROUP_PATH_BACK_FROM:-0.29.0}
if helm show chart oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$GP_BACK" >/dev/null 2>&1; then
  { helm_values_common; cat <<YAML
groupMemberships:
  kog:
    configurationRef:
      name: keycloak-admin
      namespace: $NS
YAML
  } > $W/v-back.yaml
  helm upgrade il oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$GP_BACK" -n $NS -f $W/v-back.yaml --wait --timeout 5m > $W/c2-back.log 2>&1 \
    && helm upgrade il-crds oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds --version "$GP_BACK" -n $NS --wait > $W/c2-backcrds.log 2>&1 \
    && pass "c2. controller and CRDs back to the published $GP_BACK" || fail "c2. back to $GP_BACK: $(tail -3 $W/c2-back.log) $(tail -3 $W/c2-backcrds.log)"
  until_cmd 24 5 il_ready && pass "c2. the $GP_BACK controller is Ready" || fail "c2. the $GP_BACK controller is not Ready"
  sleep 45
  expect "$(gm_field il-gp-sub .metadata.uid)" "$C2UID" "c2. back at $GP_BACK: the GroupMembership has the same uid"
  expect "$(kc -n $NS get $KM il-gp-sub -o jsonpath='{.metadata.uid}')" "$C2KOG" "c2. back at $GP_BACK: the provider's object has the same uid"
  expect "$(gm_field il-gp-sub .status.phase)" Member "c2. back at $GP_BACK: phase Member"
  in_group il-gp /tenants/il-sub && pass "c2. back at $GP_BACK: il-gp is in /tenants/il-sub" || fail "c2. back at $GP_BACK: il-gp is not in /tenants/il-sub"
  helm upgrade il-crds "$W/identity-lifecycle-crds" -n $NS --wait > $W/c2-fwdcrds.log 2>&1 \
    && helm upgrade il "$W/identity-lifecycle" -n $NS -f $W/values.yaml --wait --timeout 5m > $W/c2-fwd.log 2>&1 \
    && pass "c2. CRDs and controller forward to this tree again" || fail "c2. forward: $(tail -3 $W/c2-fwdcrds.log) $(tail -3 $W/c2-fwd.log)"
  until_cmd 24 5 il_ready && pass "c2. the controller of this tree is Ready again" || fail "c2. the controller of this tree is not Ready"
  sleep 45
  expect "$(gm_field il-gp-sub .metadata.uid)" "$C2UID" "c2. forward again: the GroupMembership has the same uid"
  expect "$(kc -n $NS get $KM il-gp-sub -o jsonpath='{.metadata.uid}')" "$C2KOG" "c2. forward again: the provider's object has the same uid"
  expect "$(gm_field il-gp-sub '.status.conditions[?(@.type=="Ready")].status')" True "c2. forward again: Ready True"
  in_group il-gp /tenants/il-sub && pass "c2. forward again: il-gp is in /tenants/il-sub" || fail "c2. forward again: il-gp is not in /tenants/il-sub"
  expect "$(membership_events DELETE $C2SINCE il-gp)" 0 "c2. across the way back and forward, no DELETE of il-gp's membership reached Keycloak"
else
  fail "c2. the published chart $GP_BACK is not available: the way back to it was NOT run (set GROUP_PATH_BACK_FROM to a published version)"
fi
helm uninstall gmc -n $NS >/dev/null 2>&1 || true

step "g. the namespace allowlist: il-members is admitted, il-denied is not"
gm_path_yaml ns-ok il-members il-dave /org-b/dev | kc apply -f - >/dev/null
gm_path_yaml ns-denied il-denied il-denied-user /org-b/dev | kc apply -f - >/dev/null
until_cmd 72 5 in_group il-dave /org-b/dev && pass "a GroupMembership in the admitted namespace il-members joins: $(held il-dave)" || fail "il-members membership did not join: $(held il-dave)"
[ -n "$(kc -n il-members get $KM ns-ok -o name 2>/dev/null)" ] && pass "its KOG object is in il-members too (same namespace and name)" || fail "no KOG object in il-members"
until_cmd 24 5 eval 'test -n "$(gm_field ns-denied ".status.conditions[?(@.type==\"Synced\")].message" il-denied)"'
SY=$(gm_field ns-denied '.status.conditions[?(@.type=="Synced")].message' il-denied)
echo "$SY" | grep -q 'cannot create the membership object: ' && pass "a GroupMembership in a namespace the KOG does not admit reports the failed create: ${SY:0:200}" || fail "no failed create for il-denied: '$SY'"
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
# A new admission policy is in force some seconds after it is stored.
sleep 20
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
for v in get list watch create patch delete; do expect "$(can $v keycloakusergroupmemberships)" yes "RBAC: the controller may $v keycloakusergroupmemberships (patch only for the orphan annotation)"; done
for v in update deletecollection; do expect "$(can $v keycloakusergroupmemberships)" no "RBAC: the controller may NOT $v keycloakusergroupmemberships"; done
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

kog_report() { kc -n $NS get $KM "$1" -o jsonpath='{.status.member}:{.status.reason}' 2>/dev/null; } # "<member>:<reason>", ":" before the first report
step "d2. two GroupMemberships declare one membership: deleting the second at once keeps the person in; deleting the first takes them out, once"
mk_user il-twin >/dev/null
[ -n "$(uid_of il-twin)" ] && pass "d2. precondition: the user il-twin exists, in: $(held il-twin)" || fail "d2. no user il-twin"
gm_path_yaml tw-a $NS il-twin /org-a/dev | kc apply -f - >/dev/null
until_cmd 72 5 phase_is tw-a Member && pass "d2. tw-a is Member" || fail "d2. tw-a phase $(gm_phase tw-a)"
gm_path_yaml tw-b $NS il-twin /org-a/dev | kc apply -f - >/dev/null
TW0=$(date +%s)
echo "d2. at the delete of tw-b: status.member '$(gm_field tw-b .status.member)', the KOG's report (member:reason) '$(kog_report tw-b)'"
kc -n $NS delete $GM tw-b --wait=false >/dev/null
TW_AFTER=$(( $(date +%s) - TW0 ))
[ "$TW_AFTER" -le 5 ] && pass "d2. tw-b was deleted within 5 s of its creation" || fail "d2. tw-b was deleted $TW_AFTER s after its creation"
TW_SAMPLES=0; TW_OUT=0; TW_END=$(( $(date +%s) + 60 ))
while [ "$(date +%s)" -lt "$TW_END" ]; do
  TW_SAMPLES=$((TW_SAMPLES+1)); in_group il-twin /org-a/dev || TW_OUT=$((TW_OUT+1)); sleep 1
done
[ "$TW_SAMPLES" -ge 10 ] && [ "$TW_OUT" = 0 ] && pass "d2. il-twin stayed in /org-a/dev ($TW_SAMPLES samples over 60 s)" || fail "d2. il-twin was not seen in /org-a/dev in $TW_OUT of $TW_SAMPLES samples"
until_cmd 120 5 gm_gone tw-b && pass "d2. tw-b is gone" || { fail "d2. tw-b was not released in 10 min"; kc -n $NS get $GM tw-b -o yaml | tail -30; }
sleep 10 # a record trails its event by about 2 s
expect "$(records_for membership.leave il-twin)" 0 "d2. audit: no membership.leave record while the other declares it"
kc -n $NS delete $GM tw-a --wait=false >/dev/null
until_cmd 120 5 gm_gone tw-a && pass "d2. tw-a is gone" || { fail "d2. tw-a was not released in 10 min"; kc -n $NS get $GM tw-a -o yaml | tail -30; }
in_group il-twin /org-a/dev && fail "d2. il-twin is still in /org-a/dev" || pass "d2. il-twin is out of /org-a/dev: $(held il-twin)"
await_record membership.leave il-twin
sleep 10
expect "$(records_for membership.leave il-twin)" 1 "d2. audit: exactly one membership.leave record"

step "d3. a GroupMembership deleted on the KOG's first report: the person is out and the leave is recorded, once"
# The first report of a new membership is from before the join (member false, no reason). Up to 5 rounds, until the delete was issued
# on such a report; every round must end the same way.
mk_user il-solo >/dev/null
[ -n "$(uid_of il-solo)" ] && pass "d3. precondition: the user il-solo exists" || fail "d3. no user il-solo"
SOLO_HIT=0; SOLO_ROUNDS=0
for n in 1 2 3 4 5; do
  SOLO_ROUNDS=$n
  gm_path_yaml so-$n $NS il-solo /org-a/dev | kc apply -f - >/dev/null
  R=:; for _ in $(seq 1 600); do R=$(kog_report so-$n); case "$R" in true:*|false:*) break;; esac; sleep 0.2; done
  kc -n $NS delete $GM so-$n --wait=false >/dev/null
  echo "d3. round $n: the KOG's report (member:reason) when the delete was issued: '$R'"
  until_cmd 120 5 gm_gone so-$n && pass "d3. round $n: so-$n is gone" || fail "d3. round $n: so-$n was not released in 10 min"
  in_group il-solo /org-a/dev && fail "d3. round $n: il-solo is still in /org-a/dev" || pass "d3. round $n: il-solo is out of /org-a/dev"
  until_cmd 24 5 eval 'test "$(records_for membership.leave il-solo)" -ge '"$n"
  sleep 10
  expect "$(records_for membership.leave il-solo)" "$n" "d3. round $n audit: one more membership.leave record"
  [ "$R" = false: ] && { SOLO_HIT=1; break; }
done
echo "d3. a delete issued on a report from before the join: hit=$SOLO_HIT in $SOLO_ROUNDS round(s)"
expect "$SOLO_HIT" 1 "d3. the case was met: a delete was issued on a report from before the join"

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
if ! until_cmd 6 5 eval 'test "$(records_for membership.leave il-leaver)" -ge 3'; then
  echo "leave records of il-leaver: $(records_for membership.leave il-leaver); the controller and the events:"
  kc -n $NS logs deploy/identity-lifecycle-controller 2>&1 | grep -E 'lv-a|lv-b|lv-bare|il-leaver' | tail -40 | cut -c1-600
  kc -n $NS get events -o custom-columns=KIND:.involvedObject.kind,NAME:.involvedObject.name,REASON:.reason,MESSAGE:.message | grep -E 'lv-a|lv-b|lv-bare|il-leaver' | cut -c1-400
fi

step "e2. a person with TWO memberships in one namespace (two top-level groups): the leaver removes both, a second person keeps both, one can go alone"
TM1=/child:owner.one:member; TM2=/child:owner.one:admin
# il-tma: both by username, with the label. il-tmb: both by account id, WITHOUT the label (found by the id). il-tmc: the control person, by username.
gm_path_yaml tma-member $NS il-tma $TM1 | kc apply -f - >/dev/null; gm_path_yaml tma-admin $NS il-tma $TM2 | kc apply -f - >/dev/null
TMB_ID=$(uid_of il-tmb)
gm_id_yaml tmb-member $NS "$TMB_ID" $TM1 | kc apply -f - >/dev/null; gm_id_yaml tmb-admin $NS "$TMB_ID" $TM2 | kc apply -f - >/dev/null
gm_path_yaml tmc-member $NS il-tmc $TM1 | kc apply -f - >/dev/null; gm_path_yaml tmc-admin $NS il-tmc $TM2 | kc apply -f - >/dev/null
tm_in() { in_group "$1" $TM1 && in_group "$1" $TM2; }
for u in il-tma il-tmb il-tmc; do until_cmd 72 5 tm_in $u && pass "E2. $u is in both groups: $(held $u)" || fail "E2. $u holds $(held $u)"; done
for g in tma-member tma-admin tmb-member tmb-admin tmc-member tmc-admin; do
  until_cmd 24 5 phase_is $g Member && [ "$(gm_field $g '.status.conditions[?(@.type=="Ready")].status')" = True ] && pass "E2. $g is Member and Ready" || fail "E2. $g phase $(gm_phase $g)"
done
expect "$(gm_id_yaml tmb-member $NS "$TMB_ID" $TM1 | grep -c 'identity.krateo.io/user')" 0 "E2. precondition: the manifests of il-tmb's memberships carry no user label"
tm_deactivate() { kc apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: $1
spec:
  username: $1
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
}
# (c) first: deleting ONLY the admin membership of il-tmc leaves the member one untouched, and il-tmc is in the member group only
kc -n $NS delete $GM tmc-admin --wait=false >/dev/null
until_cmd 60 5 gm_gone tmc-admin && pass "E2. tmc-admin was deleted" || fail "E2. tmc-admin remains"
tmc_only_member() { in_group il-tmc $TM1 && ! in_group il-tmc $TM2; }
until_cmd 60 5 tmc_only_member && pass "E2. il-tmc is in the member group and no longer in the admin group: $(held il-tmc)" || fail "E2. il-tmc holds $(held il-tmc)"
expect "$(gm_phase tmc-member)" Member "E2. tmc-member is untouched: still Member"
expect "$(kc -n $NS get $KM tmc-member -o jsonpath='{.status.member}')" true "E2. the provider's object of tmc-member is untouched: still a member"
gm_path_yaml tmc-admin $NS il-tmc $TM2 | kc apply -f - >/dev/null; until_cmd 72 5 tm_in il-tmc && pass "E2. tmc-admin is made again: il-tmc is in both groups" || fail "E2. il-tmc holds $(held il-tmc)"
# The controller looks at an object that changed often at most once a minute, so its status may follow the group that much later.
until_cmd 24 5 phase_is tmc-admin Member && pass "E2. tmc-admin, made again, is Member" || fail "E2. tmc-admin phase $(gm_phase tmc-admin)"
# (a) and (b): both people are deactivated; every one of their four memberships goes
# (the controller labels a membership by account id with the name the provider reports, so the label may be there by now; the search by the id alone is the unit test)
tm_deactivate il-tma; tm_deactivate il-tmb
# "no" is told from "no answer": the groups must come back as a list, and the control il-tmc must be answered as being in both groups in the same moment
tm_out() { local h; h=$(held "$1") && jq -e 'type == "array"' <<<"$h" >/dev/null && ! in_group "$1" $TM1 && ! in_group "$1" $TM2 && tm_in il-tmc; }
for u in il-tma il-tmb; do until_cmd 120 5 tm_out $u && pass "E2. LEAVER: $u is in neither group: $(held $u)" || fail "E2. LEAVER: $u still holds $(held $u)"; done
for g in tma-member tma-admin tmb-member tmb-admin; do
  until_cmd 60 5 gm_gone $g && pass "E2. LEAVER: GroupMembership $g was deleted" || fail "E2. LEAVER: $g remains"
  until_cmd 12 5 kog_gone $g && pass "E2. LEAVER: its provider's object is gone" || fail "E2. LEAVER: provider's object $g remains"
done
# the counter row: the second person has both, untouched
tm_in il-tmc && pass "E2. (control) il-tmc, who has the same two groups, is in both: $(held il-tmc)" || fail "E2. (control) il-tmc holds $(held il-tmc)"
expect "$(gm_phase tmc-member)/$(gm_phase tmc-admin)" Member/Member "E2. (control) both of il-tmc's memberships are still Member"

step "k. memberships bound to an account id: the join, the admission rules, a rename, two objects for one membership"
SA_ID=$(uid_of il-idu)
gm_id_yaml id-join $NS "$SA_ID" /org-a/dev | kc apply -f - >/dev/null
until_cmd 72 5 phase_is id-join Member && pass "K1. a membership by accountId is Member" || fail "K1. id-join phase $(gm_phase id-join): $(gm_field id-join '.status.conditions[?(@.type=="Ready")].message')"
in_group il-idu /org-a/dev && pass "K1. the person is in /org-a/dev (read from Keycloak)" || fail "K1. il-idu holds $(held il-idu)"
expect "$(gm_field id-join .status.userId)" "$SA_ID" "K1. status.userId is the id the person was found by"
expect "$(gm_field id-join .status.username)" il-idu "K1. status.username is what the account is called"
KOGJ=$(kc -n $NS get $KM id-join -o json)
expect "$(echo "$KOGJ" | jq -r '.spec.accountId // "none"')" "$SA_ID" "K1. the KOG object carries spec.accountId"
expect "$(echo "$KOGJ" | jq -r '.spec.username // "none"')" none "K1. the KOG object carries no spec.username (the person is found by the id alone)"
gm_label() { kc -n $NS get $GM "$1" -o jsonpath='{.metadata.labels.identity\.krateo\.io/user}' 2>/dev/null; }
label_is() { [ "$(gm_label "$1")" = "$2" ]; }
until_cmd 24 5 label_is id-join il-idu; expect "$(gm_label id-join)" il-idu "K1. the user label is the name the provider reports (the leaver finds it by it)"
has_join_record() { test "$(records_for_uid membership.join "$1")" -ge 1; }
until_cmd 24 5 has_join_record "$SA_ID"
expect "$(records_for_uid membership.join "$SA_ID")" 1 "K1. audit: one membership.join record, carrying the account id as affected_user.uid"
expect "$(audit_records | jq -r --arg u "$SA_ID" '[.[] | select(.a["krateo.action"] == "membership.join" and .a["krateo.audit.affected_user.uid"] == $u)][0].a["krateo.audit.incomplete"] // "none"')" none "K1. audit: a join without the name yet is not marked incomplete"
BOGUS=00000000-0000-4000-8000-00000000dead
gm_id_yaml id-nobody $NS "$BOGUS" /org-a/dev | kc apply -f - >/dev/null
until_cmd 36 5 phase_is id-nobody WaitingForUser && pass "K1. an id nobody has: WaitingForUser, not an error" || fail "K1. id-nobody phase $(gm_phase id-nobody)"
gm_field id-nobody '.status.conditions[?(@.type=="Ready")].message' | grep -q "no account with id" && pass "K1. the reason says that no account has that id" || fail "K1. the reason: $(gm_field id-nobody '.status.conditions[?(@.type=="Ready")].message')"
expect "$(gm_field id-nobody .status.username)" "" "K1. no name is invented for an account that is not there"
kc -n $NS delete $GM id-nobody --wait=false >/dev/null; until_cmd 36 5 gm_gone id-nobody && pass "K1. a membership waiting for an id can be deleted" || fail "K1. id-nobody stuck"
# the admission rules
adm_try() { # adm_try EXPECTED_WORDS YAML...  (the object must be refused, with these words)
  local words=$1; shift; local out rc; out=$(printf '%s\n' "$@" | kc apply -f - 2>&1); rc=$?
  [ $rc != 0 ] && echo "$out" | grep -q "$words" && pass "K2. refused: $words" || fail "K2. not refused with '$words' (rc=$rc): $out"
}
adm_try "exactly one of username and accountId" "$(gm_id_yaml bad-both $NS "$SA_ID" /org-a/dev | sed 's/^spec:/spec:\n  username: il-idu/')"
adm_try "exactly one of username and accountId" "$(gm_id_yaml bad-none $NS "$SA_ID" /org-a/dev | sed '/accountId/d')"
adm_try "expectedUserId is allowed only together with username" "$(gm_id_yaml bad-exp $NS "$SA_ID" /org-a/dev | sed 's/^spec:/spec:\n  expectedUserId: "x"/')"
out=$(kc -n $NS patch $GM id-join --type merge -p '{"spec":{"accountId":"other"}}' 2>&1); rc=$?
[ $rc != 0 ] && echo "$out" | grep -q "accountId is immutable" && pass "K2. spec.accountId is immutable" || fail "K2. accountId change not refused (rc=$rc): $out"
out=$(kc -n $NS patch $GM il-bob-dev --type merge -p "{\"spec\":{\"accountId\":\"$SA_ID\"}}" 2>&1); rc=$?
[ $rc != 0 ] && pass "K2. an accountId cannot be added to an existing membership by name" || fail "K2. accountId was added to a membership by name"
out=$(kc -n $NS patch $GM id-join --type merge -p '{"spec":{"username":"il-idu"}}' 2>&1); rc=$?
[ $rc != 0 ] && pass "K2. a username cannot be added to an existing membership by id" || fail "K2. username was added to a membership by id"
kc -n $NS patch $GM id-join --type merge -p "{\"spec\":{\"accountId\":\"$SA_ID\",\"group\":\"/org-a/dev\"}}" >/dev/null 2>&1 && pass "K2. positive control: patching the same values is accepted" || fail "K2. the same values were refused"

# a rename: the account is found by its id, whatever it is called
api PUT "" -d "$(api GET "" | jq -c '. + {editUsernameAllowed: true}')" -o /dev/null -w ''
api PUT "/users/$SA_ID" -d '{"username":"il-idu-renamed"}' -o /dev/null
[ "$(api GET "/users/$SA_ID" | jq -r .username)" = il-idu-renamed ] && pass "K3. precondition: the account is now called il-idu-renamed (read from Keycloak)" || fail "K3. the rename did not take: $(api GET "/users/$SA_ID" | jq -r .username)"
renamed() { [ "$(gm_field id-join .status.username)" = il-idu-renamed ]; }
until_cmd 72 5 renamed && pass "K3. status.username follows the rename" || fail "K3. status.username is $(gm_field id-join .status.username) (kog: $(kc -n $NS get $KM id-join -o jsonpath="{$KOG_NAME_FIELD}"))"
expect "$(gm_phase id-join)" Member "K3. still Member after the rename"
in_group il-idu-renamed /org-a/dev && pass "K3. the renamed person is still in the group" || fail "K3. not in the group"
until_cmd 24 5 label_is id-join il-idu-renamed && pass "K3. the user label follows the new name" || fail "K3. the label is $(gm_label id-join)"
kc -n $NS delete $GM id-join --wait=false >/dev/null; until_cmd 120 5 gm_gone id-join && pass "K3. the renamed person's membership is deleted" || fail "K3. id-join stuck"
in_group il-idu-renamed /org-a/dev && fail "K3. the person is still in the group after the only object was deleted" || pass "K3. the last object deleted: the person left"

# two objects for one membership: one object replaced by the other, the person never out of the group, and no DELETE of the
# membership reaches Keycloak until the last object is deleted. k4_order LABEL PERSON CONTROL FIRST: FIRST is the one deleted first
# (name: the object by username, id: the object by accountId); the other stays until the end.
k4_order() {
  local K=$1 P=$2 C=$3 FIRST=$4 OBJ=$(echo "$1" | tr A-Z a-z) FO LO; local NAMEOBJ="$OBJ-name" IDOBJ="$OBJ-id" # object names are lower case
  if [ "$FIRST" = name ]; then FO=$NAMEOBJ; LO=$IDOBJ; else FO=$IDOBJ; LO=$NAMEOBJ; fi
gm_path_yaml $NAMEOBJ $NS $P /org-a/dev | kc apply -f - >/dev/null
until_cmd 72 5 phase_is $NAMEOBJ Member && in_group $P /org-a/dev && pass "$K. the object by username is Member and the person is in the group" || fail "$K. $NAMEOBJ: $(gm_phase $NAMEOBJ)"
gm_id_yaml $IDOBJ $NS "$(uid_of $P)" /org-a/dev | kc apply -f - >/dev/null
until_cmd 72 5 phase_is $IDOBJ Member && pass "$K. the object by accountId for the same person is Member too" || fail "$K. $IDOBJ: $(gm_phase $IDOBJ)"
expect "$(gm_field $IDOBJ .status.userId)" "$(gm_field $NAMEOBJ .status.userId)" "$K. both objects name the person by the same id (compared by status.userId)"
# control person: the sampler must see a gap when there is one
api PUT "/users/$(uid_of $C)/groups/$(gid_by_path /org-a/dev)" -o /dev/null
: > $OUT/watch-$K.txt; : > $OUT/watch-$K-ctl.txt
$W/watch.sh $LOCAL $P /org-a/dev $OUT/watch-$K.txt > $W/watch1.log 2>&1 & W1=$!
$W/watch.sh $LOCAL $C /org-a/dev $OUT/watch-$K-ctl.txt > $W/watch2.log 2>&1 & W2=$!
until_cmd 30 2 eval 'test "$(wc -l < $OUT/watch-$K.txt)" -ge 5' && pass "$K. the samplers run" || fail "$K. no samples: $(cat $W/watch1.log)"
sleep 3
T_DEL=$(now_ms)
kc -n $NS delete $GM $FO --wait=false >/dev/null
api DELETE "/users/$(uid_of $C)/groups/$(gid_by_path /org-a/dev)" -o /dev/null   # the control loses its membership now
until_cmd 120 5 gm_gone $FO && pass "$K. the first object ($FO) is gone (finalizer released)" || fail "$K. $FO stuck"
kog_gone $FO && pass "$K. its KOG object is gone" || fail "$K. the KOG object of $FO remains"
sleep 25 # the other object's KOG object reconciles for a while after: a gap would show here
kill $W1 $W2 2>/dev/null; wait $W1 $W2 2>/dev/null
N=$(wc -l < $OUT/watch-$K.txt | tr -d ' '); GAPS=$(awk '$2 != 1' $OUT/watch-$K.txt | wc -l | tr -d ' ')
echo "$K. samples of the person: $N, outside the group: $GAPS (first $(head -1 $OUT/watch-$K.txt | cut -d' ' -f1), last $(tail -1 $OUT/watch-$K.txt | cut -d' ' -f1), the delete at $((T_DEL/1000)))"
[ "$N" -ge 30 ] && [ "$(awk -v t=$((T_DEL/1000)) '$1 >= t' $OUT/watch-$K.txt | wc -l | tr -d ' ')" -ge 20 ] && pass "$K. enough samples, $(awk -v t=$((T_DEL/1000)) '$1 >= t' $OUT/watch-$K.txt | wc -l | tr -d ' ') of them after the delete" || fail "$K. too few samples"
expect "$GAPS" 0 "$K. the person is NEVER out of the group while one object is replaced by the other (of $N samples)"
CG=$(awk '$2 != 1' $OUT/watch-$K-ctl.txt | wc -l | tr -d ' ')
[ "$CG" -ge 1 ] && pass "$K. control: the same sampler sees $CG samples outside the group for a person whose membership was removed" || fail "$K. the control sampler saw no gap: it could not have seen one"
in_group $P /org-a/dev && pass "$K. after the replacement the person is in the group, held by the object that was not deleted" || fail "$K. the person is not in the group"
expect "$(records_for membership.leave $P)" 0 "$K. audit: no membership.leave record: the person did not leave"
expect "$(kc -n $NS get events --field-selector involvedObject.name=$FO -o json | jq '[.items[] | select(.reason == "IdentityProviderGroupKept")] | length')" 1 "$K. the first object says that the membership stays (event IdentityProviderGroupKept)"
expect "$(kc -n $NS get events --field-selector involvedObject.name=$FO -o json | jq '[.items[] | select(.reason == "IdentityProviderGroupLeft")] | length')" 0 "$K. (control) and never that it left"
expect "$(membership_events DELETE $((T_DEL/1000*1000)) $P)" 0 "$K. no DELETE of the membership reached Keycloak while one object held it"
kc -n $NS delete $GM $LO --wait=false >/dev/null; until_cmd 120 5 gm_gone $LO && pass "$K. the last object is deleted" || fail "$K. $LO stuck"
in_group $P /org-a/dev && fail "$K. the person is still in the group after the last object was deleted" || pass "$K. deleting the last object leaves the group"
until_cmd 24 5 eval 'test "$(records_for membership.leave $P)" -ge 1'
expect "$(records_for membership.leave $P)" 1 "$K. audit: exactly one membership.leave record, for the last object (positive control for the zero above)"
until_cmd 12 5 eval '[ "$(membership_events DELETE $((T_DEL/1000*1000)) $P)" -ge 1 ]' && pass "$K. positive control: a DELETE of the membership reached Keycloak after the last object was deleted" || fail "$K. no DELETE event after the last object: the detector could not have seen one"
}

# K4: the object by username goes first; K4b: the object by accountId goes first and the one by username stays
k4_order K4 il-rep il-gapctl name
k4_order K4b il-rep2 il-gapctl2 id

# both deleted at the same moment: the person must leave (three rounds, each with its own person)
for u in il-twin1 il-twin2 il-twin3; do
  TID=$(uid_of $u)
  gm_path_yaml "$u-a" $NS $u /il-flat | kc apply -f - >/dev/null
  gm_id_yaml "$u-b" $NS "$TID" /il-flat | kc apply -f - >/dev/null
  until_cmd 72 5 phase_is "$u-a" Member && until_cmd 72 5 phase_is "$u-b" Member && in_group $u /il-flat && pass "K5. $u: both objects are Member and the person is in /il-flat" || fail "K5. $u: $(gm_phase $u-a) $(gm_phase $u-b)"
  kc -n $NS delete $GM "$u-a" "$u-b" --wait=false >/dev/null
  until_cmd 120 5 eval "gm_gone $u-a && gm_gone $u-b" && pass "K5. $u: both objects released" || fail "K5. $u: stuck: $(kc -n $NS get $GM -o name | tr '\n' ' ')"
  in_group $u /il-flat && fail "K5. $u is still in /il-flat after BOTH objects were deleted" || pass "K5. $u left the group: both deleted at the same moment, the person leaves"
  kog_gone "$u-a" && kog_gone "$u-b" && pass "K5. $u: both KOG objects are gone" || fail "K5. $u: a KOG object remains"
done

ul_deactivate() { # ul_deactivate NAME USERNAME
  kc apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: $1
spec:
  username: $2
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
}
# usernames with a dot and with an @, by username with expectedUserId, up to Member and away again; the object name,
# the label and the events must be able to hold such a name
for pair in "dotname il.dot.user" "atname il-at@example.com" "atlabel il-at2@example.com"; do
  set -- $pair; GN=$1; UN=$2; UID_=$(uid_of "$UN")
  [ -n "$UID_" ] || { fail "K6. fixture $UN missing"; continue; }
  # a username with an @ cannot be a label value: it is applied WITHOUT the label and the controller sets its own bounded form
  # atlabel: no expectedUserId and no accountId, the only link of the object to the person is the bounded label and its annotation
  k6_id() { if [ "$GN" = atlabel ]; then cat; else sed "s|^  group:|  expectedUserId: \"$UID_\"\n  group:|"; fi; }
  k6_label() { if [ "$GN" != dotname ]; then sed '/identity.krateo.io\/user:/d;/^  labels:$/d'; else cat; fi; }
  gm_path_yaml "n-$GN" $NS "$UN" /org-b/dev | k6_label | k6_id | kc apply -f - > $W/k6.out 2>&1 && pass "K6. $UN: a membership by username with expectedUserId is admitted" || { fail "K6. $UN refused: $(cat $W/k6.out)"; continue; }
  until_cmd 72 5 phase_is "n-$GN" Member && in_group "$UN" /org-b/dev && pass "K6. $UN: Member, and in /org-b/dev (read from Keycloak)" || fail "K6. $UN: $(gm_phase n-$GN): $(gm_field n-$GN '.status.conditions[?(@.type=="Ready")].message')"
  expect "$(gm_field n-$GN .status.userId)" "$UID_" "K6. $UN: status.userId is its id"
  expect "$(gm_field n-$GN .status.username)" "$UN" "K6. $UN: status.username holds the name"
  until_cmd 24 5 eval '[ -n "$(gm_label n-$GN)" ]'
  echo "K6. $UN: label=$(gm_label n-$GN) annotation=$(kc -n $NS get $GM n-$GN -o jsonpath='{.metadata.annotations.identity\.krateo\.io/username}')"
  [ -n "$(gm_label n-$GN)" ] && pass "K6. $UN: the user label is set (a form the label can hold)" || fail "K6. $UN: no user label"
  kc -n $NS get events --field-selector involvedObject.name=n-$GN -o json | jq -r '.items[] | .reason + ": " + .message' | head -5
  if [ "$GN" != dotname ]; then
    # the leaver finds this object all the same: atname by the id it declares and by its bounded label form; atlabel by the bounded label form alone
    ul_deactivate "k6-$GN" "$UN"
    until_cmd 120 5 gm_gone "n-$GN" && pass "K6. $UN: a UserLifecycle that deactivates the person deletes this membership" || fail "K6. n-$GN remains after the person left"
  else
    kc -n $NS delete $GM "n-$GN" --wait=false >/dev/null; until_cmd 120 5 gm_gone "n-$GN" && pass "K6. $UN: deleted" || fail "K6. n-$GN stuck"
  fi
  in_group "$UN" /org-b/dev && fail "K6. $UN is still in the group" || pass "K6. $UN left the group"
done

step "r. two people whose names differ only in a dot: the one who leaves loses their membership, the other one's stays"
# rs.alpha / rsalpha and rs.beta / rsbeta differ only in a dot. Arm 1: the leaver's membership is by account id, the other
# person's by username with expectedUserId. Arm 2: both are by username with expectedUserId. The control is a membership of
# the leaver's own username with the user label and no id: the search must still find what the label finds.
gm_expected_yaml() { gm_path_yaml "$1" $NS "$2" "$4" | sed "s|^  group:|  expectedUserId: \"$3\"\n  group:|"; }
RA_ID=$(uid_of rs.alpha); RB_ID=$(uid_of rs.beta); OA_ID=$(uid_of rsalpha); OB_ID=$(uid_of rsbeta)
for v in "$RA_ID" "$RB_ID" "$OA_ID" "$OB_ID"; do [ -n "$v" ] || fatal "R7. a fixture user is missing"; done
gm_id_yaml r7-a-leaver $NS "$RA_ID" /org-a/dev | kc apply -f - >/dev/null
gm_expected_yaml r7-a-other rsalpha "$OA_ID" /org-a/dev | kc apply -f - >/dev/null
gm_expected_yaml r7-b-leaver rs.beta "$RB_ID" /org-b/dev | kc apply -f - >/dev/null
gm_expected_yaml r7-b-other rsbeta "$OB_ID" /org-b/dev | kc apply -f - >/dev/null
gm_path_yaml r7-b-label $NS rs.beta /il-flat | kc apply -f - >/dev/null
for o in r7-a-leaver r7-a-other r7-b-leaver r7-b-other r7-b-label; do
  until_cmd 72 5 phase_is $o Member && pass "R7. $o is Member" || fail "R7. $o: $(gm_phase $o)"
done
in_group rs.alpha /org-a/dev && in_group rsalpha /org-a/dev && in_group rs.beta /org-b/dev && in_group rsbeta /org-b/dev && pass "R7. all four people are in their groups (read from Keycloak)" || fail "R7. precondition: $(held rs.alpha) $(held rsalpha) $(held rs.beta) $(held rsbeta)"
echo "R7. labels: leaver-a=$(gm_label r7-a-leaver) other-a=$(gm_label r7-a-other) leaver-b=$(gm_label r7-b-leaver) other-b=$(gm_label r7-b-other)"
ul_deactivate r7-alpha rs.alpha; ul_deactivate r7-beta rs.beta
r7_done() { ! in_group rs.alpha /org-a/dev && ! in_group rs.beta /org-b/dev && ! in_group rs.beta /il-flat; }
until_cmd 120 5 r7_done && pass "R7. both leavers are out of their groups" || fail "R7. leavers still hold $(held rs.alpha) $(held rs.beta)"
for o in r7-a-leaver r7-b-leaver r7-b-label; do until_cmd 60 5 gm_gone $o && pass "R7. the leaver's membership $o was deleted" || fail "R7. $o remains"; done
for o in r7-a-other r7-b-other; do
  gm_gone $o && fail "R7. $o, the other person's membership, was deleted" || pass "R7. $o, the other person's membership, stays"
done
in_group rsalpha /org-a/dev && in_group rsbeta /org-b/dev && pass "R7. the other people are still in their groups" || fail "R7. the other people lost a group: $(held rsalpha) $(held rsbeta)"
expect "$(gm_phase r7-a-other)" Member "R7. the other person's membership is still Member (arm 1)"
expect "$(gm_phase r7-b-other)" Member "R7. the other person's membership is still Member (arm 2)"

step "e3. a declared membership of a person who left is listed with its declaration, and is given back when it is declared again"
helm upgrade il "$W/identity-lifecycle" -n $NS --reuse-values --set userLifecycle.providerGroups.enabled=true --wait --timeout 5m > $W/e3.log 2>&1 \
  && pass "E3. providerGroups on" || fail "E3. upgrade: $(tail -3 $W/e3.log)"
expect "$(mk_user il-back)" 201 "E3. the account il-back is made"
declare_back() { gm_path_yaml bk-a $NS il-back /org-a/dev | kc apply -f - >/dev/null; }
declare_back
until_cmd 72 5 in_group il-back /org-a/dev && pass "E3. before: il-back is in /org-a/dev" || fail "E3. il-back not in /org-a/dev"
bk() { kc get userlifecycles.identity.krateo.io il-back -o json | jq -r "$1"; }
kc apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: il-back
spec:
  username: il-back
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
bk_noted() { [ "$(bk '[.status.removedGroups.items[]? | select(.path == "/org-a/dev" and .removedAt != null and ((.declaredBy // "") | test("bk-a")))] | length')" = 1 ]; }
until_cmd 120 5 bk_noted && pass "E3. listed, with what declares it, and dated" || fail "E3. $(bk .status.removedGroups)"
until_cmd 60 5 gm_gone bk-a && pass "E3. the declared membership is deleted" || fail "E3. bk-a remains"
in_group il-back /org-a/dev && fail "E3. il-back is still in /org-a/dev" || pass "E3. il-back is out of /org-a/dev"
kc patch userlifecycles.identity.krateo.io il-back --type merge -p '{"spec":{"state":"Active"}}' >/dev/null
until_cmd 60 5 eval '[ "$(bk .status.phase)" = Active ]' && pass "E3. Active again" || fail "E3. phase $(bk .status.phase)"
sleep 30
in_group il-back /org-a/dev && fail "E3. Active alone put il-back back" || pass "E3. Active alone puts nobody back"
declare_back
until_cmd 72 5 in_group il-back /org-a/dev && pass "E3. declared again: il-back is back in /org-a/dev" || fail "E3. not back: $(held il-back)"
bk_off() { kc annotate userlifecycles.identity.krateo.io il-back example.com/woken="$(date +%s%N)" --overwrite >/dev/null; [ "$(bk '[.status.removedGroups.items[]? | select(.path == "/org-a/dev")] | length')" = 0 ]; }
until_cmd 24 5 bk_off && pass "E3. the entry is gone from the list" || fail "E3. $(bk .status.removedGroups)"

step "e4. with identityProvider.ownNamespaceSecretOnly on, a client Secret of another namespace is refused and one of the object's own is used"
helm upgrade il "$W/identity-lifecycle" -n $NS --reuse-values --set identityProvider.ownNamespaceSecretOnly=true --wait --timeout 5m > $W/e4.log 2>&1 \
  && pass "E4. the switch is on" || fail "E4. upgrade: $(tail -3 $W/e4.log)"
expect "$(mk_user il-own)" 201 "E4. the account il-own is made"
gm_yaml own-same $NS il-own il-flat | kc apply -f - >/dev/null
until_cmd 72 5 in_group il-own /il-flat && pass "E4. a Secret of the object's own namespace: il-own is in /il-flat" || fail "E4. own namespace: $(held il-own), $(gm_phase own-same)"
expect "$(mk_user il-other)" 201 "E4. the account il-other is made"
gm_yaml own-other il-members il-other il-flat | kc apply -f - >/dev/null
e4_reason() { kc -n il-members get $GM own-other -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}/{.status.conditions[?(@.type=="Ready")].reason}'; }
until_cmd 24 5 eval '[ "$(e4_reason)" = False/SecretNamespaceNotAllowed ]' && pass "E4. a Secret of another namespace: Ready False, SecretNamespaceNotAllowed" || fail "E4. other namespace: $(e4_reason)"
in_group il-other /il-flat && fail "E4. il-other was joined" || pass "E4. il-other is not joined"
helm upgrade il "$W/identity-lifecycle" -n $NS --reuse-values --set identityProvider.ownNamespaceSecretOnly=false --wait --timeout 5m > $W/e4b.log 2>&1 \
  && pass "E4. the switch is off again" || fail "E4. upgrade back: $(tail -3 $W/e4b.log)"
kc -n il-members delete $GM own-other --wait=false >/dev/null
kc -n $NS delete $GM own-same --wait=false >/dev/null

step "e5. a new UserLifecycle that is Active on a disabled account says so and leaves it disabled"
expect "$(api POST /users -d '{"username":"il-off","enabled":false}' -o /dev/null -w '%{http_code}')" 201 "E5. the disabled account il-off is made"
kc apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: il-off
spec:
  username: il-off
  state: Active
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
e5_cond() { kc get userlifecycles.identity.krateo.io il-off -o jsonpath='{.status.conditions[?(@.type=="AccountEnabled")].status}/{.status.conditions[?(@.type=="AccountEnabled")].reason}'; }
until_cmd 24 5 eval '[ "$(e5_cond)" = False/AccountDisabled ]' && pass "E5. AccountEnabled is False, AccountDisabled" || fail "E5. $(e5_cond)"
sleep 20
expect "$(user_enabled il-off)" false "E5. the account stays disabled"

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
