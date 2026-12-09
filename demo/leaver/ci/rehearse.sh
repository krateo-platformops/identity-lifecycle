#!/usr/bin/env bash
# CI rehearsal of the leaver demo on a throwaway kind cluster. Installs the demo's stack at its versions
# (Keycloak 26.6.3 via the keycloak chart 0.4.2, keycloak-config-kog 0.16.0, oasgen-provider 0.98.0,
# krateo-keycloak-realm 0.7.5 with the identity-lifecycle client, identity-lifecycle 0.6.3 with OTLP export to a
# file-sink collector), then runs the demo's own run.sh end to end: apply, session, check-before, leave,
# check-after, params, the audit records, a settle check, cleanup and a realm-side verification.
#
#   ci/rehearse.sh
#
# IL_VERSION installs the PUBLISHED identity-lifecycle and identity-lifecycle-crds charts of that version from the registry.
# Env: KOG_VERSION (0.16.0), OASGEN_VERSION (0.98.0), IL_VERSION (0.6.3), REALM_VERSION (0.7.5), SNOWPLOW_VERSION
# (1.12.90), AUTHN_VERSION (0.61.0), KC_CHART_VERSION (0.4.2: Keycloak is that chart's default image), OUT (./out).
# Needs kind, kubectl, helm, jq, openssl, curl, docker. Every credential is generated inside the cluster; nothing
# here prints one. The stack install follows krateo-blueprints/keycloak-provider-kog demo/stepup-ladder-krateo.
set -uo pipefail
DEMO=$(cd "$(dirname "$0")/.." && pwd)
NAME=leaver-rehearsal
# Env also: IDENTITY_ARM=1 lists a test identity resource (4 audit records) instead of the demo shape (3).
OUT=$(mkdir -p "${OUT:-./out}" && cd "${OUT:-./out}" && pwd)
WK=$(mktemp -d); KCFG=$(mktemp)
export HELM_CONFIG_HOME=$WK/helm/config HELM_CACHE_HOME=$WK/helm/cache HELM_DATA_HOME=$WK/helm/data
kc() { kubectl --kubeconfig "$KCFG" "$@"; }
hm() { helm --kubeconfig "$KCFG" "$@"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
KC_URL=http://keycloak-service.keycloak-system.svc.cluster.local:8080
AUTHN_URL=http://authn.krateo-system.svc.cluster.local:8082
IDARM=${IDENTITY_ARM:-0}
CONFLICT=${CONFLICT_ARM:-0}
KOGV=${KOG_VERSION:-0.16.0} ILV=${IL_VERSION:-0.6.3} REALMV=${REALM_VERSION:-0.7.5} OASGENV=${OASGEN_VERSION:-0.98.0} SNOWV=${SNOWPLOW_VERSION:-1.12.90} AUTHNV=${AUTHN_VERSION:-0.61.0} KCCHARTV=${KC_CHART_VERSION:-0.4.2}
cleanup() {
  rc=$?
  echo "== cleanup rc=$rc $(now)"
  if [ $rc != 0 ] && [ -s "$KCFG" ]; then
    kc get pods -A -o wide > $OUT/diag-pods.txt 2>&1
    kc get events -A --sort-by=.lastTimestamp 2>&1 | tail -150 > $OUT/diag-events.txt
    kc get pods -A -o json 2>/dev/null | jq -r '.items[]|.metadata.namespace as $ns|.metadata.name as $n|(.status.containerStatuses // [])[]|select(.restartCount>0 or (.lastState.terminated.reason // "") != "")|[$ns,$n,.name,(.restartCount|tostring),(.lastState.terminated.reason // "-")]|@tsv' > $OUT/diag-restarts-oom.tsv
    kc -n keycloak-system logs deploy/keycloak-operator --tail=80 > $OUT/diag-keycloak-operator.log 2>&1
    kc describe pods -A 2>/dev/null | grep -E "^Name:|Warning|OOMKilled|Insufficient|FailedScheduling" > $OUT/diag-describe-warnings.txt
  fi
  for ns in krateo-system keycloak-system; do
    kc -n $ns get pods -o wide > $OUT/final-pods-$ns.txt 2>&1
  done
  kc -n krateo-system logs deploy/authn --tail=300 > $OUT/authn.log 2>&1
  kc -n krateo-system logs deploy/oasgen-provider --tail=300 > $OUT/oasgen.log 2>&1
  kind delete cluster --name $NAME --kubeconfig "$KCFG" 2>&1 | tail -2
  echo "kind clusters now: [$(kind get clusters 2>&1 | tr '\n' ' ')]"
  echo "containers named $NAME: [$(docker ps -a --filter name=$NAME --format '{{.Names}}')]"
  df -h / | tail -1
  rm -f "$KCFG"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
waitfor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 5; done; return 1; }

echo "start $(now) load: $(uptime); kind $(kind version); helm $(helm version --short)"
kind get clusters 2>&1 | grep -qx "$NAME" && { echo "cluster $NAME exists, refusing"; exit 3; }
kind create cluster --name $NAME --kubeconfig "$KCFG" --wait 180s || exit 1
[ "$(kc config current-context)" = "kind-$NAME" ] || { echo "wrong context"; exit 2; }

step "pull charts"
mkdir -p $WK/pull && cd $WK/pull
: > $OUT/versions.txt
pull() { hm pull "$1" --version "$2" > $WK/pull.log 2>&1 || { fail "pull $1"; cat $WK/pull.log; exit 1; }; echo "$1 $2 $(grep -i '^Digest' $WK/pull.log)" | tee -a $OUT/versions.txt; }
P=oci://ghcr.io/krateo-platformops/charts
pull $P/oasgen-provider-crds $OASGENV; pull $P/oasgen-provider $OASGENV
pull $P/authn-crds $AUTHNV; pull $P/authn $AUTHNV
pull $P/snowplow-crds $SNOWV; pull $P/snowplow $SNOWV
pull oci://ghcr.io/krateo-blueprints/charts/keycloak-config-kog $KOGV
pull oci://ghcr.io/krateo-blueprints/charts/krateo-keycloak-realm $REALMV
pull oci://ghcr.io/krateo-blueprints/charts/keycloak-operator $KCCHARTV
pull oci://ghcr.io/krateo-blueprints/charts/keycloak $KCCHARTV
pull $P/identity-lifecycle-crds $ILV; pull $P/identity-lifecycle $ILV
pull oci://ghcr.io/external-secrets/charts/external-secrets 2.15.0

step "namespaces, ESO"
kc create ns krateo-system >/dev/null; kc create ns keycloak-system >/dev/null
hm install external-secrets ./external-secrets-2.15.0.tgz -n external-secrets --create-namespace --set installCRDs=true --wait --timeout 8m > $WK/eso.log 2>&1 \
  && pass "external-secrets 2.15.0" || { fail "ESO"; tail -20 $WK/eso.log; exit 1; }

step "Postgres + Keycloak $KCCHARTV (operator + keycloak charts)"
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
# The chart's startupProbe failureThreshold (3) is tight for a small node; watchNamespaces defaults to krateo-system.
hm install keycloak-operator ./keycloak-operator-$KCCHARTV.tgz -n keycloak-system --set watchNamespaces=keycloak-system --set startupProbe.failureThreshold=60 > $WK/kcop.log 2>&1 && pass "keycloak-operator chart" || { fail "kc operator"; tail $WK/kcop.log; exit 1; }
KCIMG=$(hm show values ./keycloak-operator-$KCCHARTV.tgz | grep -E '^keycloakImage:' | awk '{print $2}')
echo "Keycloak default image of chart keycloak-operator $KCCHARTV: $KCIMG" | tee -a $OUT/versions.txt
OPDEP=deploy/keycloak-operator
kc -n keycloak-system rollout status $OPDEP --timeout=600s >/dev/null && pass "keycloak operator Ready" || { fail "operator not Ready"; kc -n keycloak-system get pods; exit 1; }
hm install keycloak ./keycloak-$KCCHARTV.tgz -n keycloak-system \
  --set keycloak.hostname=https://keycloak.example.com --set keycloak.ingress.enabled=false \
  --set db.provider=external --set db.host=keycloak-postgres --set db.secret.create=false --set db.secret.name=keycloak-db > $WK/kc.log 2>&1 \
  && pass "keycloak chart $KCCHARTV" || { fail "keycloak chart"; tail -20 $WK/kc.log; exit 1; }
waitfor 240 kc -n keycloak-system wait --for=condition=Ready keycloak/keycloak --timeout=5s && pass "Keycloak CR Ready" || { fail "Keycloak not Ready"; kc -n keycloak-system get pods,keycloak; exit 1; }
kc -n keycloak-system get pods -o json | jq -r '.items[]|.metadata.name as $n|.status.containerStatuses[]?|[$n,.image,.imageID]|@tsv' | tee -a $OUT/versions.txt

step "authn $AUTHNV, snowplow $SNOWV, oasgen-provider $OASGENV"
openssl genrsa 2048 2>/dev/null | kc -n krateo-system create secret generic authn-jwt-signing-key --from-file=private.pem=/dev/stdin >/dev/null
hm install authn-crds ./authn-crds-$AUTHNV.tgz -n krateo-system --wait > $WK/a1.log 2>&1 && pass "authn-crds" || { fail "authn-crds"; tail $WK/a1.log; exit 1; }
hm install authn ./authn-$AUTHNV.tgz -n krateo-system > $WK/a2.log 2>&1 && pass "authn chart" || { fail "authn chart"; tail $WK/a2.log; exit 1; }
kc -n krateo-system patch deploy authn --type json -p '[{"op":"add","path":"/spec/template/spec/containers/0/livenessProbe/initialDelaySeconds","value":90}]' >/dev/null 2>&1 || echo "(authn liveness patch n/a)"
kc -n krateo-system rollout status deploy/authn --timeout=600s >/dev/null && pass "authn Ready" || { fail "authn not Ready"; kc -n krateo-system get pods; kc -n krateo-system logs deploy/authn --tail=40; exit 1; }
hm install snowplow-crds ./snowplow-crds-$SNOWV.tgz -n krateo-system --wait > $WK/s1.log 2>&1 && pass "snowplow-crds" || { fail "snowplow-crds"; tail $WK/s1.log; exit 1; }
hm install snowplow ./snowplow-$SNOWV.tgz -n krateo-system --set service.type=ClusterIP \
  --set resources.limits.cpu=2 --set resources.limits.memory=2Gi --set resources.requests.cpu=1 --set resources.requests.memory=512Mi > $WK/s2.log 2>&1 \
  && pass "snowplow chart" || { fail "snowplow chart"; tail $WK/s2.log; exit 1; }
kc -n krateo-system rollout status deploy/snowplow --timeout=900s >/dev/null && pass "snowplow Ready" || { fail "snowplow not Ready"; kc -n krateo-system get pods; kc -n krateo-system logs deploy/snowplow --tail=40; exit 1; }
cat > $WK/oasgen-values.yaml <<YAML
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
hm install oasgen-provider-crds ./oasgen-provider-crds-$OASGENV.tgz -n krateo-system --wait > $WK/o1.log 2>&1 && pass "oasgen-provider-crds" || { fail "oasgen crds"; tail $WK/o1.log; exit 1; }
hm install oasgen-provider ./oasgen-provider-$OASGENV.tgz -n krateo-system -f $WK/oasgen-values.yaml --wait --timeout 10m > $WK/o2.log 2>&1 && pass "oasgen-provider" || { fail "oasgen"; tail $WK/o2.log; exit 1; }

step "keycloak-config-kog $KOGV, krateo-keycloak-realm $REALMV"
hm install keycloak-config-kog ./keycloak-config-kog-$KOGV.tgz -n krateo-system \
  --set keycloak.baseUrl=$KC_URL --set auth.bootstrap.enabled=true --set auth.bootstrap.namespace=keycloak-system > $WK/k1.log 2>&1 \
  && pass "keycloak-config-kog $KOGV" || { fail "KOG chart"; tail -20 $WK/k1.log; exit 1; }
waitfor 120 kc -n krateo-system get secret keycloak-admin-token && pass "admin token Secret exists (ESO)" || { fail "ESO did not mint keycloak-admin-token"; kc -n krateo-system get externalsecret,secretstore; exit 1; }
waitfor 180 kc -n krateo-system wait --for=condition=Ready restdefinition --all --timeout=5s && pass "every RestDefinition Ready" || { fail "RDs not Ready"; kc -n krateo-system get restdefinitions; }
waitfor 60 kc -n krateo-system wait --for=condition=Ready pods --all --timeout=5s || kc -n krateo-system get pods
cat > $WK/realm-values.yaml <<'YAML'
oidcConfig:
  enabled: false
parentClient:
  enabled: false
identityLifecycle:
  enabled: true
YAML
hm install krateo-keycloak-realm ./krateo-keycloak-realm-$REALMV.tgz -n krateo-system -f $WK/realm-values.yaml > $WK/r1.log 2>&1 \
  && pass "krateo-keycloak-realm $REALMV" || { fail "realm chart"; tail -20 $WK/r1.log; exit 1; }
realm_diag() {
  kc -n krateo-system get keycloakrealm,keycloakclient,keycloakserviceaccountrolemapping -o json 2>&1 \
    | jq -r '.items[]? | "\(.kind)/\(.metadata.name): \([.status.conditions[]? | "\(.type)=\(.status) \(.reason // "") \(.message // "")"] | join(" | "))"' > $OUT/diag-crs.txt 2>&1
  cat $OUT/diag-crs.txt
  for c in realm client serviceaccountrolemapping; do
    kc -n krateo-system logs deploy/keycloak-config-kog-$c-controller --tail=40 > $OUT/diag-$c-controller.log 2>&1
    echo "--- $c controller (last 15 lines)"; tail -15 $OUT/diag-$c-controller.log | cut -c1-400
  done
}
waitfor 36 kc -n krateo-system wait --for=condition=Ready keycloakrealm/krateo --timeout=5s && pass "realm CR Ready" || { fail "realm CR not Ready"; realm_diag; exit 1; }
kc -n krateo-system get keycloakrealm,keycloakclient,keycloakgroup 2>&1 | tee $OUT/realm-chart-crs.txt
kc -n krateo-system get pods -o json | jq -r '.items[]|.metadata.name as $n|.status.containerStatuses[]?|[$n,.image,.imageID]|@tsv' >> $OUT/versions.txt


step "identity-lifecycle client in realm krateo (realm chart identityLifecycle.enabled)"
waitfor 36 kc -n krateo-system wait --for=condition=Ready keycloakclient/krateo-identity-lifecycle --timeout=5s && pass "realm chart clients Ready" || { fail "clients not Ready"; realm_diag; exit 1; }
waitfor 36 kc -n krateo-system wait --for=condition=Ready keycloakserviceaccountrolemapping/krateo-identity-lifecycle-roles --timeout=5s && pass "service account role mapping Ready" || { fail "role mapping not Ready"; realm_diag; exit 1; }
kc -n krateo-system get secret identity-lifecycle-idp >/dev/null 2>&1 && pass "Secret identity-lifecycle-idp exists" || { fail "Secret identity-lifecycle-idp missing"; exit 1; }

step "OTLP sink: an OpenTelemetry Collector (OTLP/HTTP in, file out) in namespace otel-sink"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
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

step "identity-lifecycle $ILV (demo's shape: identityProvider.secretNamespaces krateo-system, no identityResources)"
hm install il-crds ./identity-lifecycle-crds-$ILV.tgz -n krateo-system --wait --timeout 2m > $WK/il1.log 2>&1 && pass "identity-lifecycle-crds $ILV" || { fail "IL crds"; tail $WK/il1.log; exit 1; }
cat > $WK/il-values.yaml <<'YAML'
identityProvider:
  secretNamespaces:
    - krateo-system
controller:
  pollInterval: 15s
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.otel-sink.svc:4318
YAML
if [ "$IDARM" = 1 ]; then
  # The 4-record arm: the chart grants the controller delete on a test identity resource kind.
  cat >> $WK/il-values.yaml <<'YAML'
identityResources:
  - apiGroup: e2e.krateo.io
    resources:
      - grants
YAML
  kc apply -f - >/dev/null <<'YAML'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: grants.e2e.krateo.io
spec:
  group: e2e.krateo.io
  scope: Namespaced
  names:
    kind: Grant
    listKind: GrantList
    plural: grants
    singular: grant
  versions:
    - name: v1alpha1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          x-kubernetes-preserve-unknown-fields: true
YAML
  kc wait --for=condition=Established crd/grants.e2e.krateo.io --timeout=60s >/dev/null && pass "test identity CRD grants.e2e.krateo.io (identity-resource arm only)"
  export IDENTITY_RESOURCE=e2e.krateo.io/v1alpha1/grants
fi
hm install il ./identity-lifecycle-$ILV.tgz -n krateo-system -f $WK/il-values.yaml --wait --timeout 5m > $WK/il2.log 2>&1 \
  && pass "identity-lifecycle $ILV" || { fail "IL chart"; tail -20 $WK/il2.log; kc -n krateo-system logs deploy/identity-lifecycle-controller --tail=40; exit 1; }

step "DEMO SET: apply, session, check-before"
cd "$DEMO"
RS() { ./run.sh --kubeconfig "$KCFG" --context "kind-$NAME" --yes "$@"; }
export KC_INTERNAL_URL=$KC_URL IL_IDP_BASE_URL=$KC_URL KC_ISSUER=https://keycloak.example.com/realms/krateo
step "planted controls: a persona-like KeycloakUser WITHOUT the demo label, next to the realm chart's keycloak-admin Configuration"
kc -n krateo-system apply -f - >/dev/null <<'YAML'
apiVersion: keycloak.ogen.krateo.io/v1
kind: KeycloakUser
metadata:
  name: persona-control
  namespace: krateo-system
spec:
  configurationRef:
    name: keycloak-admin
    namespace: krateo-system
  realm: krateo
  username: persona-control
  enabled: true
  emailVerified: true
  firstName: Persona
  lastName: Control
  email: persona-control@example.invalid
YAML
kc -n krateo-system wait --for=condition=Ready keycloakusers.keycloak.ogen.krateo.io/persona-control --timeout=12m >/dev/null && pass "persona-control Ready" || { fail "persona-control not Ready"; exit 1; }
snap() { kc -n krateo-system get "$1" "$2" -o json | jq -r '"uid=\(.metadata.uid) generation=\(.metadata.generation) resourceVersion=\(.metadata.resourceVersion)"'; }
PERSONA_BEFORE="$(snap keycloakusers.keycloak.ogen.krateo.io persona-control)"
CONFIG_BEFORE="$(snap keycloakuserconfigurations.keycloak.ogen.krateo.io keycloak-admin)"
echo "persona-control before: $PERSONA_BEFORE"; echo "keycloak-admin configuration before: $CONFIG_BEFORE"
# The refusal guard: an object of the run's own name that lacks the label makes apply refuse, creating nothing.
kc -n krateo-system create secret generic leaver-target-user --from-literal=x=y >/dev/null
if RS apply > $OUT/refusal.log 2>&1; then fail "apply did not refuse with an unlabelled leaver-target-user Secret"; else pass "apply refuses when an own-named object lacks the label"; fi
grep -q "REFUSING" $OUT/refusal.log && pass "refusal message printed" || fail "no refusal message"
[ -z "$(kc get namespace leaver-test -o name 2>/dev/null)" ] && pass "the refused apply created nothing (no namespace leaver-test)" || fail "namespace leaver-test exists after a refused apply"
kc -n krateo-system delete secret leaver-target-user >/dev/null
# no implicit cluster: without a kubeconfig, or without a context, run.sh refuses before any kubectl call
if env -u KUBECONFIG ./run.sh --context "kind-$NAME" --yes precheck >/dev/null 2>&1; then fail "run.sh ran without a kubeconfig"; else pass "run.sh refuses without a kubeconfig"; fi
if env -u CONTEXT ./run.sh --kubeconfig "$KCFG" --yes precheck >/dev/null 2>&1; then fail "run.sh ran without a context"; else pass "run.sh refuses without a context"; fi
[ "$CONFLICT" = 1 ] && export DECLARE_ENABLED=1
if IL_ROLE_PREFIX=nonexistent RS precheck >/dev/null 2>&1; then fail "precheck passed with no such Role"; else pass "precheck refuses when the Role is absent"; fi
RS precheck 2>&1 | tee $OUT/precheck.log; [ "${PIPESTATUS[0]}" = 0 ] && pass "precheck ok on this IL install" || fail "precheck"
# Read-only timeline of the apply (kubectl get only; no wait or verdict depends on it): every keycloak-config-kog
# RestDefinition Ready-condition transition (reason, message cut to 200 chars), and the creation time of the
# Roles/RoleBindings oasgen-provider writes for secretRef grants (names end in -secretrefs; auth-secret grants too),
# polled every 5 s while apply runs. A final pass records each CR's creationTimestamp, Ready time and the Secret
# NAMES it references (never a value).
TL=$OUT/rbac-timeline.log; : > $TL
tl_snapshot() {
  kc get restdefinitions.ogen.krateo.io -A -o json 2>/dev/null | jq -r '.items[]? | "RD \(.metadata.name) Ready=\([.status.conditions[]? | select(.type=="Ready") | "\(.status) \(.reason // "") \((.message // "")[0:200])"] | join(" | "))"' 2>/dev/null
  kc get roles,rolebindings -A -o json 2>/dev/null | jq -r '.items[]? | select(.metadata.name | test("secret")) | "RBAC \(.kind) \(.metadata.namespace)/\(.metadata.name) created=\(.metadata.creationTimestamp)"' 2>/dev/null
}
tl_poll() {
  : > $WK/tl.prev
  while [ -f $WK/tl.run ]; do
    tl_snapshot | sort > $WK/tl.cur
    comm -13 $WK/tl.prev $WK/tl.cur | while IFS= read -r l; do echo "$(now) $l"; done >> $TL
    cp $WK/tl.cur $WK/tl.prev
    sleep 5
  done
}
touch $WK/tl.run; tl_poll & TLPID=$!
RS apply 2>&1 | tee $OUT/apply.log; [ "${PIPESTATUS[0]}" = 0 ] && pass "run.sh apply" || { fail "run.sh apply"; kc -n krateo-system get keycloakuser,keycloakclient -o wide; exit 1; }
rm -f $WK/tl.run; wait $TLPID 2>/dev/null
{
  echo "--- final $(now): creation, Ready time and referenced Secret names (names only)"
  kc -n krateo-system get keycloakusers.keycloak.ogen.krateo.io,keycloakclients.keycloak.ogen.krateo.io -l app.kubernetes.io/part-of=leaver-demo -o json 2>/dev/null \
    | jq -r '.items[]? | "\(.kind)/\(.metadata.name) created=\(.metadata.creationTimestamp) ready=\([.status.conditions[]? | select(.type=="Ready") | "\(.status)@\(.lastTransitionTime)"] | join(",")) secretNames=\([.. | objects | (.valueSecretRef?, .clientSecretRef?) | select(. != null) | .name] | unique | join(","))"'
  tl_snapshot | sort
} >> $TL 2>&1 || true
echo "--- rbac timeline"; cat $TL | cut -c1-400
if [ "$IDARM" = 1 ]; then
  for u in leaver-target leaver-control; do
    kc -n leaver-test apply -f - >/dev/null <<YAML
apiVersion: e2e.krateo.io/v1alpha1
kind: Grant
metadata:
  name: $u
  labels:
    identity.krateo.io/user: $u
    app.kubernetes.io/part-of: leaver-demo
YAML
  done
fi
RS session 2>&1 | tee $OUT/session.log; [ "${PIPESTATUS[0]}" = 0 ] && pass "run.sh session" || { fail "run.sh session"; exit 1; }
[ "$(grep -c '^session opened for' $OUT/session.log)" = 2 ] && pass "two sessions opened" || fail "sessions opened: $(grep -c '^session opened for' $OUT/session.log)"
RS check-before 2>&1 | tee $OUT/check-before.log; [ "${PIPESTATUS[0]}" = 0 ] && pass "check-before" || fail "check-before"

step "DEMO SET: leave, check-after"
RS leave 2>&1 | tee $OUT/leave.log; [ "${PIPESTATUS[0]}" = 0 ] && pass "run.sh leave" || fail "run.sh leave"
audit_records() {
  kc -n otel-sink exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {t: (.timeUnixNano // ""), raw: tostring, a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})}]'
}
kc_user_enabled() { # <username>: enabled flag as Keycloak reports it (reader client, CI shell only)
  local sec tok; sec=$(kc -n krateo-system get secret leaver-reader-client -o jsonpath='{.data.secret}' | base64 -d)
  tok=$(curl -sf http://localhost:18080/realms/krateo/protocol/openid-connect/token -d grant_type=client_credentials -d client_id=leaver-reader --data-urlencode "client_secret=$sec" | jq -r .access_token)
  curl -sf -H "Authorization: Bearer $tok" "http://localhost:18080/admin/realms/krateo/users?username=$1&exact=true" | jq -r '.[0].enabled'
}
assert_planted() { # <when>: the planted controls are untouched (uid and generation; resourceVersion printed, status writes may move it)
  local now_p now_c u
  now_p="$(snap keycloakusers.keycloak.ogen.krateo.io persona-control)"; now_c="$(snap keycloakuserconfigurations.keycloak.ogen.krateo.io keycloak-admin)"
  echo "persona-control $1: $now_p"; echo "keycloak-admin configuration $1: $now_c"
  [ "$(echo "$now_p" | cut -d' ' -f1,2)" = "$(echo "$PERSONA_BEFORE" | cut -d' ' -f1,2)" ] && pass "persona-control uid and generation unchanged $1" || fail "persona-control changed $1"
  [ "$(echo "$now_c" | cut -d' ' -f1,2)" = "$(echo "$CONFIG_BEFORE" | cut -d' ' -f1,2)" ] && pass "keycloak-admin configuration uid and generation unchanged $1" || fail "keycloak-admin configuration changed $1"
}
kc_enabled() { # enabled flag of the target as Keycloak reports it (read with the reader client; CI shell only)
  local sec tok; sec=$(kc -n krateo-system get secret leaver-reader-client -o jsonpath='{.data.secret}' | base64 -d)
  tok=$(curl -sf http://localhost:18080/realms/krateo/protocol/openid-connect/token -d grant_type=client_credentials -d client_id=leaver-reader --data-urlencode "client_secret=$sec" | jq -r .access_token)
  curl -sf -H "Authorization: Bearer $tok" "http://localhost:18080/admin/realms/krateo/users?username=leaver-target&exact=true" | jq -r '.[0].enabled'
}
kc -n keycloak-system port-forward svc/keycloak-service 18080:8080 >/dev/null 2>&1 & PF=$!
waitfor 20 curl -sf -o /dev/null http://localhost:18080/realms/master
if [ "$CONFLICT" = 1 ]; then
  step "CONFLICT arm: enabled: true is declared on the target; does keycloak-config-kog re-enable the deactivated account?"
  seen=""; : > $OUT/conflict-timeline.txt
  for _ in $(seq 1 60); do
    v=$(kc_enabled); echo "$(now) target enabled=$v" | tee -a $OUT/conflict-timeline.txt
    [ "$v" = true ] && { seen=1; break; }
    sleep 10
  done
  echo "audit records for the target in this arm (informational): $(audit_records | jq '[.[] | select(.a["krateo.audit.affected_user.name"] == "leaver-target")] | length')"
  [ -n "$seen" ] && pass "CONFLICT measured: keycloak-config-kog RE-ENABLED the deactivated target (enabled: true declared)" || fail "CONFLICT not observed: the target stayed disabled for 10 minutes"
else
RS check-after 2>&1 | tee $OUT/check-after.log; [ "${PIPESTATUS[0]}" = 0 ] && pass "check-after" || fail "check-after"
READ_A="$(now) enabled=$(kc_enabled)"
fi
assert_planted "after the leaver"
[ "$(kc_user_enabled persona-control)" = true ] && pass "persona-control still enabled in Keycloak after the leaver" || fail "persona-control enabled changed in Keycloak"
RS params 2>&1 | tee $OUT/params.log
UL_UID=$(sed -n 's/^ul_uid=//p' $OUT/params.log); T0=$(sed -n 's/^t0=//p' $OUT/params.log)
grep -q "^identityProvider_realm=krateo" $OUT/params.log && grep -q "^keycloak_base_url=http" $OUT/params.log && pass "params prints the identityProvider and Keycloak inputs" || fail "params lacks the inputs"
[ -n "$UL_UID" ] && [ -n "$T0" ] && pass "params: ul_uid and t0 read" || fail "params: ul_uid or t0 empty"

if [ "$CONFLICT" != 1 ]; then
step "the audit records the OTel collector received (the part audit consumer reads from the audit store)"
audit_records() {
  kc -n otel-sink exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {t: (.timeUnixNano // ""), raw: tostring, a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})}]'
}
NREC_WAIT=3; [ "$IDARM" = 1 ] && NREC_WAIT=4
AUD="[]"
for _ in $(seq 1 30); do
  AUD="$(audit_records)"
  [ "$(printf '%s' "$AUD" | jq '[.[] | select(.a["krateo.audit.affected_user.name"] == "leaver-target")] | length' 2>/dev/null)" = ${NREC_WAIT:-3} ] && break
  sleep 2
done
printf '%s' "$AUD" | jq -r '.[] | "  action=\(.a["krateo.action"]) outcome=\(.a["krateo.audit.outcome"]) event.name=\(.a["event.name"])"' | tee $OUT/audit-actions.txt
audit_expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
if [ "$IDARM" = 1 ]; then NREC=4; ACTS="deactivate.user revoke.binding revoke.identity session.logout"; else NREC=3; ACTS="deactivate.user revoke.binding session.logout"; fi
echo "expectation: $NREC audit records ($ACTS)"
audit_expect "$(printf '%s' "$AUD" | jq '[.[] | select(.a["krateo.audit.affected_user.name"] == "leaver-target" and .a["event.name"] == "audit")] | length')" $NREC "OTLP: $NREC audit records for leaver-target"
audit_expect "$(printf '%s' "$AUD" | jq -r '[.[] | select(.a["krateo.audit.affected_user.name"] == "leaver-target") | .a["krateo.action"]] | sort | join(" ")')" "$ACTS" "OTLP: the actions are $ACTS"
audit_expect "$(printf '%s' "$AUD" | jq length)" $NREC "OTLP: no other record ($NREC in all)"
if [ "$IDARM" = 1 ]; then
  audit_expect "$(kc -n leaver-test get grants.e2e.krateo.io leaver-target -o name 2>/dev/null)" "" "identity resource of the target deleted"
  audit_expect "$(kc -n leaver-test get grants.e2e.krateo.io leaver-control -o name 2>/dev/null)" "grant.e2e.krateo.io/leaver-control" "identity resource of the control untouched"
fi
audit_expect "$(printf '%s' "$AUD" | jq '[.[] | select(.raw | contains("leaver-control"))] | length')" 0 "OTLP: no record names the control user"
audit_expect "$(printf '%s' "$AUD" | jq -r '[.[] | select(.a["krateo.audit.affected_user.name"] == "leaver-target") | .a["krateo.audit.cause_ref.uid"]] | unique | join(",")')" "$UL_UID" "OTLP: cause_ref.uid is the UserLifecycle uid from run.sh params"

fi
if [ "$CONFLICT" != 1 ]; then
step "KOG does not undo the leaver: the target stays disabled through at least two keycloak-config-kog poll intervals"
# The poll interval is read from the user controller's own log: gaps between its observations of the target.
kc -n krateo-system logs deploy/keycloak-config-kog-user-controller --tail=-1 2>/dev/null | grep '"leaver-target"' | grep -o '"timestamp":"[^"]*"' | cut -d'"' -f4 > $OUT/kog-observe-times.txt
echo "KOG user controller observations of leaver-target so far: $(wc -l < $OUT/kog-observe-times.txt | tr -d ' ')"
sleep 420
kc -n krateo-system logs deploy/keycloak-config-kog-user-controller --tail=-1 2>/dev/null | grep '"leaver-target"' | grep -o '"timestamp":"[^"]*"' | cut -d'"' -f4 > $OUT/kog-observe-times.txt
echo "observations of leaver-target (UTC), from the controller log:"; cat $OUT/kog-observe-times.txt | tail -8
echo "first read (right after the leaver): $READ_A"
READ_B="$(now) enabled=$(kc_enabled)"; echo "second read (7 minutes later):       $READ_B"
case "$READ_A" in *enabled=false) pass "first read: target disabled";; *) fail "first read: $READ_A";; esac
case "$READ_B" in *enabled=false) pass "second read: target still disabled after 7 minutes (at least two poll intervals)";; *) fail "second read: $READ_B";; esac
RS check-after 2>&1 | tee $OUT/check-after-settled.log; [ "${PIPESTATUS[0]}" = 0 ] && pass "check-after still holds after 7 minutes" || fail "check-after after 7 minutes"
fi

step "cleanup via run.sh, then verify in Keycloak itself"
RS cleanup 2>&1 | tee $OUT/cleanup.log; [ "${PIPESTATUS[0]}" = 0 ] && pass "run.sh cleanup (both KeycloakUser CRs gone)" || fail "run.sh cleanup"
grep -q "protected objects unchanged: 2 of 2 recorded" $OUT/cleanup.log && pass "cleanup verified all 2 protected objects (persona-control and the keycloak-admin Configuration)" || fail "cleanup did not verify 2 of 2 protected objects"
assert_planted "after cleanup"
IDS=$(kc -n krateo-system get secret identity-lifecycle-idp -o jsonpath='{.data.clientSecret}' | base64 -d)
ATOK=$(curl -sf http://localhost:18080/realms/krateo/protocol/openid-connect/token -d grant_type=client_credentials -d client_id=identity-lifecycle --data-urlencode "client_secret=$IDS" | jq -r .access_token)
for u in leaver-target leaver-control; do
  n=$(curl -sf -H "Authorization: Bearer $ATOK" "http://localhost:18080/admin/realms/krateo/users?username=$u&exact=true" | jq length)
  [ "$n" = 0 ] && pass "realm user $u is gone" || fail "realm user $u: count '$n'"
done
# The identity-lifecycle client may not list clients (no view-clients, by design), so the test client is checked by
# asking for a token with it: a client that exists answers invalid_grant to a wrong password, one that is gone
# answers invalid_client.
pe=$(curl -sf -H "Authorization: Bearer $ATOK" "http://localhost:18080/admin/realms/krateo/users?username=persona-control&exact=true" | jq -r '.[0].enabled')
[ "$pe" = true ] && pass "persona-control still enabled in Keycloak after cleanup" || fail "persona-control enabled after cleanup: $pe"
cerr=$(curl -s http://localhost:18080/realms/krateo/protocol/openid-connect/token -d grant_type=password -d client_id=leaver-test -d username=leaver-target -d password=wrong | jq -r .error)
[ "$cerr" = invalid_client ] && pass "test client leaver-test is gone (token request: $cerr)" || fail "test client leaver-test: token request answered '$cerr'"
cerr=$(curl -s http://localhost:18080/realms/krateo/protocol/openid-connect/token -d grant_type=client_credentials -d client_id=leaver-reader -d client_secret=wrong | jq -r .error)
[ "$cerr" = invalid_client ] && pass "reader client leaver-reader is gone (token request: $cerr)" || fail "reader client: token request answered '$cerr'"
kill $PF 2>/dev/null
echo "SUMMARY FAILS=$FAILS $(now)"
exit $FAILS
