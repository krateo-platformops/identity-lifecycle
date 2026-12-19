#!/usr/bin/env bash
# AgentClientRequest end to end on a disposable cluster: the charts from this tree and a locally built
# image against a real Keycloak, the keycloak-config-kog chart (KeycloakClientEnablement, >= 0.17.0) on
# oasgen-provider and rest-dynamic-controller, and a real Kyverno. A sibling of e2e-accessrequest.sh
# (which it does not extend: that script is already 1400 lines, and needs authn, an SMTP sink and a
# HubSpot stand-in this feature does not use).
#
#   usage: KUBECONFIG=<disposable cluster> EXPECT_CONTEXT=<its context> \
#          IMAGE=<image already loaded into the cluster, e.g. identity-lifecycle:e2e-acr> \
#          REALM_RENDERED=<file> hack/e2e-agentclientrequest.sh
#
# Required:
#   IMAGE            the identity-lifecycle image under test, present on every node (kind load).
#   REALM_RENDERED   `helm template -n krateo-system` output of the krateo-keycloak-realm chart (origin/main),
#                    ALWAYS rendered with `--api-versions oidc.authn.krateo.io/v1alpha1/OIDCConfig`, with
#                    agentRegistration.enabled=true, identityLifecycle.enabled=true,
#                    mcp.audience=https://e2e.example.invalid/mcp, parentClient.redirectUris=<list> and
#                    oidcConfig.keycloakUrl=<https url>. Its CRs are applied through the KOG, verbatim, except
#                    the kinds that need snowplow or ESO (see step 3).
# Optional:
#   KOG_VERSION      keycloak-config-kog chart version (default 0.17.0, the floor).
#   OASGEN_VERSION   oasgen-provider(-crds) chart version (default 0.91.1, the floor).
#   AUTHN_CRDS_VERSION  authn-crds chart version (default 0.61.0; only its CRDs are installed).
#
# Proves, through the controller and the policies as deployed:
#   1. an anonymous OpenClaw-shaped registration gets a Pending AgentClientRequest whose status shows the
#      name, the redirect URI and the scopes, a KeycloakClientEnablement CR with enabled false, and the
#      client stays disabled (and untouched: the KOG's adoption writes nothing);
#      a request whose client details are not read yet (no KOG CR) is Observing and a decision on it is
#      refused with the policy's message;
#   2. a decider (group admins) approves with the page's body: the client becomes enabled, decidedBy is
#      that user, the phase is Enabled;
#   3. a non-decider and the controller's ServiceAccount are refused by the policy (400), a user without
#      RBAC gets 403;
#   4. a second registration, Rejected: the client stays disabled, phase Rejected;
#   5. negative control: a client an administrator created through the admin API gets no request and no
#      KOG CR; a registration that deleted itself ends ClientGone;
#   6. deciders hold nothing on keycloakclientenablements (SubjectAccessReview);
#   7. a decider finds a request by an 8-character clientId prefix;
#   8. revoke: the authorize endpoint accepts the approved client, a decider revokes it (Approved -> Revoked,
#      stamped), the client is disabled in Keycloak and the authorize endpoint refuses it; decidedBy/decidedAt keep
#      the approval, revokedBy/revokedAt are set; a revoke from Pending or Rejected, by a ServiceAccount or by a
#      non-decider is refused, and a Revoked request cannot be decided again; a Revoked KOG CR enabled by hand is
#      disabled again.
# Secrets are generated per run, live only in shell variables and in the cluster, and are never printed.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable cluster}"
: "${EXPECT_CONTEXT:?the context this run may write to}"
: "${IMAGE:?an image present on the nodes}"
: "${REALM_RENDERED:?helm template output of krateo-keycloak-realm}"
KOG_VERSION="${KOG_VERSION:-0.17.0}"
OASGEN_VERSION="${OASGEN_VERSION:-0.91.1}"
AUTHN_CRDS_VERSION="${AUTHN_CRDS_VERSION:-0.61.0}"
ctx=$(kubectl config current-context 2>/dev/null || true)
[ "$ctx" = "$EXPECT_CONTEXT" ] || { echo "refusing: current context '$ctx' is not '$EXPECT_CONTEXT'"; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
KC_IMAGE="quay.io/keycloak/keycloak:26.6.3@sha256:9b0330756022422149aa6502eb2def8cd47c6e1b000c7c65cdb13e7c0133e992"
KYVERNO_CHART_VERSION=3.9.2 # Kyverno v1.19.2
NS=krateo-access-requests
KNS=krateo-system
KCHOST=keycloak.idp.svc.cluster.local:8080
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PFS=()
cleanup() { for p in "${PFS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; }
trap cleanup EXIT
FAILS=0; PASSES=0
pass() { echo "PASS  $*"; PASSES=$((PASSES+1)); }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
pf() { # pf <ns> <target> <local> <remote>: supervised, restarted when the pod changes
  ( trap 'kill "$c" 2>/dev/null; exit 0' TERM
    while :; do kubectl -n "$1" port-forward "$2" "$3:$4" >/dev/null 2>&1 & c=$!; wait "$c"; sleep 1; done ) & PFS+=($!)
}
ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"

diagnose() {
  echo "--- diagnostics"
  for n in "$KNS" "$NS" kyverno idp; do
    kubectl -n "$n" get pods -o wide 2>&1 | head -20
    kubectl -n "$n" get events --sort-by=.lastTimestamp 2>&1 | tail -8
  done
  kubectl -n "$KNS" logs deploy/identity-lifecycle-controller --tail=60 2>&1 | tail -60
  kubectl -n "$NS" get agentclientrequests -o wide 2>&1
  kubectl -n "$NS" get keycloakclientenablements.keycloak.ogen.krateo.io -o yaml 2>&1 | head -80
  kubectl get restdefinitions -A 2>&1 | head -30
}

step "0. cluster $ctx"
kubectl get nodes -o wide | sed 's/^/      /'

step "1. Keycloak ($KC_IMAGE) in namespace idp"
kubectl create ns idp >/dev/null 2>&1
kubectl -n idp create secret generic kc-admin --from-literal=password="$ADMINPW" >/dev/null
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: keycloak
spec:
  progressDeadlineSeconds: 900
  selector:
    matchLabels:
      app: keycloak
  template:
    metadata:
      labels:
        app: keycloak
    spec:
      containers:
        - name: keycloak
          image: $KC_IMAGE
          args:
            - start-dev
          env:
            - name: KC_BOOTSTRAP_ADMIN_USERNAME
              value: admin
            - name: KC_BOOTSTRAP_ADMIN_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: kc-admin
                  key: password
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /realms/master
              port: 8080
            periodSeconds: 5
            failureThreshold: 120
          resources:
            requests:
              cpu: 500m
              memory: 768Mi
---
apiVersion: v1
kind: Service
metadata:
  name: keycloak
spec:
  selector:
    app: keycloak
  ports:
    - port: 8080
      targetPort: 8080
EOF
kubectl -n idp rollout status deploy/keycloak --timeout=900s >/dev/null && pass "keycloak up" || { fail "keycloak"; diagnose; exit 1; }
pf idp svc/keycloak 18180 8080
KC=http://localhost:18180
waitFor 30 curl -sf -o /dev/null "$KC/realms/master" || { fail "keycloak port-forward"; exit 1; }
# admin-cli tokens: a fresh one per call; the password and the token reach curl on stdin, never in
# its arguments.
A() {
  local tok
  tok=$(printf %s "$ADMINPW" | curl -sf "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password \
    -d client_id=admin-cli -d username=admin --data-urlencode "password@-" | jq -r .access_token)
  printf 'Authorization: Bearer %s\n' "$tok" | curl -sf -H @- -H 'Content-Type: application/json' "$@"
}

step "2. oasgen-provider $OASGEN_VERSION and keycloak-config-kog $KOG_VERSION"
kubectl create ns "$KNS" >/dev/null 2>&1
# The KOG's own admin credential, a fixture: the master realm's access tokens last 60s, so they are
# lengthened to one day (one admin write), and a token is minted for the KOG's service URL (a token's
# issuer is the host it was asked from). Production rotates it with ESO (auth.externalSecret).
A -X PUT "$KC/admin/realms/master" -d '{"accessTokenLifespan":86400}' >/dev/null && pass "master access token lifespan lengthened for the run" || fail "master lifespan"
mint() { printf %s "$ADMINPW" | curl -sf --connect-to "$KCHOST:127.0.0.1:18180" "http://$KCHOST/realms/master/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password@-" | jq -j .access_token; }
mint | kubectl -n "$KNS" create secret generic keycloak-admin-token --from-file=token=/dev/stdin >/dev/null \
  && pass "keycloak-admin-token minted for the in-cluster URL" || fail "keycloak-admin-token"
helm install oasgen-provider-crds oci://ghcr.io/krateo-platformops/charts/oasgen-provider-crds --version "$OASGEN_VERSION" -n "$KNS" --wait > "$W/oasgen-crds.log" 2>&1 \
  && pass "oasgen-provider-crds $OASGEN_VERSION" || { fail "oasgen-provider-crds"; tail -20 "$W/oasgen-crds.log"; exit 1; }
helm install oasgen-provider oci://ghcr.io/krateo-platformops/charts/oasgen-provider --version "$OASGEN_VERSION" -n "$KNS" \
  --set-string rdc.env.REST_CONTROLLER_RESYNC_INTERVAL=40s --wait --timeout 10m > "$W/oasgen.log" 2>&1 \
  && pass "oasgen-provider $OASGEN_VERSION (rdc resync 40s)" || { fail "oasgen-provider"; tail -20 "$W/oasgen.log"; diagnose; exit 1; }
# The three kinds that delegate to snowplow RESTActions need snowplow and authn: not installed here,
# and not used by this feature.
helm install keycloak-config-kog oci://ghcr.io/krateo-blueprints/charts/keycloak-config-kog --version "$KOG_VERSION" -n "$KNS" \
  --set "keycloak.baseUrl=http://$KCHOST" \
  --set auth.externalSecret.enabled=false \
  --set executionIdentity.enabled=false \
  --set restDefinitions.authenticationexecution.enabled=false \
  --set restDefinitions.serviceaccountrolemapping.enabled=false \
  --set restDefinitions.clientoptionalclientscope.enabled=false > "$W/kog.log" 2>&1 \
  && pass "keycloak-config-kog $KOG_VERSION installed" || { fail "keycloak-config-kog"; tail -20 "$W/kog.log"; diagnose; exit 1; }
kubectl wait --for=condition=Ready restdefinition --all -n "$KNS" --timeout=600s >/dev/null 2>&1 \
  && pass "every RestDefinition Ready" || { fail "RestDefinitions not all Ready"; diagnose; }
waitFor 150 kubectl get crd keycloakclientenablements.keycloak.ogen.krateo.io \
  && pass "KeycloakClientEnablement CRD served" || { fail "no KeycloakClientEnablement CRD"; exit 1; }

step "3. the realm chart's CRs, applied through the KOG"
# Everything the realm chart renders is applied verbatim, except what needs ESO (the Password generator
# and ExternalSecret of the identity-lifecycle client's secret: the Secret is made here), authn's
# OIDCConfig, and the service-account role mapping (needs snowplow: done below through the admin API,
# as the access-request e2e does).
python3 -I - "$REALM_RENDERED" "$W" <<'PY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
skip = {"ExternalSecret", "Password", "OIDCConfig", "KeycloakServiceAccountRoleMapping",
        "KeycloakServiceAccountRoleMappingConfiguration", "KeycloakClientOptionalClientScope",
        "KeycloakClientOptionalClientScopeConfiguration"}
keep = [d for d in docs if d["kind"] not in skip]
open(sys.argv[2] + "/realm-kog.yaml", "w").write(yaml.safe_dump_all(keep))
open(sys.argv[2] + "/realm-kog-ready.yaml", "w").write(yaml.safe_dump_all([d for d in keep if not d["kind"].endswith("Configuration")]))
cl = [d["spec"] for d in docs if d["kind"] == "KeycloakClient" and d["spec"].get("clientId") == "identity-lifecycle"]
rm = [d["spec"] for d in docs if d["kind"] == "KeycloakServiceAccountRoleMapping" and d["spec"].get("clientId") == "identity-lifecycle"]
assert len(cl) == 1 and len(rm) == 1, "the realm chart must render identity-lifecycle's client and its role mapping"
json.dump({"secretName": cl[0]["clientSecretRef"]["name"], "secretKey": cl[0]["clientSecretRef"]["key"],
           "roleClientId": rm[0]["roleClientId"], "roles": rm[0]["roles"],
           "kinds": sorted({d["kind"] for d in keep})}, open(sys.argv[2] + "/ilc.json", "w"))
PY
[ $? = 0 ] || { fail "cannot read the rendered realm"; exit 1; }
ILC_SECRET_NAME=$(jq -r .secretName "$W/ilc.json"); ILC_SECRET_KEY=$(jq -r .secretKey "$W/ilc.json")
echo "      realm chart kinds applied: $(jq -r '.kinds|join(" ")' "$W/ilc.json")"
echo "      identity-lifecycle roles from the chart: $(jq -r '.roleClientId + ": " + (.roles|join(","))' "$W/ilc.json")"
printf %s "$CS" | kubectl -n "$KNS" create secret generic "$ILC_SECRET_NAME" --from-file="$ILC_SECRET_KEY"=/dev/stdin >/dev/null \
  && pass "identity-lifecycle's client secret (generated here; ESO makes it in production)" || fail "client secret"
kubectl apply -f "$W/realm-kog.yaml" >/dev/null 2>"$W/realm-apply.err" && pass "the realm chart's CRs applied" || { fail "realm apply"; cat "$W/realm-apply.err"; }
kubectl wait --for=condition=Ready -f "$W/realm-kog-ready.yaml" --timeout=900s > "$W/realm-wait.log" 2>&1 \
  && pass "every realm CR Ready" || { fail "realm CRs not all Ready"; grep -v "condition met" "$W/realm-wait.log" | head -20; diagnose; }
expect "$(A "$KC/admin/realms/krateo/events/config" | jq -r '[.eventsEnabled, .adminEventsEnabled, (.enabledEventTypes|index("CLIENT_REGISTER") != null), (.enabledEventTypes|index("CLIENT_DELETE") != null)]|join("/")')" \
  "true/true/true/true" "the realm records user events, admin events, CLIENT_REGISTER and CLIENT_DELETE (the realm chart's agentRegistration)"
# The chart's role mapping, through the admin API (the one kind this run cannot apply through the KOG).
ROLES_WANT=$(jq -r '.roles|sort|join(",")' "$W/ilc.json")
case ",$ROLES_WANT," in *,view-events,*) pass "the realm chart gives identity-lifecycle realm-management view-events";; *) fail "the chart's roles lack view-events: $ROLES_WANT";; esac
case ",$ROLES_WANT," in *,view-clients,*|*,manage-clients,*) fail "the chart gives identity-lifecycle a client role: $ROLES_WANT";; *) pass "no view-clients or manage-clients among its roles";; esac
for _ in $(seq 1 90); do
  CID=$(A "$KC/admin/realms/krateo/clients?clientId=identity-lifecycle" 2>/dev/null | jq -r '.[0].id // ""'); [ -n "$CID" ] && break; sleep 2
done
[ -n "${CID:-}" ] || { fail "the KOG created no identity-lifecycle client"; diagnose; exit 1; }
SA=$(A "$KC/admin/realms/krateo/clients/$CID/service-account-user" | jq -r .id)
RM=$(A "$KC/admin/realms/krateo/clients?clientId=$(jq -r .roleClientId "$W/ilc.json")" | jq -r '.[0].id')
ROLES=$(for r in $(jq -r '.roles[]' "$W/ilc.json"); do A "$KC/admin/realms/krateo/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/krateo/users/$SA/role-mappings/clients/$RM" -d "$ROLES" \
  && pass "identity-lifecycle holds the chart's realm-management roles" || fail "role mapping"
expect "$(A "$KC/admin/realms/krateo/users/$SA/role-mappings/clients/$RM" | jq -r '[.[].name]|sort|join(",")')" "$ROLES_WANT" "exactly those roles"
# Negative control for step 5, made before anything registers: an ADMIN-created client (no CLIENT_REGISTER).
A -X POST "$KC/admin/realms/krateo/clients" -d '{"clientId":"e2e-admin-made","name":"made by an administrator","enabled":false,"publicClient":true}' -o /dev/null \
  && pass "the negative-control client (created through the admin API, not by registration)" || fail "admin-made client"

step "4. the KOG's configuration, Kyverno $KYVERNO_CHART_VERSION, authn's CRDs"
kubectl apply -f - >/dev/null <<EOF
apiVersion: keycloak.ogen.krateo.io/v1alpha1
kind: KeycloakClientEnablementConfiguration
metadata:
  name: keycloak-admin
  namespace: $KNS
spec:
  authentication:
    bearer:
      tokenRef:
        name: keycloak-admin-token
        namespace: $KNS
        key: token
EOF
[ $? = 0 ] && pass "KeycloakClientEnablementConfiguration keycloak-admin" || fail "enablement configuration"
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" \
  -n kyverno --create-namespace --wait --timeout 10m > "$W/kyverno.log" 2>&1 \
  && pass "kyverno installed" || { fail "kyverno install"; tail -20 "$W/kyverno.log"; diagnose; exit 1; }
helm install authn-crds oci://ghcr.io/krateo-platformops/charts/authn-crds --version "$AUTHN_CRDS_VERSION" -n "$KNS" --wait > "$W/authn-crds.log" 2>&1 \
  && pass "authn-crds $AUTHN_CRDS_VERSION (the AccessRequest feature's mapping CR needs its CRD; authn itself is not run)" || { fail "authn-crds"; tail -20 "$W/authn-crds.log"; exit 1; }

step "5. identity-lifecycle charts from this tree, image $IMAGE"
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
helm install il-crds "$W/identity-lifecycle-crds" -n "$KNS" --wait > "$W/crds.log" 2>&1 \
  && pass "CRD chart installed" || { fail "CRD chart"; cat "$W/crds.log"; exit 1; }
cat > "$W/values.yaml" <<EOF
# This run does not join anyone: an AccessRequest approved against the identity provider joins its group through a
# GroupMembership, which needs the KOG configurationRef to render. keycloak-config-kog is not installed here (the
# GroupMembership controller waits for its kind), and nothing here is approved against a membership.
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
image:
  repository: "${IMAGE%%:*}"
  tag: "${IMAGE#*:}"
  pullPolicy: Never
accessRequest:
  enabled: true
  namespace: $NS
  keycloak:
    url: http://$KCHOST
    realm: krateo
    issuer: http://$KCHOST/realms/krateo
    clientId: identity-lifecycle
    clientSecretRef:
      name: $ILC_SECRET_NAME
      key: $ILC_SECRET_KEY
  authn:
    url: http://authn-internal.$KNS.svc.cluster.local:8090
    namespace: $KNS
  confirmation:
    linkBaseUrl: https://cmp.e2e.invalid/request-access/confirm
  smtp:
    mode: plain
    host: smtp.e2e.invalid
    port: 1025
    mailbox: noreply@e2e.example.invalid
agentClientRequests:
  enabled: true
  interval: 1m
  kog:
    configurationRef:
      name: keycloak-admin
      namespace: $KNS
EOF
helm install il "$W/identity-lifecycle" -n "$KNS" -f "$W/values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 \
  && pass "chart installed" || { fail "chart install"; cat "$W/il.log"; diagnose; exit 1; }
expect "$(kubectl -n $KNS get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "$IMAGE" "controller runs the image under test"
for k in namespacedmutatingpolicy namespacedvalidatingpolicy; do
  waitFor 90 sh -c "[ \"\$(kubectl -n $NS get $k identity-lifecycle-agent-client-request-decided-by -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
    && pass "$k identity-lifecycle-agent-client-request-decided-by ready" || fail "$k not ready: $(kubectl -n $NS get $k identity-lifecycle-agent-client-request-decided-by -o jsonpath='{.status.conditionStatus}')"
done
waitFor 60 sh -c "kubectl -n $KNS logs deploy/identity-lifecycle-controller 2>&1 | grep -q 'Starting EventSource\|Starting workers'" || true

step "6. rights (SubjectAccessReview), before anything is decided"
sar() { # sar <verb> <apiGroup> <resource> <user> [group]: yes/no
  jq -nc --arg v "$1" --arg g "$2" --arg r "$3" --arg u "$4" --arg grp "${5:-}" --arg ns "${SARNS:-$NS}" \
    '{apiVersion:"authorization.k8s.io/v1",kind:"SubjectAccessReview",spec:({user:$u,resourceAttributes:{namespace:$ns,verb:$v,group:$g,resource:$r}} + (if $grp=="" then {} else {groups:[$grp]} end))}' \
    | kubectl create -f - -o json 2>/dev/null | jq -r 'if .status.allowed then "yes" else "no" end'
}
KOGG=keycloak.ogen.krateo.io
for v in get list watch create patch update delete deletecollection; do
  expect "$(sar $v $KOGG keycloakclientenablements e2e-admin admins)" no "a decider (group admins) may NOT $v keycloakclientenablements"
done
for v in get list watch patch update; do
  expect "$(sar $v identity.krateo.io agentclientrequests e2e-admin admins)" yes "a decider may $v agentclientrequests"
done
for v in create delete; do
  expect "$(sar $v identity.krateo.io agentclientrequests e2e-admin admins)" no "a decider may NOT $v agentclientrequests"
done
expect "$(sar get identity.krateo.io agentregistrationcleanups e2e-admin admins)" no "a decider may NOT read agentregistrationcleanups"
expect "$(sar patch identity.krateo.io agentclientrequests/status e2e-admin admins)" no "a decider may NOT write a request's status"
expect "$(sar get widgets.templates.krateo.io tabs e2e-admin admins)" yes "a decider may read the page's tabs"
expect "$(sar list widgets.templates.krateo.io inputs e2e-admin admins)" yes "a decider may list the page's inputs"
expect "$(sar get widgets.templates.krateo.io tabs e2e-nonadmin)" no "a non-decider may NOT read the page's tabs"
expect "$(sar delete widgets.templates.krateo.io tabs e2e-admin admins)" no "a decider may NOT delete the page's tabs (read only)"
CSA_USER=system:serviceaccount:$KNS:identity-lifecycle-controller
for v in create get list watch patch; do
  expect "$(sar $v $KOGG keycloakclientenablements $CSA_USER)" yes "the controller may $v keycloakclientenablements (in $NS)"
done
for v in update delete deletecollection; do
  expect "$(sar $v $KOGG keycloakclientenablements $CSA_USER)" no "the controller may NOT $v keycloakclientenablements"
done
expect "$(SARNS=default sar create $KOGG keycloakclientenablements $CSA_USER)" no "the controller may NOT create them in any other namespace"

# Test identities, by impersonation. e2e-admin decides as a member of the decider group admins (the
# chart's default accessRequest.deciders, deliberately not overridden). e2e-nonadmin may patch (RBAC)
# but is no decider. e2e-norbac has no right at all.
kubectl -n $NS apply -f - >/dev/null <<EOF
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: e2e-patcher
rules:
  - apiGroups:
      - identity.krateo.io
    resources:
      - agentclientrequests
    verbs:
      - get
      - list
      - patch
      - update
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: e2e-patcher
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: e2e-patcher
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: e2e-patchers
EOF
ADMIN=(--as e2e-admin --as-group admins)
NONADMIN=(--as e2e-nonadmin --as-group e2e-patchers)
req() { echo "acr-$1"; }
acr() { kubectl -n $NS get agentclientrequest "$1" -o jsonpath="$2" 2>/dev/null; }
kogcr() { kubectl -n $NS get keycloakclientenablements.keycloak.ogen.krateo.io "$1" -o jsonpath="$2" 2>/dev/null; }
enabled_in_kc() { A "$KC/admin/realms/krateo/clients?clientId=$1" | jq -r '.[0].enabled'; }
kc_enabled_is() { [ "$(enabled_in_kc "$1")" = "$2" ]; }
kc_admin_events() { A "$KC/admin/realms/krateo/admin-events?resourcePath=clients/$1*&max=20" | jq -r 'length'; }
# decide <name> <Approved|Rejected> [kubectl identity args...]: the page's exact body; prints the HTTP status
# and the apiserver's message.
decide() {
  local n=$1 d=$2; shift 2
  kubectl -n $NS "$@" patch agentclientrequest "$n" --type merge -v=6 \
    -p "{\"metadata\":{\"name\":\"$n\",\"namespace\":\"$NS\"},\"spec\":{\"decision\":\"$d\"}}" 2>&1
}
# The HTTP status of the last API response in kubectl -v=6's structured output: "Response" verb="PATCH" ...
# status="400 Bad Request". kubectl patch GETs the object first, so a user without RBAC is refused on that GET
# (403) and no PATCH is ever sent; the last response is the one that decided the outcome.
http_of() {
  grep -oE '"Response" verb="[A-Z]+".*status="[0-9]{3}' <<<"$1" | tail -1 | grep -oE '[0-9]{3}$'
}
# dcr <client_name>: an anonymous, OpenClaw-shaped registration; sets DCR_ID and DCR_RAT, prints nothing secret.
# authorize <client_id>: the HTTP status of the realm's authorize endpoint for that client (400 when disabled).
authorize() {
  curl -s -o /dev/null -w '%{http_code}' -G "$KC/realms/krateo/protocol/openid-connect/auth" \
    --data-urlencode "client_id=$1" --data-urlencode "response_type=code" --data-urlencode "scope=openid" \
    --data-urlencode "redirect_uri=http://127.0.0.1:8989/oauth/callback" --data-urlencode "code_challenge_method=S256" \
    --data-urlencode "code_challenge=E9Melhoa2OwvFIEeuF6QpaGShVnjf1MWJSdTCcgG3n4" --data-urlencode "state=e2e"
}
dcr() {
  local code
  code=$(curl -s -o "$W/dcr.json" -w '%{http_code}' -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg n "$1" '{client_name:$n,redirect_uris:["http://127.0.0.1:8989/oauth/callback"],token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"],scope:"mcp offline_access"}')" \
    "$KC/realms/krateo/clients-registrations/openid-connect")
  DCR_ID=$(jq -r '.client_id // ""' "$W/dcr.json"); DCR_RAT=$(jq -r '.registration_access_token // ""' "$W/dcr.json")
  rm -f "$W/dcr.json"
  [ "$code" = 201 ] && [ -n "$DCR_ID" ]
}

step "7. arm 1: an anonymous OpenClaw registration becomes a Pending request"
dcr "OpenClaw MCP" && pass "anonymous DCR registered a client (201)" || { fail "DCR"; diagnose; exit 1; }
C1=$DCR_ID; R1=$(req "$C1"); unset DCR_RAT
expect "$(enabled_in_kc "$C1")" false "the registered client starts disabled"
waitFor 150 sh -c "[ \"\$(kubectl -n $NS get agentclientrequest $R1 -o jsonpath='{.status.phase}')\" = Pending ]" \
  && pass "request $R1 is Pending (filed from the CLIENT_REGISTER event, details read)" || { fail "request never Pending: $(acr "$R1" '{.status.phase} {.status.conditions}')"; diagnose; }
expect "$(acr "$R1" '{.spec.clientId}')" "$C1" "spec.clientId is the client_id the registration returned"
expect "$(acr "$R1" '{.spec.decision}')" Pending "spec.decision Pending"
expect "$(acr "$R1" '{.status.clientName}')" "OpenClaw MCP" "status.clientName"
expect "$(acr "$R1" '{.status.redirectUris}')" '["http://127.0.0.1:8989/oauth/callback"]' "status.redirectUris"
SCOPES=$(kubectl -n $NS get agentclientrequest "$R1" -o json | jq -r '[.status.defaultClientScopes[]?, .status.optionalClientScopes[]?]|sort|join(",")')
case ",$SCOPES," in *,mcp,*) pass "status scopes carry mcp ($SCOPES)";; *) fail "status scopes lack mcp: $SCOPES";; esac
case ",$SCOPES," in *,offline_access,*) pass "status scopes carry offline_access";; *) fail "status scopes lack offline_access: $SCOPES";; esac
expect "$(acr "$R1" '{.status.cleanupCandidate}')" "" "a fresh request is no cleanup candidate"
echo "      the printed columns:"; kubectl -n $NS get agentclientrequests | sed 's/^/        /'
kubectl -n $NS get agentclientrequests 2>&1 | head -1 | grep -q 'CLIENT-ID' && pass "printcolumn CLIENT-ID" || fail "no CLIENT-ID column"
expect "$(kogcr "$R1" '{.spec.enabled}')/$(kogcr "$R1" '{.spec.clientId}')/$(kogcr "$R1" '{.spec.realm}')/$(kogcr "$R1" '{.spec.configurationRef.name}')" \
  "false/$C1/krateo/keycloak-admin" "the KeycloakClientEnablement CR: enabled false, the client, the realm, the configuration"
expect "$(kogcr "$R1" '{.metadata.labels.identity\.krateo\.io/agent-client-request}/{.metadata.ownerReferences[0].kind}/{.metadata.ownerReferences[0].name}')" \
  "$R1/AgentClientRequest/$R1" "the KOG CR is labelled and owned by the request"
expect "$(kogcr "$R1" '{.status.id}' | wc -c | tr -d ' ')" "36" "the KOG CR resolved the client (status.id, a UUID)"
expect "$(enabled_in_kc "$C1")" false "the client is still disabled"
expect "$(kc_admin_events "$C1")" 0 "the KOG's adoption wrote nothing: no admin event on the client"

step "8. arm 1b: a request whose client details are not read is Observing; a decision on it is refused"
# A request with no KOG CR stays Observing (the controller creates a KOG CR only for a registration the
# realm's events list, and this clientId is none). Created as the cluster admin: the policy allows a
# create that is Pending with no stamp.
kubectl apply -f - >/dev/null <<EOF
apiVersion: identity.krateo.io/v1alpha1
kind: AgentClientRequest
metadata:
  name: acr-e2e-observing
  namespace: $NS
spec:
  clientId: e2e-observing-no-such-client
  registeredAt: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  decision: Pending
EOF
# Positive control for the instrument, before any arm that reads a status code: a decider's harmless PATCH
# (a label, no decision) must succeed and read 200 through http_of, or the run stops here.
out=$(kubectl -n $NS "${ADMIN[@]}" patch agentclientrequest acr-e2e-observing --type merge -v=6 \
  -p '{"metadata":{"labels":{"e2e-instrument":"ok"}}}' 2>&1)
if [ "$(http_of "$out")" != 200 ]; then
  fail "http_of instrument broken: a decider's label PATCH read '$(http_of "$out")', want 200"
  echo "RESULT: $PASSES passed, $FAILS failed"; exit 1
fi
pass "instrument: a decider's harmless PATCH reads 200 through http_of"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get agentclientrequest acr-e2e-observing -o jsonpath='{.status.phase}')\" = Observing ]" \
  && pass "no KOG CR: the request is Observing" || fail "not Observing: $(acr acr-e2e-observing '{.status.phase}')"
out=$(decide acr-e2e-observing Approved "${ADMIN[@]}")
expect "$(http_of "$out")" 400 "a decider's decision on an Observing request: HTTP 400"
grep -q 'the request is not ready to decide yet: its client details are still being read' <<<"$out" \
  && pass "  with the policy's message" || fail "  wrong message: $(grep -i 'denied\|error' <<<"$out" | head -3)"
expect "$(acr acr-e2e-observing '{.spec.decision}')" Pending "  and the decision did not change"
expect "$(kubectl -n $NS get keycloakclientenablements.keycloak.ogen.krateo.io acr-e2e-observing -o name 2>/dev/null)" "" "the controller created no KOG CR for a clientId the realm's events do not list"

step "9. arm 3: a non-decider and the controller's ServiceAccount are refused (400); no RBAC is 403"
out=$(decide "$R1" Approved "${NONADMIN[@]}")
expect "$(http_of "$out")" 400 "a non-decider with the RBAC to patch: HTTP 400"
grep -q 'only a member of the decider groups' <<<"$out" && pass "  with the policy's message" || fail "  wrong message: $(grep -i 'denied\|error' <<<"$out" | head -3)"
out=$(decide "$R1" Approved --as "$CSA_USER")
expect "$(http_of "$out")" 400 "the controller's ServiceAccount (it may patch): HTTP 400"
grep -q 'never a ServiceAccount' <<<"$out" && pass "  with the policy's message" || fail "  wrong message: $(grep -i 'denied\|error' <<<"$out" | head -3)"
out=$(decide "$R1" Approved --as e2e-norbac)
expect "$(http_of "$out")" 403 "a user without RBAC: HTTP 403"
expect "$(acr "$R1" '{.spec.decision}')" Pending "nothing changed: still Pending"
expect "$(enabled_in_kc "$C1")" false "the client is still disabled after the refusals"

step "10. arm 2: a decider approves with the page's body"
out=$(decide "$R1" Approved "${ADMIN[@]}")
expect "$(http_of "$out")" 200 "approval patched (HTTP 200)"
expect "$(acr "$R1" '{.metadata.annotations.access\.krateo\.io/decided-by}/{.metadata.annotations.access\.krateo\.io/decided-value}')" "e2e-admin/Approved" "Kyverno stamped the requesting user and the decision"
waitFor 180 sh -c "[ \"\$(kubectl -n $NS get agentclientrequest $R1 -o jsonpath='{.status.phase}')\" = Enabled ]" \
  && pass "phase Enabled" || { fail "phase: $(acr "$R1" '{.status.phase} {.status.conditions}')"; diagnose; }
expect "$(acr "$R1" '{.status.decidedBy}')" e2e-admin "status.decidedBy is the decider"
[ -n "$(acr "$R1" '{.status.decidedAt}')" ] && pass "status.decidedAt set" || fail "no decidedAt"
expect "$(kogcr "$R1" '{.spec.enabled}')" true "the KOG CR is enabled: true"
expect "$(enabled_in_kc "$C1")" true "the client is ENABLED in Keycloak"
[ "$(kc_admin_events "$C1")" -ge 1 ] && pass "the realm shows the write (an admin event on the client)" || fail "no admin event after the enable"
expect "$(acr "$R1" '{.status.cleanupCandidate}')" "" "an enabled request is no cleanup candidate"
# A decision is final: it is accepted only while the request is Pending.
out=$(decide "$R1" Rejected "${ADMIN[@]}")
expect "$(http_of "$out")" 400 "a second decision on a decided request: HTTP 400"
expect "$(enabled_in_kc "$C1")" true "the client is still enabled"

step "10b. arm 8: a decider revokes the Enabled client"
AUTH_ON=$(authorize "$C1")
[ "$AUTH_ON" != 400 ] && [ -n "$AUTH_ON" ] && [ "$AUTH_ON" != 000 ] && pass "the authorize endpoint accepts the enabled client (HTTP $AUTH_ON)" || fail "authorize on the enabled client read '$AUTH_ON'"
# Refused before anything changes: a ServiceAccount, a non-decider.
out=$(decide "$R1" Revoked --as "$CSA_USER")
expect "$(http_of "$out")" 400 "the controller's ServiceAccount revoking: HTTP 400"
grep -q 'never a ServiceAccount' <<<"$out" && pass "  with the policy's message" || fail "  wrong message: $(grep -i 'denied\|error' <<<"$out" | head -3)"
out=$(decide "$R1" Revoked "${NONADMIN[@]}")
expect "$(http_of "$out")" 400 "a non-decider revoking: HTTP 400"
expect "$(acr "$R1" '{.spec.decision}')" Approved "nothing changed: still Approved"
expect "$(enabled_in_kc "$C1")" true "the client is still enabled after the refusals"
out=$(decide "$R1" Revoked "${ADMIN[@]}")
expect "$(http_of "$out")" 200 "revoke patched (HTTP 200)"
expect "$(acr "$R1" '{.metadata.annotations.access\.krateo\.io/decided-by}/{.metadata.annotations.access\.krateo\.io/decided-value}')" "e2e-admin/Revoked" "Kyverno stamped the requesting user and the revoke"
waitFor 180 sh -c "[ \"\$(kubectl -n $NS get agentclientrequest $R1 -o jsonpath='{.status.phase}')\" = Revoked ]" \
  && pass "phase Revoked" || { fail "phase: $(acr "$R1" '{.status.phase} {.status.conditions}')"; diagnose; }
expect "$(acr "$R1" '{.status.conditions[?(@.type=="Ready")].status}/{.status.conditions[?(@.type=="Ready")].reason}')" "True/Revoked" "Ready=True, reason Revoked"
expect "$(acr "$R1" '{.status.decidedBy}')" e2e-admin "status.decidedBy keeps the approval"
[ -n "$(acr "$R1" '{.status.decidedAt}')" ] && pass "status.decidedAt kept" || fail "no decidedAt"
expect "$(acr "$R1" '{.status.revokedBy}')" e2e-admin "status.revokedBy is the revoking decider"
[ -n "$(acr "$R1" '{.status.revokedAt}')" ] && pass "status.revokedAt set" || fail "no revokedAt"
expect "$(kogcr "$R1" '{.spec.enabled}')" false "the KOG CR is enabled: false"
expect "$(enabled_in_kc "$C1")" false "the client is DISABLED in Keycloak"
expect "$(authorize "$C1")" 400 "the authorize endpoint refuses the revoked client (HTTP 400)"
expect "$(acr "$R1" '{.status.cleanupCandidate}')" "" "a revoked request is no cleanup candidate"
# A Revoked request cannot be decided again (the CRD refuses it before the policy sees it).
for d in Approved Rejected Pending Revoked; do
  out=$(decide "$R1" "$d" "${ADMIN[@]}")
  if [ "$d" = Revoked ]; then expect "$(http_of "$out")" 200 "re-sending Revoked changes nothing (HTTP 200)"
  else expect "$(http_of "$out")" 422 "a Revoked request cannot go to $d: HTTP 422"; fi
done
expect "$(acr "$R1" '{.spec.decision}')" Revoked "the decision stays Revoked"
# A KOG CR enabled by hand is put back.
kubectl -n $NS patch keycloakclientenablements.keycloak.ogen.krateo.io "$R1" --type merge -p '{"spec":{"enabled":true}}' >/dev/null \
  && pass "the KOG CR was enabled by hand" || fail "cannot enable the KOG CR by hand"
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get keycloakclientenablements.keycloak.ogen.krateo.io $R1 -o jsonpath='{.spec.enabled}')\" = false ]" \
  && pass "the controller disabled the KOG CR again" || fail "the KOG CR stays enabled: $(kogcr "$R1" '{.spec.enabled}')"
# The KOG reconciles the CR's spec into Keycloak asynchronously, so the hand-enable briefly reaches Keycloak and the revert is eventual.
waitFor 90 kc_enabled_is "$C1" false && pass "the client is disabled in Keycloak again" || fail "the client stays enabled in Keycloak: $(enabled_in_kc "$C1")"
expect "$(acr "$R1" '{.status.phase}')" Revoked "the phase stays Revoked"

step "11. arm 4: a second registration, rejected"
dcr "OpenClaw MCP" && pass "second anonymous DCR (201)" || { fail "second DCR"; exit 1; }
C2=$DCR_ID; R2=$(req "$C2"); unset DCR_RAT
waitFor 150 sh -c "[ \"\$(kubectl -n $NS get agentclientrequest $R2 -o jsonpath='{.status.phase}')\" = Pending ]" \
  && pass "request $R2 is Pending" || { fail "second request never Pending: $(acr "$R2" '{.status.phase} {.status.conditions}')"; diagnose; }
out=$(decide "$R2" Revoked "${ADMIN[@]}")
expect "$(http_of "$out")" 422 "a revoke of a Pending request: HTTP 422"
expect "$(acr "$R2" '{.spec.decision}')" Pending "  and the decision did not change"
out=$(decide "$R2" Rejected "${ADMIN[@]}")
expect "$(http_of "$out")" 200 "rejection patched (HTTP 200)"
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get agentclientrequest $R2 -o jsonpath='{.status.phase}')\" = Rejected ]" \
  && pass "phase Rejected" || fail "phase: $(acr "$R2" '{.status.phase} {.status.conditions}')"
expect "$(acr "$R2" '{.status.decidedBy}')" e2e-admin "status.decidedBy"
out=$(decide "$R2" Revoked "${ADMIN[@]}")
expect "$(http_of "$out")" 422 "a revoke of a Rejected request: HTTP 422"
expect "$(acr "$R2" '{.spec.decision}')" Rejected "  and the decision did not change"
expect "$(enabled_in_kc "$C2")" false "the rejected client stays disabled"
expect "$(kogcr "$R2" '{.spec.enabled}')" false "its KOG CR stays enabled: false"
expect "$(kc_admin_events "$C2")" 0 "the realm shows no write on it"
expect "$(acr "$R2" '{.status.cleanupCandidate}')" "" "fresh and Rejected: not a candidate before cleanupAfter"

step "12. arm 5: negative control, and a registration that deletes itself"
# The admin-made client from step 3 was in the realm during every filing cycle since.
N=$(kubectl -n $NS get agentclientrequests -o json | jq -r '[.items[] | select(.spec.clientId == "e2e-admin-made")] | length')
expect "$N" 0 "no request for the client an administrator created through the admin API"
expect "$(kubectl -n $NS get keycloakclientenablements.keycloak.ogen.krateo.io -o json | jq -r '[.items[] | select(.spec.clientId == "e2e-admin-made")] | length')" 0 "no KOG CR for it"
expect "$(kubectl -n $NS get agentclientrequests -o json | jq -r '[.items[].spec.clientId] | sort | join(",")')" "$(printf '%s\n' "$C1" "$C2" e2e-observing-no-such-client | sort | paste -sd, -)" "the requests are exactly the two registrations and the Observing fixture"
expect "$(kubectl -n $NS get keycloakclientenablements.keycloak.ogen.krateo.io -o json | jq -r '[.items[].spec.clientId] | sort | join(",")')" "$(printf '%s\n' "$C1" "$C2" | sort | paste -sd, -)" "the KOG CRs are exactly the two registrations'"
# A registration that deletes its own client (CLIENT_DELETE): ClientGone.
dcr "OpenClaw MCP" && pass "third anonymous DCR (201)" || { fail "third DCR"; exit 1; }
C3=$DCR_ID; R3=$(req "$C3")
waitFor 150 kubectl -n $NS get agentclientrequest "$R3" && pass "request $R3 filed" || fail "third request not filed"
code=$(printf 'Authorization: Bearer %s\n' "$DCR_RAT" | curl -s -o /dev/null -w '%{http_code}' -H @- -X DELETE "$KC/realms/krateo/clients-registrations/openid-connect/$C3"); unset DCR_RAT
expect "$code" 204 "the client deleted itself with its registration token (204)"
waitFor 120 sh -c "[ \"\$(kubectl -n $NS get agentclientrequest $R3 -o jsonpath='{.status.phase}')\" = ClientGone ]" \
  && pass "phase ClientGone after CLIENT_DELETE" || fail "phase: $(acr "$R3" '{.status.phase}')"

step "13. arm 7: a decider finds a request by an 8-character clientId prefix"
P=${C1:0:8}
expect "$(kubectl -n $NS "${ADMIN[@]}" get agentclientrequests -o json | jq -r --arg p "$P" '[.items[] | select(.spec.clientId | startswith($p)) | .metadata.name] | join(",")')" "$R1" "the decider lists with -o json and filters spec.clientId by '$P': exactly $R1"
kubectl -n $NS "${ADMIN[@]}" get agentclientrequests -o json | jq -r '.items[] | [.spec.clientId, .spec.registeredAt, .status.phase, .status.clientName] | @tsv' | sed 's/^/        /'

step "14. the controller's log: no Forbidden, no panic"
kubectl -n $KNS logs deploy/identity-lifecycle-controller 2>&1 | grep -ciE 'forbidden|panic' | tr -d '\n' > "$W/bad"; expect "$(cat "$W/bad")" 0 "no Forbidden or panic in the controller's log"
kubectl -n $KNS logs deploy/identity-lifecycle-controller 2>&1 | grep -i 'AgentClientRequest filed\|KeycloakClientEnablement' | cut -c1-200 | sed 's/^/        /' | head -12

echo
echo "RESULT: $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ] || diagnose
exit "$FAILS"
