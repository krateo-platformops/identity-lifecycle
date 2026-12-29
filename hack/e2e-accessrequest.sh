#!/usr/bin/env bash
# AccessRequest end to end on a disposable cluster: the chart from this tree and a CI-built image
# (pinned by digest) against a real Keycloak, a real Kyverno and an SMTP sink.
#
#   usage: KUBECONFIG=<disposable cluster> EXPECT_CONTEXT=<its context> \
#          IMAGE=ghcr.io/krateo-platformops/identity-lifecycle:<tag>@sha256:<digest> \
#          REALM_RENDERED=<file> BRIDGE_RENDERED=<file> \
#          AUTHN_VERSION=<x.y.z> AUTHN_CHARTS=<dir> AUTHN_IMAGE_DIGEST=sha256:<digest> \
#          [TENANT_POLICY=<file> [TENANT_POLICY_RBAC=<dir>] [KYVERNO_VALUES=<file>]] \
#          hack/e2e-accessrequest.sh
#
# Required:
#   IMAGE               the identity-lifecycle image under test, pinned by digest (CI-built).
#   REALM_RENDERED      `helm template` output of the krateo-keycloak-realm chart (krateo-keycloak-realm
#                       >= 0.26.0), ALWAYS rendered with `--api-versions oidc.authn.krateo.io/v1alpha1/OIDCConfig`
#                       (else the OIDCConfig is not rendered) and the two kinds of keycloak-config-kog the
#                       chart asks for (see .github/workflows/e2e-accessrequest.yaml), with identityLifecycle.enabled=true,
#                       ideClient.enabled=true, mcp.audience=<MCP_AUD, default https://cmp.example.com/mcp>,
#                       parentClient.redirectUris=<list> and oidcConfig.keycloakUrl=<url>. Its realm, groups,
#                       identity-lifecycle client and IDE client are used verbatim.
#   BRIDGE_RENDERED     `helm template` output of the agentiko-mcp-server chart (chart/ of
#                       krateo-agentiko/agentiko-mcp-server, at origin/main; record the commit) with
#                       auth.mode=exchange, auth.mapping.oidcConfig=keycloak and
#                       auth.mapping.subjectAudiences=[<MCP_AUD>]. Its authn mapping and ServiceAccount are
#                       applied verbatim (the bridge's Deployment is not). The mapping requires an audience
#                       and lists krateo-agent-gateway.krateo-system, snowplow.krateo-system and
#                       krateo-sse-proxy.krateo-system (auth.delegate.*), never agentiko.
#   AUTHN_VERSION       the authn release to install (>= 0.57.0: /delegate's subjectAudiences), e.g. 0.61.0.
#   AUTHN_CHARTS        a directory holding authn.tgz and authn-crds.tgz of that release. They come from
#                       `helm pull oci://ghcr.io/krateo-platformops/charts/authn --version $AUTHN_VERSION`
#                       (and .../charts/authn-crds), renamed to those two file names.
#   AUTHN_IMAGE_DIGEST  sha256:<digest> of ghcr.io/krateo-platformops/authn:$AUTHN_VERSION (the index digest,
#                       e.g. from `docker buildx imagetools inspect ghcr.io/krateo-platformops/authn:$AUTHN_VERSION`);
#                       the install pins the image by it and the run checks the Deployment runs it.
# Optional (they gate steps 15, 15b and 15c, the whole journey and the IDE sign-in; unset, those are skipped):
#   TENANT_POLICY       the tenant onboarding policy file, applied verbatim: a Kyverno policy that generates
#                       namespace tenant-<user> with Role tenant-composition-role, RoleBinding
#                       tenant-composition-rolebinding, LimitRange tenant-default-requests and ResourceQuota
#                       tenant-quota from authn's <user>-clientconfig Secret. The current source is
#                       policies/kyverno/tenant-onboarding.yaml (a GeneratingPolicy, policies.kyverno.io/v1) of
#                       krateo-platformops/saas, which replaced the ClusterPolicy tenant-namespace-on-login
#                       (the demo-policy.yaml of the acmp work tree is that old ClusterPolicy; do not use it).
#   KYVERNO_VALUES      with that policy: policies/kyverno/kyverno-values.yaml of the same repo (the grants
#                       Kyverno's controllers need to create and report on it; they must exist before the
#                       policy). Passed to the Kyverno install with -f.
#   TENANT_POLICY_RBAC  a directory of *.json ClusterRoles/Bindings applied before the policy. Only the old
#                       demo ClusterPolicy needed it; unset for the saas policy.
#
# authn must be >= 0.57.0: /delegate exchanges an identity provider's access token and checks a jwt subject's
# aud against the actor's subjectAudiences.
#
# The fixture realm is the realm chart's own: its KeycloakRealm spec (realm name, lifespan,
# flags) and its KeycloakGroups (tenants, admins, ...) are read from REALM_RENDERED, never
# retyped; only the SMTP server (the sink) is the fixture's. identity-lifecycle's own client and its
# realm-management roles are the chart's too (KeycloakClient + KeycloakServiceAccountRoleMapping,
# krateo-keycloak-realm >= 0.5.0 with identityLifecycle.enabled).
#
# Proves, through the intake and the controller as deployed:
#   - the intake files a submission (202; the form carries no username), answers a duplicate and
#     a honeypot with the same 202, and creates nothing for either;
#   - on the confirmation page the token holder checks names (available, unavailable for every
#     way a name is taken, limit past the budget, retry when authn is down, expired for a wrong
#     token, which is counted and never discards), reads each answer once, and submits one:
#     a taken name consumes nothing, an available one files the request (Pending);
#   - GET /config serves confirmation.ttl, the one value the controller reads too; a resend of the
#     confirmation mail answers the same 202 for a pending request, an unknown address and a confirmed
#     one, mails only the pending one, adds a second link beside the requester's (promoted on its first use,
#     cleared when the first is used; never more than two live), is limited per request, and leaves no
#     ticket behind;
#   - the CRD and the Kyverno CEL policies refuse a direct create that bypasses the intake;
#   - an approval is stamped server-side by Kyverno (decided-by, decided-value), and a forged
#     stamp is overridden or refused;
#   - approve -> Keycloak user (enabled, email not verified) in group tenants -> the
#     execute-actions email ARRIVES at the SMTP sink; resend sends another;
#   - Conflict at approval for a name taken after it was chosen (a Keycloak user, authn's
#     name_claimed, name_provisioned for a basic User and for a ServiceAccount mapping, and
#     name_bound) with nothing written;
#   - rejection writes nothing to Keycloak; HubSpot unreachable never blocks;
#   - authn's OIDCConfig allowedGroups is enforced: a realm user in no admitted group signs in to
#     Keycloak but is refused by authn (403 GroupNotAllowed, no credential), and is admitted once in
#     tenants;
#   - the IDE sign-in (authn /delegate, the realm chart's ideClient, the MCP bridge's own authn mapping
#     from its chart): the IDE's Keycloak access token, exchanged by the bridge, is refused before the
#     person's first portal sign-in (403 SubjectNotSignedIn, no credential written) and exchanged after
#     it: for the person, acted by the bridge as its mapping's principal, for the audience the mapping
#     allows and the exchange names (the agent gateway's); asking for the MCP audience or for agentiko
#     instead is refused (400 InvalidTarget); a
#     subject token minted for another audience (the portal client's) is refused (401
#     SubjectTokenInvalid); and through a mapping whose OIDCConfig admits only admins
#     the same person (tenants) is refused (403 GroupNotAllowed) while the bridge's still admits;
#     two audiences in one request (400 InvalidRequestBody), a mapping listing only another issuer
#     and one with no subjectTokens (403 DelegationNotAllowed), and the delegated token re-offered
#     as the subject are refused, none issuing a token; offered as a JWT subject (authn's own keys)
#     the bridge's delegated token is refused because the bridge is not a recipient of it (403
#     SubjectAudienceNotAllowed), while a mapping listing the gateway in subjectAudiences and allowing
#     depth 2 accepts it and nests the actors (act.act), and the same mapping at depth 1 is refused
#     for depth (403 DelegationTooDeep);
#   - deleting a request removes it and keeps the Keycloak user, and sends nothing; deleting a Rejected one
#     changes nothing in Keycloak, and frees its address to file again (while a request exists its address is held);
#   - a decider may reject with a reason (spec.rejectReason, status.rejectReason; never emailed); admission refuses it on a create, on an approval, from a non-decider, over 500 characters, and
#     as a change without a decision change;
#   - a Conflict is re-checked on a bounded backoff and, exhausted, is Ready ConflictRetriesExhausted with one Event,
#     and still provisions once the name is freed;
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
: "${BRIDGE_RENDERED:=}" # optional: unset, the IDE sign-in steps print SKIPPED
: "${AUTHN_VERSION:?authn release, e.g. 0.61.0}"
: "${AUTHN_CHARTS:?directory holding authn.tgz and authn-crds.tgz}"
: "${AUTHN_IMAGE_DIGEST:?sha256:<digest> of ghcr.io/krateo-platformops/authn:\$AUTHN_VERSION}"
# CLIENT_ROLES and the client itself come from the realm chart (REALM_RENDERED, step 3).
# The upgrade arm (UPGRADE_FROM) runs a locally built image loaded into the cluster: no digest to pin.
# IMAGE_UNPINNED=1 (CI): an image built from this tree and loaded into the kind cluster has no registry digest.
[ -n "${UPGRADE_FROM:-}" ] || [ -n "${IMAGE_UNPINNED:-}" ] || case "$IMAGE" in *@sha256:*) ;; *) echo "IMAGE must be pinned by digest"; exit 2;; esac
[ -z "${UPGRADE_FROM:-}" ] || : "${UPGRADE_FROM_IMAGE_DIGEST:?sha256:<digest> of ghcr.io/krateo-platformops/identity-lifecycle:\$UPGRADE_FROM}"
ctx=$(kubectl config current-context 2>/dev/null || true)
[ "$ctx" = "$EXPECT_CONTEXT" ] || { echo "refusing: current context '$ctx' is not '$EXPECT_CONTEXT'"; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
KC_IMAGE="${KC_IMAGE:-quay.io/keycloak/keycloak:26.8.3@sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222}"
MAILPIT_IMAGE="axllent/mailpit:v1.28.0@sha256:c076638db1e15662150be4fb62b8a6e96ef6ba5bde90c838a0239225854830f7"
KYVERNO_CHART_VERSION=3.9.2 # Kyverno v1.19.2
NS=krateo-access-requests
KOG_VERSION="${KOG_VERSION:-0.32.0}" OASGEN_VERSION="${OASGEN_VERSION:-1.15.0}" SNOWPLOW_VERSION="${SNOWPLOW_VERSION:-1.12.90}"
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PFS=()
cleanup() { for p in "${PFS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; rm -rf "$W"; }
trap cleanup EXIT
FAILS=0; PASSES=0
pass() { echo "PASS  $*"; PASSES=$((PASSES+1)); }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
. "$ROOT/hack/openapi-rows.sh"
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
pf() { # pf <ns> <target> <local> <remote>
  # Supervised: a port-forward is bound to one pod and dies with it (a restart, a reschedule) or
  # when the API server's tunnel to a fresh node is not ready yet; restart it until the suite ends.
  # Killing the supervisor (the cleanup trap) stops its current port-forward too.
  ( trap 'kill "$c" 2>/dev/null; exit 0' TERM
    while :; do kubectl -n "$1" port-forward "$2" "$3:$4" >/dev/null 2>&1 & c=$!; wait "$c"; sleep 1; done ) & PFS+=($!)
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
  kubectl -n "$NS" get groupmemberships.identity.krateo.io -o json 2>&1 | jq -c '.items[]? | {name: .metadata.name, spec, status}' 2>&1 | head -10
  kubectl -n "$NS" get keycloakusergroupmemberships.keycloak.ogen.krateo.io -o json 2>&1 | jq -c '.items[]? | {name: .metadata.name, status}' 2>&1 | head -10
  kubectl -n krateo-system logs deploy/snowplow --tail=30 2>&1 | tail -30
  for d in $(kubectl -n krateo-system get deploy -o name 2>/dev/null | grep -i usergroupmembership); do kubectl -n krateo-system logs "$d" --tail=30 2>&1 | tail -30; done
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
# Exactly one wording per phase (matched as a pattern): this tree's mail says "account request", and so does every release from 0.21.0 on.
# The upgrade arm files its fixtures on the released release; one before 0.21.0 still says "access request", and the arm switches to the new
# wording once this tree is installed, so a mail with the old words after the upgrade is not counted as a confirmation.
CONFIRM_SUBJECT_OLD="^Confirm your Krateo access request\$"
CONFIRM_SUBJECT_NEW="^Confirm your Krateo account request\$"
CONFIRM_SUBJECT="$CONFIRM_SUBJECT_NEW"
# Keycloak's mails to an address (the set-password email), the confirmation left out.
# (and the repeat-submission notices: repeatNotice is on by default, see repnmails).
REPEAT_SUBJECTS='["You already have a Krateo account","Your Krateo request is already being reviewed"]'
kcmails() { curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200" | jq -r --arg c "$CONFIRM_SUBJECT" --argjson r "$REPEAT_SUBJECTS" '[.messages[] | select((.Subject | test($c) | not) and (.Subject | IN($r[]) | not))] | length'; }
# The notices sent to an address that filed again while it already had a request.
repnmails() { curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200" | jq -r --argjson r "$REPEAT_SUBJECTS" '[.messages[] | select(.Subject | IN($r[]))] | length'; }
confmails() { curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200" | jq -r --arg c "$CONFIRM_SUBJECT" '[.messages[] | select((.Subject | test($c)))] | length'; }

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
# The chart's user profile: the KeycloakUserProfile spec is Keycloak's UPConfig (the KOG's fields
# are Keycloak's) once the KOG's configurationRef and realm are dropped.
UPROFILE=$(python3 -I - "$REALM_RENDERED" <<'PY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
ups = [d for d in docs if d.get("kind") == "KeycloakUserProfile"]
assert len(ups) == 1, "want one KeycloakUserProfile"
spec = dict(ups[0]["spec"]); spec.pop("configurationRef", None); spec.pop("realm", None)
print(json.dumps(spec))
PY
)
echo "      user profile from the chart: attributes $(jq -c '[.attributes[].name]' <<<"$UPROFILE"), $(jq -c '.attributes[]|select(.name=="krateo-access-request-uid")|{permissions,validations}' <<<"$UPROFILE")"
A -X PUT "$KC/admin/realms/$REALM/users/profile" -d "$UPROFILE" >/dev/null && pass "the chart's user profile applied to realm $REALM" || { fail "user profile"; exit 1; }
expect "$(A "$KC/admin/realms/$REALM" | jq -r '[.actionTokenGeneratedByAdminLifespan,.registrationAllowed,.verifyEmail]|map(tostring)|join("/")')" \
  "$(jq -r '[.actionTokenGeneratedByAdminLifespan,.registrationAllowed,.verifyEmail]|map(tostring)|join("/")' <<<"$REALM_JSON")" "Keycloak holds the chart's lifespan and flags"
# identity-lifecycle's client and its realm-management roles, exactly as the realm chart renders
# them (krateo-keycloak-realm >= 0.5.0, identityLifecycle.enabled): the KeycloakClient and the
# KeycloakServiceAccountRoleMapping. The chart's KOG applies them in a real install; here the same
# specs go through the admin REST API. The secret is generated per run (the chart's ESO Password
# generator in a real install) and set on the client and in the Secret the chart names.
ILC=$(python3 -I - "$REALM_RENDERED" <<'PY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
cl = [d["spec"] for d in docs if d.get("kind") == "KeycloakClient" and d["spec"].get("clientId") == "identity-lifecycle"]
rm = [d["spec"] for d in docs if d.get("kind") == "KeycloakServiceAccountRoleMapping" and d["spec"].get("clientId") == "identity-lifecycle"]
assert len(cl) == 1 and len(rm) == 1, "the realm chart must render identity-lifecycle's KeycloakClient and its role mapping (identityLifecycle.enabled, krateo-keycloak-realm >= 0.5.0)"
c = {k: v for k, v in cl[0].items() if k not in ("configurationRef", "realm", "clientSecretRef")}
print(json.dumps({"client": c, "secretRef": cl[0]["clientSecretRef"], "roleClientId": rm[0]["roleClientId"], "roles": rm[0]["roles"]}))
PY
) || { fail "the realm chart does not render identity-lifecycle's client"; exit 1; }
CLIENT_ROLES=$(jq -r '.roles|join(",")' <<<"$ILC"); ILC_SECRET_NAME=$(jq -r .secretRef.name <<<"$ILC"); ILC_SECRET_KEY=$(jq -r .secretRef.key <<<"$ILC")
echo "      identity-lifecycle client from the chart: $(jq -c .client <<<"$ILC"); roles $(jq -r .roleClientId <<<"$ILC"): $CLIENT_ROLES; secret $ILC_SECRET_NAME/$ILC_SECRET_KEY"
expect "$(jq -r '[.client.publicClient, .client.serviceAccountsEnabled, .client.standardFlowEnabled, .client.directAccessGrantsEnabled]|map(tostring)|join("/")' <<<"$ILC")" "false/true/false/false" "the chart's client is confidential, service account only, no browser flows"
# The body goes through a file: A sends the admin token as a header read from curl's stdin (-H @-),
# so a body on stdin (-d @-) would never arrive.
jq --arg cs "$CS" '.client + {secret: $cs}' <<<"$ILC" > "$W/ilc-client.json"
A -X POST "$KC/admin/realms/krateo/clients" -d @"$W/ilc-client.json" -o /dev/null && pass "the chart's identity-lifecycle client is created" || fail "the chart's identity-lifecycle client"
CID=$(A "$KC/admin/realms/krateo/clients?clientId=identity-lifecycle" | jq -r '.[0].id')
SA=$(A "$KC/admin/realms/krateo/clients/$CID/service-account-user" | jq -r .id)
RM=$(A "$KC/admin/realms/krateo/clients?clientId=$(jq -r .roleClientId <<<"$ILC")" | jq -r '.[0].id')
# The adoption binding: does the chart's realm keep the attribute the controller sets at
# creation? An observation (the realm chart owns the user profile): with no declaration and no
# unmanaged-attribute policy, Keycloak drops it, and the controller then never adopts.
A -X POST "$KC/admin/realms/krateo/users" -d '{"username":"e2e-attr-probe","enabled":true,"email":"probe@e2e.example.invalid","firstName":"P","lastName":"R","attributes":{"krateo-access-request-uid":["probe-uid"]}}'
PROBE=$(A "$KC/admin/realms/krateo/users?username=e2e-attr-probe&exact=true" | jq -r '.[0].attributes["krateo-access-request-uid"][0] // "DROPPED"')
UPCFG=$(A "$KC/admin/realms/krateo/users/profile" | jq -c '{unmanagedAttributePolicy, declared: [.attributes[].name]}')
echo "      user profile: $UPCFG"
expect "$PROBE" "probe-uid" "the realm keeps krateo-access-request-uid on an admin create (the adoption binding)"
A -X DELETE "$KC/admin/realms/krateo/users/$(A "$KC/admin/realms/krateo/users?username=e2e-attr-probe&exact=true" | jq -r '.[0].id')"
ROLES=$(for r in ${CLIENT_ROLES//,/ }; do A "$KC/admin/realms/krateo/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/krateo/users/$SA/role-mappings/clients/$RM" -d "$ROLES" \
  && pass "client identity-lifecycle: realm-management $CLIENT_ROLES only" || fail "client roles"
expect "$(A "$KC/admin/realms/krateo/users/$SA/role-mappings/clients/$RM" | jq -r '[.[].name]|sort|join(",")')" \
  "$(tr ',' '\n' <<<"$CLIENT_ROLES" | sort | paste -sd, -)" "the client holds exactly those roles"

# Keycloak >= 26.8.2 answers 401 at the admin API to a token without the client scope kc-admin-api. The realm chart
# (>= 0.19.0) renders it as a default scope of identity-lifecycle's client (KeycloakClientDefaultClientScope); an older
# Keycloak has no such scope, and the chart is then rendered with identityLifecycle.extraDefaultClientScopes=[].
ADMIN_SCOPE=$(A "$KC/admin/realms/krateo/client-scopes" | jq -r '.[] | select(.name == "kc-admin-api") | .id')
CHART_SCOPES=$(python3 -I - "$REALM_RENDERED" <<'PY'
import sys, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if d and d.get("kind") == "KeycloakClientDefaultClientScope" and d["spec"].get("clientId") == "identity-lifecycle":
        print(d["spec"]["clientScope"])
PY
)
# admin_code <client>: what the admin API answers to that client's token; its secret comes on stdin.
admin_code() {
  local tok
  tok=$(curl -s "$KC/realms/krateo/protocol/openid-connect/token" -d grant_type=client_credentials -d "client_id=$1" --data-urlencode "client_secret@-" | jq -r '.access_token // empty')
  [ -n "$tok" ] || { echo "no token"; return; }
  printf 'Authorization: Bearer %s\n' "$tok" | curl -s -o /dev/null -w '%{http_code}' -H @- "$KC/admin/realms/krateo/users?max=1"
}
if [ -n "$ADMIN_SCOPE" ]; then
  expect "$CHART_SCOPES" "kc-admin-api" "the chart gives identity-lifecycle's client kc-admin-api as a default scope"
  expect "$(printf %s "$CS" | admin_code identity-lifecycle)" 401 "control: without it this Keycloak issues the token and refuses it at the admin API"
  A -X PUT "$KC/admin/realms/krateo/clients/$CID/default-client-scopes/$ADMIN_SCOPE" && pass "kc-admin-api assigned as the chart renders it" || fail "assign kc-admin-api"
else
  expect "$CHART_SCOPES" "" "this Keycloak has no kc-admin-api, and the chart renders none"
fi
expect "$(printf %s "$CS" | admin_code identity-lifecycle)" 200 "the admin API accepts identity-lifecycle's token"

step "4. Kyverno chart $KYVERNO_CHART_VERSION (v1.19.2)"
# KYVERNO_VALUES (optional, with TENANT_POLICY): the grants Kyverno's controllers need for that policy, in
# place before the policy exists (Kyverno checks them when a policy is created).
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" ${KYVERNO_VALUES:+-f "$KYVERNO_VALUES"} \
  -n kyverno --create-namespace --wait --timeout 10m > "$W/kyverno.log" 2>&1 \
  && pass "kyverno installed" || { fail "kyverno install"; tail -20 "$W/kyverno.log"; diagnose; exit 1; }
expect "$(kubectl -n kyverno get deploy kyverno-admission-controller -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/.*://')" \
  "v1.19.2" "admission controller is v1.19.2"
for r in namespacedmutatingpolicies namespacedvalidatingpolicies; do
  kubectl get crd "$r.policies.kyverno.io" -o jsonpath='{.spec.versions[?(@.name=="v1")].served}' | grep -q true \
    && pass "$r.policies.kyverno.io/v1 served" || fail "$r v1 not served"
done

# authn's side of the username check, as the real authn reads it (authn 0.44.0,
# internal/helpers/kube/config/availability.go): a <name>-clientconfig Secret in authn's
# namespace holds the name (claimed when it carries authn.krateo.io/claim, held otherwise); a
# RoleBinding naming the User binds it.
take_claimed() { kubectl -n krateo-system create secret generic "$1-clientconfig" --from-literal=e2e=held >/dev/null && kubectl -n krateo-system annotate secret "$1-clientconfig" authn.krateo.io/claim=e2e-identity >/dev/null; }
take_bound() { kubectl -n default create rolebinding "e2e-bound-$1" --clusterrole=view --user="$1" >/dev/null; }
# A name PROVISIONED in authn (name_provisioned): a basic User, or a ServiceAccount mapping, named
# exactly the username in authn's namespace. authn checks only that the object exists (a Get by
# name); it never resolves the password Secret or the referenced ServiceAccount, so neither is
# created. Each stands for a user who has NEVER signed in, which is the case to pin: authn answers
# in a fixed order (reserved, invalid, the <name>-clientconfig Secret, provisioned, bound), so a
# basic User who HAS signed in reads name_claimed (take_claimed covers that). On a live cluster
# (on the path-mode test install: every admin is a basic User) both mean the same thing to a requester: that name is
# someone else's.
take_provisioned_user() { kubectl apply -f - >/dev/null <<EOF
apiVersion: basic.authn.krateo.io/v1alpha1
kind: User
metadata:
  name: $1
  namespace: krateo-system
spec:
  displayName: e2e $1
  avatarURL: https://e2e.example.invalid/avatar.png
  passwordRef:
    name: e2e-no-such-secret
    namespace: krateo-system
    key: password
EOF
}
take_provisioned_sa() { kubectl apply -f - >/dev/null <<EOF
apiVersion: serviceaccount.authn.krateo.io/v1alpha1
kind: ServiceAccount
metadata:
  name: $1
  namespace: krateo-system
spec:
  serviceAccountRef:
    name: e2e-no-such-serviceaccount
    namespace: krateo-system
EOF
}
# Never signed in: no <name>-clientconfig, so authn's answer can only be name_provisioned.
never_signed_in() { kubectl -n krateo-system get secret "$1-clientconfig" >/dev/null 2>&1 && echo signed-in || echo never; }
# authn refusing the controller (its mapping's spec.usernameCheck.allowed false: 403
# UsernameCheckNotAllowed), and authn not answering (scaled to zero: unreachable).
MAPPING="-n krateo-system serviceaccounts.serviceaccount.authn.krateo.io identity-lifecycle-controller"
authn_refuse() { kubectl patch $MAPPING --type merge -p '{"spec":{"usernameCheck":{"allowed":false}}}' >/dev/null; }
authn_allow() { kubectl patch $MAPPING --type merge -p '{"spec":{"usernameCheck":{"allowed":true}}}' >/dev/null; }
authn_down() { kubectl -n krateo-system scale deploy/authn --replicas=0 >/dev/null; kubectl -n krateo-system wait --for=delete pod -l app.kubernetes.io/name=authn --timeout=120s >/dev/null 2>&1; }
# Back up: the pod ready AND its address in the Service's endpoints (a ready pod is reachable
# through the Service only once kube-proxy has its endpoint; until then a call is a transport
# error, which the controller rightly answers Retry).
authn_endpoint_ready() { [ "$(kubectl -n krateo-system get endpointslices -l kubernetes.io/service-name=authn-internal -o json | jq '[.items[].endpoints[]? | select(.conditions.ready)] | length')" -ge 1 ]; }
authn_up() {
  kubectl -n krateo-system scale deploy/authn --replicas=1 >/dev/null
  kubectl -n krateo-system rollout status deploy/authn --timeout=300s >/dev/null
  waitFor 60 authn_endpoint_ready; sleep 5
}
mapping_crd() { # mapping_crd with|without: authn's ServiceAccount mapping CRD, with or without spec.usernameCheck
  local uc=""
  [ "$1" = with ] && uc='usernameCheck: {type: object, properties: {allowed: {type: boolean}}}'
  kubectl apply -f - >/dev/null <<EOF
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: serviceaccounts.serviceaccount.authn.krateo.io}
spec:
  group: serviceaccount.authn.krateo.io
  scope: Namespaced
  names: {kind: ServiceAccount, plural: serviceaccounts, singular: serviceaccount, listKind: ServiceAccountList}
  versions:
    - name: v1alpha1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              properties:
                serviceAccountRef: {type: object, properties: {namespace: {type: string}, name: {type: string}}}
                principal: {type: string}
                $uc
EOF
}

step "5. identity-lifecycle charts from this tree, image $IMAGE"
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
kubectl create ns krateo-system >/dev/null 2>&1
printf %s "$CS" | kubectl -n krateo-system create secret generic "$ILC_SECRET_NAME" --from-file="$ILC_SECRET_KEY"=/dev/stdin >/dev/null
HSSECRET="$(openssl rand -hex 24)"
kubectl -n krateo-system create secret generic hubspot-signing --from-literal=secret="$HSSECRET" >/dev/null
CRDS_CHART="$W/identity-lifecycle-crds"; CRDS_ARGS=()
[ -z "${UPGRADE_FROM:-}" ] || { CRDS_CHART=oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds; CRDS_ARGS=(--version "$UPGRADE_FROM"); }
helm install il-crds "$CRDS_CHART" ${CRDS_ARGS[@]+"${CRDS_ARGS[@]}"} -n krateo-system --wait > "$W/crds.log" 2>&1 \
  && pass "CRD chart installed" || { fail "CRD chart"; cat "$W/crds.log"; exit 1; }
cat > "$W/values.yaml" <<EOF
# An approved user joins the tenants group through a GroupMembership, written by keycloak-config-kog (step 5b):
# the controller needs its KeycloakUserGroupMembershipConfiguration, which step 5b creates.
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
image: {repository: "${IMAGE%%:*}", tag: "${IMAGE#*:}", pullPolicy: IfNotPresent}
controller: {pollInterval: 15s}
# The HubSpot copy below needs retention (the render refuses it without), and retention needs the audit plane: a window no
# request of this run reaches (10 years) and an OTLP endpoint nothing listens on (a sink down only keeps and warns).
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: "http://127.0.0.1:4318"
accessRequest:
  enabled: true
  namespace: $NS
  retention:
    afterDecision: 87600h
  keycloak:
    url: http://keycloak.idp.svc.cluster.local:8080
    realm: krateo
    issuer: http://keycloak.idp.svc.cluster.local:8080/realms/krateo
    clientId: identity-lifecycle
    clientSecretRef: {name: $ILC_SECRET_NAME, key: $ILC_SECRET_KEY}
  authn:
    url: http://authn-internal.krateo-system.svc.cluster.local:8090
    namespace: krateo-system
  confirmation:
    linkBaseUrl: https://cmp.e2e.invalid/request-access/confirm
    ttl: 4m
    # The chart refuses a confirmations cap under pageGlobalRatePerMinute x replicas x resultTtl
    # (600 x 1 x 1m here): left-behind tickets must never fill it.
    maxStoredConfirmations: 900
    # The resend's per-request interval, short enough to see a second one allowed.
    resendInterval: 20s
  smtp:
    mode: plain
    host: mailpit.mail.svc.cluster.local
    port: 1025
    mailbox: noreply@e2e.example.invalid
  # A Conflict is re-checked on a short bounded backoff, so step 10b0 sees it exhausted.
  conflictRetry: {backoffBase: 2s, backoffMax: 4s, maxAttempts: 3}
  # The CRM copy on (HubSpot), but unreachable and without its token: it must never block a request.
  crm:
    enabled: true
    provider: hubspot
    hubspot:
      portalId: "1"
      formGuid: e2e-unreachable
      formsUrl: https://hubspot-forms.invalid
      apiUrl: https://hubspot-api.invalid
      processingConsentText: e2e
      tokenSecretRef: {name: hubspot-private-app-absent, key: token}
  intake:
    enabled: true
    ratePerMinute: 600
    burst: 100
    # The chart refuses a shared bucket under 10x the per-client one (one client at its limit
    # must never exhaust it for everyone): every call here comes from one client.
    globalRatePerMinute: 6000
    globalBurst: 1000
    # Every call comes from one client (the port-forward): the page's buckets are opened up so
    # the controller's persisted budget is what is tested (the buckets are unit-tested).
    pageRatePerMinute: 600
    pageBurst: 100
    pageGlobalRatePerMinute: 600
    pageGlobalBurst: 100
    tokenChecksPerMinute: 600
    tokenBurst: 100
    # The resend's per-client bucket, opened up like the page's: every call is from one client.
    resendRatePerMinute: 20
    resendBurst: 20
    resendGlobalRatePerMinute: 200
    # A port-forward reaches the pod from 127.0.0.1: no proxy is trusted in practice.
    trustedProxies: [10.0.0.0/8]
    publicBaseUrl: https://cmp.e2e.invalid
    hubspotWebhook: {enabled: true, secretName: hubspot-signing, secretKey: secret, allowV2: true}
EOF
# The upgrade arm's fixtures must outlive the upgrade: its confirmation link is checked after it.
[ -z "${UPGRADE_FROM:-}" ] || sed -i.bak 's/^    ttl: 4m$/    ttl: 30m/' "$W/values.yaml"
# The upgrade arm never reaches step 10b0 that uses accessRequest.conflictRetry.
[ -z "${UPGRADE_FROM:-}" ] || sed -i.bak '/^  conflictRetry: /d' "$W/values.yaml"
# The render gate, against the cluster (helm looks the CRD up). Its negative arm: an authn
# mapping CRD without spec.usernameCheck (as an authn before the check serves it) fails the
# install loudly. Its positive arm: authn-crds 0.44.0, the real one.
mapping_crd without
out=$(helm install il "$W/identity-lifecycle" -n krateo-system -f "$W/values.yaml" --dry-run=server 2>&1)
grep -q 'serves no version with spec.usernameCheck' <<<"$out" && pass "the render fails against an authn CRD without spec.usernameCheck" || fail "gate: $out"
kubectl delete crd serviceaccounts.serviceaccount.authn.krateo.io --wait >/dev/null

step "5a. authn $AUTHN_VERSION, the real one (charts and image verified by digest)"
helm install authn-crds "$AUTHN_CHARTS/authn-crds.tgz" -n krateo-system --wait > "$W/authn-crds.log" 2>&1 \
  && pass "authn-crds $AUTHN_VERSION installed" || { fail "authn-crds"; cat "$W/authn-crds.log"; exit 1; }
expect "$(kubectl get crd serviceaccounts.serviceaccount.authn.krateo.io -o json | jq -r '[.spec.versions[] | select(.served) | .schema.openAPIV3Schema.properties.spec.properties.usernameCheck != null] | any')" \
  true "authn-crds serves spec.usernameCheck (the gate's positive arm, live)"
expect "$(kubectl get crd serviceaccounts.serviceaccount.authn.krateo.io -o json | jq -r '[.spec.versions[] | select(.served) | .schema.openAPIV3Schema.properties.spec.properties.delegation.properties | has("subjectTokens") and has("audiences")] | any')" \
  true "authn-crds serves spec.delegation.subjectTokens and audiences (the IDE leg needs authn >= 0.52.0)"
# authn signs its own tokens with an RSA key of its Secret: made here, piped, never on disk.
openssl genrsa 2048 2>/dev/null | kubectl -n krateo-system create secret generic authn-jwt-signing-key --from-file=private.pem=/dev/stdin >/dev/null \
  && pass "authn's JWT signing key (generated in the pipe)" || fail "authn signing key"
# authn >= 0.46.0 fences its internal port with a NetworkPolicy whose default peers assume the
# release name identity-lifecycle; this release is "il", so the peers are its controller's labels.
cat > "$W/authn-values.yaml" <<AVEOF
internal:
  networkPolicy:
    from:
      - podSelector:
          matchLabels: {app.kubernetes.io/name: identity-lifecycle, app.kubernetes.io/instance: il}
AVEOF
helm install authn "$AUTHN_CHARTS/authn.tgz" -n krateo-system -f "$W/authn-values.yaml" --set "image.tag=$AUTHN_VERSION@$AUTHN_IMAGE_DIGEST" --wait --timeout 10m > "$W/authn.log" 2>&1 \
  && pass "authn $AUTHN_VERSION installed" || { fail "authn install"; tail -20 "$W/authn.log"; diagnose; exit 1; }
expect "$(kubectl -n krateo-system get deploy authn -o jsonpath='{.spec.template.spec.containers[0].image}')" \
  "ghcr.io/krateo-platformops/authn:$AUTHN_VERSION@$AUTHN_IMAGE_DIGEST" "authn runs the pinned image"
expect "$(kubectl -n krateo-system get svc authn-internal -o jsonpath='{.spec.type}/{.spec.ports[0].port}')" "ClusterIP/8090" "authn's internal listener: Service authn-internal, ClusterIP, 8090"
pf krateo-system svc/authn-internal 18190 8090
pf krateo-system svc/authn 18191 8082
waitFor 30 curl -s -o /dev/null http://localhost:18190/usernames/check || { fail "authn port-forwards"; exit 1; }
expect "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"username":"x"}' http://localhost:18190/usernames/check)" 401 "authn internal: 401 without a Bearer token"
expect "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"username":"x"}' http://localhost:18191/usernames/check)" 404 "authn public: no /usernames/check (404)"
# One provider version for the whole run, also in the upgrade arms: it is installed here, before identity-lifecycle (the released one, then
# this tree) and stays. Providers go first when upgrading (see the README, "Upgrading"), and the release under upgrade is then already
# served by a provider that has spec.expectedUserId.
step "5b. keycloak-config-kog $KOG_VERSION: the only writer of memberships, with its own Keycloak client (not identity-lifecycle's)"
# The KOG's client: realm-management roles for what the membership kind does, a token lifespan longer than this run
# (the chart's ESO rotation is not installed here: the token is minted once, in the cluster, so its issuer is the
# one the admin API is called with). Its secret is generated per run and piped, never printed.
KOGSEC="$(openssl rand -hex 16)"
A -X POST "$KC/admin/realms/krateo/clients" -d "$(jq -nc --arg s "$KOGSEC" '{clientId:"e2e-kog",name:"e2e-kog",protocol:"openid-connect",publicClient:false,serviceAccountsEnabled:true,standardFlowEnabled:false,directAccessGrantsEnabled:false,secret:$s,attributes:{"access.token.lifespan":"10800"}}')" -o /dev/null \
  && pass "the KOG's own client e2e-kog is created" || { fail "the KOG's client"; exit 1; }
KOG_CID=$(A "$KC/admin/realms/krateo/clients?clientId=e2e-kog" | jq -r '.[0].id')
KOG_SA=$(A "$KC/admin/realms/krateo/clients/$KOG_CID/service-account-user" | jq -r .id)
KOG_ROLES=$(for r in manage-users view-users query-users query-groups view-realm; do A "$KC/admin/realms/krateo/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/krateo/users/$KOG_SA/role-mappings/clients/$RM" -d "$KOG_ROLES" \
  && pass "client e2e-kog: realm-management manage-users, view-users, query-users, query-groups, view-realm" || fail "e2e-kog roles"
[ -z "$ADMIN_SCOPE" ] || A -X PUT "$KC/admin/realms/krateo/clients/$KOG_CID/default-client-scopes/$ADMIN_SCOPE" || fail "e2e-kog: assign kc-admin-api"
expect "$(printf %s "$KOGSEC" | admin_code e2e-kog)" 200 "the admin API accepts the KOG's token"
[ "$KOG_CID" != "$CID" ] && pass "the KOG's client is not identity-lifecycle's ($CID)" || fail "the KOG and identity-lifecycle share a client"
# Admin events with their details: who wrote what (authDetails.clientId is the client's internal id).
A "$KC/admin/realms/krateo/events/config" | jq -c '. + {adminEventsEnabled: true, adminEventsDetailsEnabled: true}' > "$W/events-config.json"
A -X PUT "$KC/admin/realms/krateo/events/config" -d @"$W/events-config.json" \
  && pass "the realm records admin events, with details" || fail "admin events config"
KOG_TOKEN=$(printf %s "$KOGSEC" | kubectl -n idp run kog-token --rm -i --quiet --restart=Never --image=curlimages/curl:8.11.1 --command -- \
  sh -c 'read -r s; curl -sf http://keycloak.idp.svc.cluster.local:8080/realms/krateo/protocol/openid-connect/token -d grant_type=client_credentials -d client_id=e2e-kog --data-urlencode "client_secret=$s"' \
  | jq -r '.access_token // empty')
[ -n "$KOG_TOKEN" ] && pass "the KOG's bearer token (minted in the cluster, never printed)" || { fail "the KOG's token"; exit 1; }
# The RESTActions of the membership kind call Keycloak through the snowplow Endpoint Secret (server-url, token) the chart
# renders with External Secrets (not installed here, so auth.externalSecret.enabled=false below): the same token, in both Secrets.
printf %s "$KOG_TOKEN" | kubectl -n krateo-system create secret generic keycloak-admin-token --from-file=token=/dev/stdin >/dev/null \
  && printf %s "$KOG_TOKEN" | kubectl -n krateo-system create secret generic keycloak-admin-endpoint --from-literal=server-url=http://keycloak.idp.svc.cluster.local:8080 --from-file=token=/dev/stdin >/dev/null \
  && pass "the bearer token Secret and the snowplow Endpoint Secret (server-url, token)" || { fail "the KOG's Secrets"; exit 1; }
unset KOG_TOKEN
KOGW="$W/kog"; mkdir -p "$KOGW"
P=oci://ghcr.io/krateo-platformops/charts
for c in "$P/oasgen-provider-crds --version $OASGEN_VERSION" "$P/oasgen-provider --version $OASGEN_VERSION" "$P/snowplow-crds --version $SNOWPLOW_VERSION" "$P/snowplow --version $SNOWPLOW_VERSION" \
  "oci://ghcr.io/krateo-blueprints/charts/keycloak-config-kog --version $KOG_VERSION"; do
  helm pull $c --destination "$KOGW" > "$W/kogpull.log" 2>&1 || { fail "pull $c"; cat "$W/kogpull.log"; exit 1; }
done
echo "      pulled: oasgen-provider $OASGEN_VERSION, snowplow $SNOWPLOW_VERSION, keycloak-config-kog $KOG_VERSION"
helm install snowplow-crds "$KOGW/snowplow-crds-$SNOWPLOW_VERSION.tgz" -n krateo-system --wait > "$W/s1.log" 2>&1 && pass "snowplow-crds" || { fail "snowplow-crds"; tail "$W/s1.log"; exit 1; }
helm install snowplow "$KOGW/snowplow-$SNOWPLOW_VERSION.tgz" -n krateo-system --set service.type=ClusterIP \
  --set resources.limits.cpu=2 --set resources.limits.memory=2Gi --set resources.requests.cpu=500m --set resources.requests.memory=512Mi > "$W/s2.log" 2>&1 \
  && pass "snowplow chart" || { fail "snowplow chart"; tail "$W/s2.log"; exit 1; }
kubectl -n krateo-system rollout status deploy/snowplow --timeout=900s >/dev/null && pass "snowplow Ready" || { fail "snowplow not Ready"; diagnose; exit 1; }
cat > "$KOGW/oasgen-values.yaml" <<YAML
rdc:
  env:
    URL_SNOWPLOW: http://snowplow.krateo-system.svc.cluster.local:8081
    URL_AUTHN: http://authn.krateo-system.svc.cluster.local:8082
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
helm install oasgen-provider-crds "$KOGW/oasgen-provider-crds-$OASGEN_VERSION.tgz" -n krateo-system --wait > "$W/o1.log" 2>&1 && pass "oasgen-provider-crds" || { fail "oasgen crds"; tail "$W/o1.log"; exit 1; }
helm install oasgen-provider "$KOGW/oasgen-provider-$OASGEN_VERSION.tgz" -n krateo-system -f "$KOGW/oasgen-values.yaml" --wait --timeout 10m > "$W/o2.log" 2>&1 && pass "oasgen-provider" || { fail "oasgen"; tail "$W/o2.log"; exit 1; }
# Only the membership kind. keycloak-config-kog >= 0.22.0 admits a KOG object only in its release namespace and
# admission.allowedNamespaces: the namespace the requests (and so their GroupMemberships) live in is listed, explicitly.
only_kinds() { helm show values "$1" | python3 -I -c "
import sys, yaml
v = yaml.safe_load(sys.stdin)
print(' '.join('--set restDefinitions.%s.enabled=false' % k for k in v['restDefinitions'] if k != 'usergroupmembership'))"; }
helm install keycloak-config-kog "$KOGW/keycloak-config-kog-$KOG_VERSION.tgz" -n krateo-system $(only_kinds "$KOGW/keycloak-config-kog-$KOG_VERSION.tgz") \
  --set keycloak.baseUrl=http://keycloak.idp.svc.cluster.local:8080 --set auth.externalSecret.enabled=false \
  --set "admission.allowedNamespaces={$NS}" > "$W/k1.log" 2>&1 \
  && pass "keycloak-config-kog $KOG_VERSION installed (membership kind only; admission.allowedNamespaces=[$NS])" || { fail "KOG chart"; tail -20 "$W/k1.log"; exit 1; }
waitFor 90 kubectl -n krateo-system wait --for=condition=Ready restdefinition --all --timeout=5s && pass "every RestDefinition Ready" || { fail "RDs not Ready"; kubectl -n krateo-system get restdefinitions; exit 1; }
waitFor 30 kubectl get crd keycloakusergroupmemberships.keycloak.ogen.krateo.io && pass "the KeycloakUserGroupMembership CRD is served" || { fail "the KOG CRD"; exit 1; }
kubectl apply -f - >/dev/null <<YAML
apiVersion: keycloak.ogen.krateo.io/v1alpha1
kind: KeycloakUserGroupMembershipConfiguration
metadata:
  name: keycloak-admin
  namespace: krateo-system
spec:
  authentication:
    bearer:
      tokenRef:
        name: keycloak-admin-token
        namespace: krateo-system
        key: token
YAML

# UPGRADE_FROM: the release under upgrade is installed from the published charts and image (the upgrade
# arm, hack/e2e-upgrade-arm.sh, upgrades it to this tree); otherwise this tree's chart.
IL_CHART="$W/identity-lifecycle"; IL_ARGS=()
[ -z "${UPGRADE_FROM:-}" ] || { IL_CHART=oci://ghcr.io/krateo-platformops/charts/identity-lifecycle
  IL_ARGS=(--version "$UPGRADE_FROM" --set image.repository=ghcr.io/krateo-platformops/identity-lifecycle --set "image.tag=$UPGRADE_FROM@$UPGRADE_FROM_IMAGE_DIGEST"); }
# The released chart's values schema is closed and may predate keys of this tree: the release under upgrade
# is installed from the full values file reduced to the keys that chart's own values.schema.json declares
# (hack/values-for-schema.sh; any start version, no per-version file), the upgrade then applies the full one.
INSTALL_VALUES="$W/values.yaml"
if [ -n "${UPGRADE_FROM:-}" ]; then
  mkdir -p "$W/start-chart"
  helm pull "$IL_CHART" --version "$UPGRADE_FROM" --untar --untardir "$W/start-chart" > /dev/null
  "$ROOT/hack/values-for-schema.sh" "$W/values.yaml" "$W/start-chart/identity-lifecycle/values.schema.json" > "$W/values-released.yaml" 2> "$W/values-released.log" \
    && pass "the starting values for $UPGRADE_FROM: $(grep -c '^KEPT' "$W/values-released.log") keys kept, $(grep -c '^DROPPED' "$W/values-released.log") dropped (not in its schema)" \
    || { fail "starting values for $UPGRADE_FROM"; cat "$W/values-released.log"; exit 1; }
  grep '^DROPPED' "$W/values-released.log" | sed 's/^/      /'
  INSTALL_VALUES="$W/values-released.yaml"
  # The CRM copy is OFF through the upgrade arm (the shared values file switches it on, unreachable, for the fresh arm): a release that
  # has accessRequest.crm (0.19.0 and later) is installed with it off, so that no request carries a CRM status. A release that does not
  # have the key drops it, and its copy is off by default.
  printf 'accessRequest:\n  crm:\n    enabled: false\n' > "$W/crm-off-start.yaml"
  "$ROOT/hack/values-for-schema.sh" "$W/crm-off-start.yaml" "$W/start-chart/identity-lifecycle/values.schema.json" > "$W/crm-off-released.yaml" 2> /dev/null \
    || { fail "the CRM-off start values for $UPGRADE_FROM"; exit 1; }
fi
helm install il "$IL_CHART" ${IL_ARGS[@]+"${IL_ARGS[@]}"} -n krateo-system -f "$INSTALL_VALUES" ${UPGRADE_FROM:+-f "$W/crm-off-released.yaml"} --wait --timeout 5m > "$W/il.log" 2>&1 \
  && pass "chart installed" || { fail "chart install"; cat "$W/il.log"; diagnose; exit 1; }
if [ -z "${UPGRADE_FROM:-}" ]; then
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "$IMAGE" "controller runs the pinned image"
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-intake -o jsonpath='{.spec.template.spec.containers[0].image}')" "$IMAGE" "intake runs the pinned image"
fi
for k in namespacedmutatingpolicy namespacedvalidatingpolicy; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
    && pass "$k ready" || fail "$k not ready: $(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus}')"
done
ISA=system:serviceaccount:krateo-system:identity-lifecycle-intake
CSA=system:serviceaccount:krateo-system:identity-lifecycle-controller
if [ -z "${UPGRADE_FROM:-}" ]; then # the upgrade arm installs the released chart first and checks these after the upgrade
expect "$(kubectl auth can-i create accessrequestsubmissions.identity.krateo.io -n $NS --as $ISA)" yes "intake may create submissions in $NS"
expect "$(kubectl auth can-i create accessrequestconfirmations.identity.krateo.io -n $NS --as $ISA)" yes "intake may create confirmations in $NS"
expect "$(kubectl auth can-i get accessrequestconfirmations.identity.krateo.io -n $NS --as $ISA)/$(kubectl auth can-i delete accessrequestconfirmations.identity.krateo.io -n $NS --as $ISA)" yes/yes "intake may get and delete confirmations (read once, by ticket)"
expect "$(kubectl auth can-i list accessrequestconfirmations.identity.krateo.io -n $NS --as $ISA)/$(kubectl auth can-i watch accessrequestconfirmations.identity.krateo.io -n $NS --as $ISA)" no/no "intake may NOT list or watch confirmations"
expect "$(kubectl auth can-i create accessrequests.identity.krateo.io -n $NS --as $ISA)" no "intake may NOT create an AccessRequest"
expect "$(kubectl auth can-i get accessrequestsubmissions.identity.krateo.io -n $NS --as $ISA)" no "intake may NOT get submissions"
expect "$(kubectl auth can-i list accessrequestsubmissions.identity.krateo.io -n $NS --as $ISA)" no "intake may NOT list them"
expect "$(kubectl auth can-i create accessrequestsubmissions.identity.krateo.io -n default --as $ISA)" no "intake may NOT create elsewhere"
expect "$(kubectl auth can-i get secrets -n krateo-system --as $CSA)" no "controller may NOT get Secrets in krateo-system (they are mounted)"
expect "$(kubectl auth can-i list secrets -A --as $CSA)" no "controller has no cluster-wide Secret list"
expect "$(kubectl -n krateo-system get serviceaccounts.serviceaccount.authn.krateo.io identity-lifecycle-controller -o jsonpath='{.spec.serviceAccountRef.name}/{.spec.usernameCheck.allowed}')" \
  "identity-lifecycle-controller/true" "authn mapping CR: the controller's ServiceAccount opted in"
expect "$(kubectl auth can-i list accessrequests.identity.krateo.io -A --as $CSA)" no "controller has no cluster-wide accessrequests"
fi
# A ResourceQuota refuses every create of what it counts (403) until the quota controller has
# computed its usage, which for a just-installed CRD can take its full resync period (5m). The
# intake answers 503 meanwhile. Wait for every counted resource to carry a used value.
quota_ready() { kubectl -n $NS get resourcequota "$1" -o json | jq -e '(.spec.hard|keys) - ((.status.used // {})|keys) | length == 0' >/dev/null; }
T0=$(date +%s)
for q in identity-lifecycle-access-requests identity-lifecycle-access-request-submissions; do
  waitFor 240 quota_ready "$q" && pass "quota $q has its usage computed ($(( $(date +%s) - T0 ))s after the install)" || { fail "quota $q never computed its usage"; exit 1; }
done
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
# An administrator decides as a member of the decider group admins: the chart default
# (deciders.groups [admins], the realm baseline's group), deliberately not overridden above.
ADMIN=(--as e2e-admin --as-group admins)
decide() { kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$1" --type merge -p "{\"spec\":{\"decision\":\"$2\"}}"; }
# The access-requests portal page (a separate chart that creates no RBAC) is readable by the deciders
# only because the chart's deciders Role grants it: one source for who the deciders are. Asked as a
# SubjectAccessReview (what `kubectl auth can-i` sends) so the answer does not depend on kubectl
# resolving the widgets and RESTAction CRDs, which this cluster does not have installed.
sar() { # sar <verb> <apiGroup> <resource> <user> [group]: allowed (yes/no); the reason in $W/sar.reason
  jq -nc --arg v "$1" --arg g "$2" --arg r "$3" --arg u "$4" --arg grp "${5:-}" --arg ns "$NS" \
    '{apiVersion:"authorization.k8s.io/v1",kind:"SubjectAccessReview",spec:({user:$u,resourceAttributes:{namespace:$ns,verb:$v,group:$g,resource:$r}} + (if $grp=="" then {} else {groups:[$grp]} end))}' \
    | kubectl create -f - -o json 2>/dev/null > "$W/sar.json"
  jq -r '.status.reason // ""' "$W/sar.json" > "$W/sar.reason"
  jq -r 'if .status.allowed then "yes" else "no" end' "$W/sar.json"
}
if [ -z "${UPGRADE_FROM:-}" ]; then # the current chart's grants: the upgrade arm checks them AFTER the upgrade
F0=$FAILS
expect "$(sar get widgets.templates.krateo.io tables e2e-admin admins)" yes "a decider (group admins) may read the portal page's widgets"
expect "$(sar get templates.krateo.io restactions e2e-admin admins)" yes "a decider may read the page's RESTAction"
expect "$(sar list widgets.templates.krateo.io buttons e2e-admin admins)" yes "a decider may list the page's buttons"
expect "$(sar get widgets.templates.krateo.io tables e2e-nonadmin)" no "a non-decider (no deciders group) may NOT read the page's widgets"
expect "$(sar get templates.krateo.io restactions e2e-nonadmin)" no "a non-decider may NOT read the page's RESTAction"
expect "$(sar delete widgets.templates.krateo.io tables e2e-admin admins)" no "a decider may NOT delete the page's widgets (read only)"
expect "$(sar get widgets.templates.krateo.io tabs e2e-admin admins)" no "with agent client requests off, a decider may NOT read tabs (only the Agent clients tab uses them)"
# The Access requests page redesign (identity-lifecycle#90): the review drawer, People search and status filter.
# e2e-decider/e2e-stranger are bound to nothing but the chart's group binding, so the answers are the chart's own.
for r in descriptions alerts inputs segmenteds forms; do
  for v in get list watch; do
    expect "$(sar $v widgets.templates.krateo.io $r e2e-decider admins)" yes "a decider may $v $r"
  done
  expect "$(sar get widgets.templates.krateo.io $r e2e-stranger)" no "a non-decider may NOT get $r"
  expect "$(sar delete widgets.templates.krateo.io $r e2e-decider admins)" no "a decider may NOT delete $r (read only)"
done
# The Reject action is a Form (the reason is typed there): readable, never created or deleted by a decider.
expect "$(sar create widgets.templates.krateo.io forms e2e-decider admins)" no "a decider may NOT create forms (read only)"
expect "$(sar delete identity.krateo.io accessrequests e2e-decider admins)" yes "a decider may delete accessrequests (Reopen / Delete)"
expect "$(sar delete identity.krateo.io accessrequests e2e-stranger)" no "a non-decider may NOT delete accessrequests"
expect "$(sar create identity.krateo.io accessrequests e2e-decider admins)" no "a decider may NOT create accessrequests"
expect "$(sar delete identity.krateo.io agentclientrequests e2e-decider admins)" no "a decider may NOT delete agentclientrequests"
expect "$(sar get widgets.templates.krateo.io tabs e2e-nonadmin)" no "a non-decider may NOT read the page's tabs"
expect "$(sar delete widgets.templates.krateo.io tabs e2e-admin admins)" no "a decider may NOT delete the page's tabs (read only)"
[ "$FAILS" = "$F0" ] || { echo "      last review reason: $(cat "$W/sar.reason")"; kubectl -n $NS get role,rolebinding identity-lifecycle-deciders -o yaml | grep -v "^  \(uid\|resourceVersion\|creationTimestamp\)" | sed 's/^/      /'; }
fi

# CONSENT_FORM_HOLD=<empty directory>: keep this installation for the form's run (hack/consent-form/README.md).
# At the end of the run by default; CONSENT_FORM_HOLD_AT=start holds right after the installation. When that hold ends
# the run goes on with all its rows (the installation is first put back to the values it was installed with, consent
# OFF), or ends there with CONSENT_FORM_HOLD_EXIT=1.
hold_for_form() {
  mkdir -p "$CONSENT_FORM_HOLD" && cp -R "$W/identity-lifecycle" "$W/values.yaml" "$W/helm" "$CONSENT_FORM_HOLD/"
  echo "HELD  the installation is kept for the form run: export CONSENT_FORM_DIR=$CONSENT_FORM_HOLD and use hack/consent-form/switch.sh 1|2|3; the intake is at http://localhost:18090; touch $CONSENT_FORM_HOLD/stop to end"
  while [ ! -e "$CONSENT_FORM_HOLD/stop" ]; do sleep 5; done
  [ "${CONSENT_FORM_HOLD_AT:-}" = start ] && [ -z "${CONSENT_FORM_HOLD_EXIT:-}" ] || return 0
  # Back to the installation the rows expect (consent off), then on with them.
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/values.yaml" --wait --timeout 5m > "$W/hold-back.log" 2>&1 \
    && pass "the held installation is back to its install values" || { fail "helm upgrade back from the form run"; cat "$W/hold-back.log"; exit 1; }
  for d in identity-lifecycle-controller identity-lifecycle-intake; do kubectl -n krateo-system rollout status "deploy/$d" --timeout=180s >/dev/null 2>&1; done
  waitFor 60 curl -sf -o /dev/null http://localhost:18090/healthz || { fail "the intake does not answer after the form run"; exit 1; }
  kubectl -n "$NS" delete accessrequestsubmission --all --wait=false >/dev/null 2>&1 || true
}
pf krateo-system svc/identity-lifecycle-intake 18090 80
IN=http://localhost:18090/request-access/api/v1/requests
waitFor 30 curl -sf -o /dev/null http://localhost:18090/healthz || { fail "intake port-forward"; exit 1; }
# The served OpenAPI document: the file of this tree, and its paths and methods are the ones the running intake routes.
if [ -z "${UPGRADE_FROM:-}" ]; then
  openapi_rows "the intake" python3 "$ROOT/hack/openapi-served.py" http://localhost:18090 /request-access/api/v1/openapi.json "$ROOT/internal/intake/openapi.json"
  # OPENAPI_GATEWAY=1: the same through the chart's own route on a real gateway (it installs Envoy Gateway).
  if [ -n "${OPENAPI_GATEWAY:-}" ]; then
    openapi_rows "the intake through the gateway" bash "$ROOT/hack/openapi-route.sh" "$W/identity-lifecycle" "$W/values.yaml"
  fi
fi
[ -z "${CONSENT_FORM_HOLD:-}" ] || [ "${CONSENT_FORM_HOLD_AT:-}" != start ] || { hold_for_form; [ -z "${CONSENT_FORM_HOLD_EXIT:-}" ] || exit 0; }
CTRL_POD=$(kubectl -n krateo-system get pod -l app.kubernetes.io/name=identity-lifecycle -o jsonpath='{.items[0].metadata.name}')
pf krateo-system "pod/$CTRL_POD" 18081 8080
body() { # body <email> [website]: the form, which carries no username
  jq -nc --arg e "$1" --arg w "${2:-}" '{firstName:"E2E",lastName:"Tester",email:$e,company:"Krateo e2e",
    country:"IT",useCase:"end-to-end test",consentProcessing:true,consentNewsletter:false,website:$w}'
}
post() { curl -s -o "$W/resp" -w '%{http_code}' -H 'Content-Type: application/json' -d "$1" "$IN"; }
subname() { python3 -I -c 'import hashlib,sys; print("sub-"+hashlib.sha256(sys.argv[1].strip().lower().encode()).hexdigest()[:32])' "$1"; }
PAGE=http://localhost:18090/request-access/api/v1
# confirmation_link <email>: the last confirmation email's link ("" when none).
confirmation_link() {
  local id; id=$(curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200" | jq -r --arg c "$CONFIRM_SUBJECT" '[.messages[] | select((.Subject | test($c)))] | .[0].ID // ""')
  [ -n "$id" ] || return 0
  curl -sf "$MP/api/v1/message/$id" | jq -r .Text | grep -o 'https://cmp.e2e.invalid/request-access/confirm#s=[^& ]*&t=[A-Za-z0-9_-]*' | head -1
}
# The confirmation page's calls, as the page makes them (the token in the body, never a URL):
# one request, one answer (the intake holds it until the controller has answered).
page_post() { # page_post <username-checks|confirmations> <submission> <token> <username>: the HTTP code; the body in $W/presp
  curl -s -o "$W/presp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg s "$2" --arg t "$3" --arg u "$4" '{submission:$s,token:$t,username:$u}')" "$PAGE/$1"
}
ask() { # ask <username-checks|confirmations> <submission> <token> <username>: the answer's status
  local code; code=$(page_post "$1" "$2" "$3" "$4")
  [ "$code" = 200 ] || { echo "http_$code"; return; }
  jq -r '.status' "$W/presp"
}
link_parts() { # link_parts <email>: sets LSUB and LTOK from the confirmation email
  local link; link=$(confirmation_link "$1"); LSUB=${link#*#s=}; LSUB=${LSUB%%&*}; LTOK=${link##*&t=}
}
file_unconfirmed() { # file_unconfirmed <email> <label>: through the intake; asserts 202 and that the submission exists
  local code; code=$(post "$(body "$1")")
  expect "$code" 202 "intake: $2 filed"
  waitFor 15 kubectl -n $NS get accessrequestsubmission "$(subname "$1")" || fail "submission for $2 not created"
}
await_link() { # await_link <email>: exactly one confirmation email, its link in LSUB/LTOK
  local i
  for i in $(seq 1 30); do [ "$(confmails "$1")" -ge 1 ] && break; sleep 2; done
  sleep 3 # any further email for this one filing would arrive by now
  expect "$(confmails "$1")" 1 "one confirmation email for $1's filing (one token)"
  link_parts "$1"
}
confirm_by_email() { # confirm_by_email <email> <username>: the page checks the name, then submits it
  await_link "$1"
  [ -n "$LTOK" ] || fail "no confirmation email for $1"
  expect "$(ask username-checks "$LSUB" "$LTOK" "$2")" available "$2: available on the confirmation page"
  expect "$(ask confirmations "$LSUB" "$LTOK" "$2")/$(jq -r '.username // ""' "$W/presp")" "filed/$2" "$2: submitted on the confirmation page (filed, the name echoed)"
  waitFor 30 kubectl -n $NS get accessrequest "$(arname "$1")" || fail "the submitted name of $1 filed no request"
}
file() { file_unconfirmed "$1" "$2"; confirm_by_email "$1" "$2"; }

# wait_leader <seconds> <what>: after a rollout the new controller pod is Ready before it leads: the old pod does not release the leader
# lease (it expires, 15 s after the last renewal), and no ticket, request or membership is answered by a pod that does not hold it. A step
# that needs the controller waits here, bounded, for the lease's holder to be a Ready pod of the deployment (a Ready pod that is not
# deleting), and says how long it took.
wait_leader() {
  local t=$1 what=$2 n=0 pods holder
  while [ "$n" -lt "$t" ]; do
    pods=$(kubectl -n krateo-system get pods -o json 2>/dev/null | jq -r '.items[] | select(.metadata.name | startswith("identity-lifecycle-controller-"))
      | select(.metadata.deletionTimestamp == null) | select(any(.status.conditions[]?; .type == "Ready" and .status == "True")) | .metadata.name')
    holder=$(kubectl -n krateo-system get lease leader-election-identity-lifecycle-controller -o jsonpath='{.spec.holderIdentity}' 2>/dev/null)
    for p in $pods; do
      case "$holder" in "${p}_"*) pass "$what: the new controller pod holds the leader lease (after $n s)"; return 0;; esac
    done
    sleep 1; n=$((n+1))
  done
  fail "$what: no Ready controller pod holds the leader lease after $t s (holder '$holder', pods: $(echo $pods))"
  return 1
}

# The start version as a NUMBER, never a name: from_ge X is true when UPGRADE_FROM is X or later ("0.8.1" < "0.10.0" < "0.24.0").
# Every expectation that depends on the start version below is a threshold on it (the release that brought the thing), so that a
# new start version needs no new line here unless it changes what the arm expects.
vge() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]; }   # vge A B: version A >= B
from_ge() { vge "$UPGRADE_FROM" "$1"; }
if [ -n "${UPGRADE_FROM:-}" ]; then
  # until the arm has installed this tree: the wording of the release it starts from. CONF_ONE: one confirmation, as conf_counts prints it (old/new).
  if from_ge 0.21.0; then CONF_ONE=0/1; else CONFIRM_SUBJECT="$CONFIRM_SUBJECT_OLD"; CONF_ONE=1/0; fi   # the "account request" wording is from 0.21.0 on
  . "$ROOT/hack/e2e-upgrade-arm.sh"
  exit $?
fi

step "6. intake, email confirmation, and the username chosen on the confirmation page"
# Filed now, never confirmed: checked for its expiry (confirmation.ttl 4m) at the end.
file_unconfirmed exp@e2e.example.invalid e2eexp
E_ADA=ada@e2e.example.invalid
file_unconfirmed $E_ADA e2eada
ACCEPTED=$(cat "$W/resp")
expect "$ACCEPTED" '{"status":"received"}' "the generic acceptance body every later 202 is compared with"
expect "$(kubectl -n $NS get accessrequest "$(arname $E_ADA)" -o name 2>/dev/null)" "" "nothing actionable before a username is chosen (no AccessRequest)"
expect "$(post "$(body $E_ADA | jq -c '. + {username:"e2eada"}')")/$(jq -r '.fields|join(",")' "$W/resp")" "400/body" "the form carries no username (400)"
await_link $E_ADA
grep -qE '^sub-[0-9a-f]{32}$' <<<"$LSUB" && grep -qE '^[A-Za-z0-9_-]{43}$' <<<"$LTOK" \
  && pass "the link carries the submission and a 43-character token in the fragment" || fail "link: $LSUB $LTOK"
TOK=$LTOK; SUBN=$LSUB
HASH=$(printf %s "$TOK" | openssl dgst -sha256 -r | cut -d' ' -f1)
expect "$(kubectl -n $NS get accessrequestsubmission $SUBN -o jsonpath='{.status.tokenHash}')" "$HASH" "the submission stores the token's SHA-256"
if kubectl -n $NS get accessrequestsubmission $SUBN -o json | grep -- "$TOK" >/dev/null; then fail "the token itself is stored"; else pass "the token itself is stored nowhere"; fi
grep -q 'choose your username' <<<"$(curl -sf "$MP/api/v1/message/$(curl -sf "$MP/api/v1/search?query=to:%22$E_ADA%22" | jq -r '.messages[0].ID')" | jq -r .Text)" \
  && pass "the email asks the requester to choose a username" || fail "email text"
# The same email is multipart/alternative: the text part above, and a branded HTML part with the logo
# inline (Content-ID, no remote image), the link in an href, and no URL but the link.
CMSG=$(curl -sf "$MP/api/v1/message/$(curl -sf "$MP/api/v1/search?query=to:%22$E_ADA%22" | jq -r '.messages[0].ID')")
expect "$(jq -r '(.Text|length > 0) and (.HTML|length > 0)' <<<"$CMSG")" true "the email has both a text and an HTML part"
expect "$(jq -r '[.Inline[]? | .ContentID + " " + .ContentType] | join(",")' <<<"$CMSG")" "krateo-logo image/png" "the logo is one inline image/png"
expect "$(jq -r '.HTML | contains("src=\"cid:krateo-logo\"") and contains("Confirm and choose a username")' <<<"$CMSG")" true "the HTML carries the logo by cid and the button"
# Every URL in the HTML, from its attributes (unescaped by a parser) and its text.
HTML_URLS=$(jq -r '.HTML' <<<"$CMSG" | python3 -I -c '
import sys
from html.parser import HTMLParser
class P(HTMLParser):
    def __init__(s):
        super().__init__(convert_charrefs=True); s.urls = []
    def handle_starttag(s, tag, attrs):
        s.urls += [v for k, v in attrs if v and "://" in v]
    def handle_data(s, d):
        s.urls += [w for w in d.split() if "://" in w]
p = P(); p.feed(sys.stdin.read())
print("\n".join(sorted(set(p.urls))))')
expect "$(grep -vc '^https://cmp.e2e.invalid/request-access/confirm#s=[^ ]*$' <<<"$HTML_URLS")" 0 "the HTML names no URL but the confirmation link"
# The static rules: a 400 naming the field and the rule, before anything is filed.
for pair in Ada:charset a_b:charset ab:length "$(printf 'a%.0s' $(seq 1 57)):length" ada-:dns-label admin:reserved kube-x:reserved; do
  u=${pair%%:*}; rule=${pair##*:}
  expect "$(page_post username-checks $SUBN "$TOK" "$u")/$(jq -r '[(.fields|join(",")), .rule]|join("/")' "$W/presp")" "400/username/$rule" "check of '$u': 400, rule $rule"
done
expect "$(kubectl -n $NS get accessrequestsubmission $SUBN -o jsonpath='{.status.nameChecks}')" "" "refused shapes spent no check"
# Taken in each of the ways the page must not tell apart.
A -X POST "$KC/admin/realms/krateo/users" -d '{"username":"e2ekc","enabled":true,"email":"kc@e2e.example.invalid","firstName":"K","lastName":"C"}'
take_claimed e2eheld
take_provisioned_user e2ebasic
take_provisioned_sa e2esamap
expect "$(never_signed_in e2ebasic)/$(never_signed_in e2esamap)" never/never "the provisioned names have never signed in (no -clientconfig): authn can only answer name_provisioned"
for u in e2ekc e2eheld e2ebasic e2esamap; do
  expect "$(ask username-checks $SUBN "$TOK" $u)" unavailable "check of $u (taken): unavailable"
done
# One request, one answer; the ticket is gone once its answer is served (read once).
expect "$(ask username-checks $SUBN "$TOK" e2eada)" available "check of e2eada: available, in one response"
expect "$(kubectl -n $NS get accessrequestconfirmations -o name | wc -l | tr -d ' ')" 0 "no ticket left once the answers are served"
expect "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{}' "$PAGE/results")" 404 "no results route (the page does not poll)"
# Wrong tokens: expired, counted, never discarding the submission.
for i in 1 2 3 4 5 6; do
  expect "$(ask username-checks $SUBN "$(python3 -I -c 'import secrets; print(secrets.token_urlsafe(32)[:43])')" e2eada)" expired "wrong token $i: expired"
done
expect "$(kubectl -n $NS get accessrequestsubmission $SUBN -o jsonpath='{.status.failures}')" 6 "six wrong tokens counted"
expect "$(kubectl -n $NS get accessrequestsubmission $SUBN -o name)" "accessrequestsubmission.identity.krateo.io/$SUBN" "and the submission is kept (no discard)"
# the Event is written after the answer, by a worker of its own: a bounded wait
waitFor 15 sh -c "kubectl -n $NS get events --field-selector reason=ConfirmationTokenMismatch -o name | grep -q ." \
  && pass "a Warning ConfirmationTokenMismatch Event per wrong token" || fail "no mismatch Event"
# The submit: the token is consumed only by a filed request.
expect "$(ask confirmations $SUBN "$TOK" e2ekc)" unavailable "a submit of a taken name: unavailable"
expect "$(kubectl -n $NS get accessrequestsubmission $SUBN -o name)" "accessrequestsubmission.identity.krateo.io/$SUBN" "it consumed nothing"
expect "$(ask confirmations $SUBN "$TOK" e2eada)/$(jq -c . "$W/presp")" 'filed/{"status":"filed","username":"e2eada"}' "the submit of e2eada: filed, echoing the username only"
waitFor 30 kubectl -n $NS get accessrequest "$(arname $E_ADA)" && pass "the submitted name became an AccessRequest" || fail "no request after the submit"
waitFor 30 sh -c "! kubectl -n $NS get accessrequestsubmission $SUBN >/dev/null 2>&1" && pass "the submission is deleted (the token is consumed)" || fail "submission still there"
expect "$(ask username-checks $SUBN "$TOK" e2eother)/$(ask confirmations $SUBN "$TOK" e2eother)" "expired/expired" "the used link: expired, for a check and a submit"
expect "$(ar "$(arname $E_ADA)" '{.spec.source}/{.spec.decision}/{.spec.username}')" "portal/Pending/e2eada" "the request is Pending, from the portal, with the chosen name"
expect "$(ar "$(arname $E_ADA)" '{.metadata.annotations}')" "" "filed without any annotation"
code=$(post "$(body ADA@e2e.example.invalid)"); dup=$(cat "$W/resp")
expect "$code/$dup" "202/$ACCEPTED" "a duplicate (same email) gets the same 202"
waitFor 30 sh -c "! kubectl -n $NS get accessrequestsubmission $SUBN >/dev/null 2>&1" && pass "a submission for an address with a request is deleted" || fail "duplicate submission kept"
expect "$(confmails $E_ADA)" 1 "and no second confirmation email is sent"
# repeatNotice is on by default: the address owner (Pending request: "already being reviewed") gets ONE notice.
for i in $(seq 1 30); do [ "$(repnmails $E_ADA)" -ge 1 ] && break; sleep 2; done
expect "$(repnmails $E_ADA)" 1 "repeatNotice (default on): the duplicate's address got ONE repeat-request notice"
code=$(post "$(body bot@e2e.example.invalid https://spam.example)"); hp=$(cat "$W/resp")
expect "$code/$hp" "202/$ACCEPTED" "a honeypot gets the same 202"
expect "$(kubectl -n $NS get accessrequestsubmission "$(subname bot@e2e.example.invalid)" -o name 2>/dev/null)" "" "the honeypot created nothing"
# A pending request reserves its name; the budget; a check that cannot be made.
E_RS=reserve@e2e.example.invalid; file_unconfirmed $E_RS e2ereserve; await_link $E_RS
expect "$(ask username-checks "$LSUB" "$LTOK" e2eada)" unavailable "e2eada, asked for by a pending request: unavailable"
authn_down
expect "$(ask username-checks "$LSUB" "$LTOK" e2efresh)" retry "authn down: retry (never available)"
authn_up
for i in $(seq 3 10); do ask username-checks "$LSUB" "$LTOK" "e2efresh$i" >/dev/null; done
expect "$(kubectl -n $NS get accessrequestsubmission "$LSUB" -o jsonpath='{.status.nameChecks}')" 10 "ten checks spent"
expect "$(ask username-checks "$LSUB" "$LTOK" e2efresh)" limit "the eleventh: limit"
expect "$(ask confirmations "$LSUB" "$LTOK" e2ereserve)" filed "the submit still works past the budget"
kubectl -n $NS delete accessrequest "$(arname $E_RS)" >/dev/null
expect "$(kubectl -n $NS get accessrequests -o name | wc -l | tr -d ' ')" 1 "only the e2eada request is left"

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
for i in $(seq 1 15); do [ "$(kcmails $E_ADA)" -ge 1 ] && break; sleep 2; done
expect "$(kcmails $E_ADA)" 1 "the set-password email ARRIVED at the sink"
MID=$(curl -sf "$MP/api/v1/search?query=to:%22$E_ADA%22&limit=200" | jq -r --arg c "$CONFIRM_SUBJECT" '[.messages[] | select((.Subject | test($c) | not))] | .[0].ID')
curl -sf "$MP/api/v1/message/$MID" | jq -r '.Text' > "$W/mail.txt"
grep -q 'execute-actions\|action-token' "$W/mail.txt" && pass "the email carries the action link" || fail "no action link in the email"
expect "$(ar "$R" '{.status.conditions[?(@.type=="CRMSynced")].status}')" "False" "CRM (HubSpot) unreachable: CRMSynced=False, the request not blocked"

step "8b. the join is a GroupMembership written by the KOG: no ownerReference, the KOG's client in the admin events, the email after it"
GMN="$R-join"
gmj() { kubectl -n $NS get groupmembership "$GMN" -o jsonpath="$1" 2>/dev/null; }
expect "$(gmj '{.spec.username}/{.spec.group}/{.spec.identityProvider.realm}')" "e2eada//tenants/krateo" "the request created GroupMembership $GMN for the user, the group's full path and the realm"
expect "$(gmj '{.metadata.ownerReferences}')" "" "the GroupMembership has no ownerReference (the request owns nothing its deletion removes)"
expect "$(gmj '{.metadata.labels.identity\.krateo\.io/user}/{.metadata.annotations.identity\.krateo\.io/username}/{.metadata.annotations.access\.krateo\.io/access-request}')" \
  "e2eada/e2eada/$R" "labelled for the leaver (user label and username annotation) and naming the request"
R_UID=$(ar "$R" '{.metadata.uid}')
[ -n "$R_UID" ] && pass "control: the request has a UID ($R_UID)" || fail "the request's UID could not be read"
expect "$(gmj '{.metadata.annotations.access\.krateo\.io/access-request-uid}')" "$R_UID" "and its UID"
expect "$(gmj '{.status.phase}/{.status.member}')" "Member/true" "the GroupMembership reports Member (read from Keycloak by the KOG)"
expect "$(ar "$R" '{.status.group}')" "/tenants" "status.group is the path"
expect "$(kubectl -n $NS get keycloakusergroupmemberships.keycloak.ogen.krateo.io "$GMN" -o jsonpath='{.spec.group}/{.status.member}' 2>/dev/null)" "/tenants/true" "the KOG object of keycloak-config-kog exists for it and reports the member"
# Who wrote the membership: Keycloak's admin events name the client (authDetails.clientId is its internal id).
A "$KC/admin/realms/krateo/admin-events?resourceTypes=GROUP_MEMBERSHIP&max=500" > "$W/gm-events.json"
expect "$(jq -r --arg id "$ID" --arg k "$KOG_CID" '[.[] | select((.resourcePath | contains("users/" + $id + "/groups/")) and .operationType == "CREATE" and .authDetails.clientId == $k)] | length' "$W/gm-events.json")" 1 \
  "the membership of e2eada was written once, by the KOG's client (admin event, authDetails.clientId = e2e-kog)"
expect "$(jq -r --arg c "$CID" '[.[] | select(.authDetails.clientId == $c)] | length' "$W/gm-events.json")" 0 \
  "negative control: identity-lifecycle's client wrote no membership at all (no GROUP_MEMBERSHIP admin event from it)"
A "$KC/admin/realms/krateo/admin-events?resourceTypes=USER&operationTypes=CREATE&max=500" > "$W/user-events.json"
expect "$(jq -r --arg id "$ID" --arg c "$CID" '[.[] | select(.resourcePath == ("users/" + $id) and .authDetails.clientId == $c)] | length' "$W/user-events.json")" 1 \
  "positive control: the same events do name identity-lifecycle's client for the user creation it still makes"
# The email only after the membership was in effect: the membership event precedes the message at the sink.
GM_MS=$(jq -r --arg id "$ID" '[.[] | select(.resourcePath | contains("users/" + $id + "/groups/")) | .time] | max' "$W/gm-events.json")
MAIL_MS=$(curl -sf "$MP/api/v1/message/$MID" | python3 -I -c 'import sys,json,datetime; d=json.load(sys.stdin)["Date"]; print(int(datetime.datetime.fromisoformat(d.replace("Z","+00:00")).timestamp()*1000))')
[ "$GM_MS" -le "$((MAIL_MS+1000))" ] && pass "the membership ($GM_MS) was written before the email reached the sink ($MAIL_MS; the Date header has one second)" || fail "the email ($MAIL_MS) reached the sink before the membership ($GM_MS)"

step "9. resend: the account is replaced and the link of the replaced account shows the error page"
# The links name Keycloak as the cluster does.
KCH=keycloak.idp.svc.cluster.local:8080
kcb() { curl -sS --connect-to "$KCH:127.0.0.1:18180" "$@"; }
# action_link: the link of the newest set-password email to the address; action_page <link>: error when Keycloak shows its error page, ok otherwise
action_link() { local id; id=$(curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200" | jq -r --arg c "$CONFIRM_SUBJECT" '[.messages[] | select((.Subject | test($c) | not))] | .[0].ID // empty') && [ -n "$id" ] && curl -sf "$MP/api/v1/message/$id" | jq -r '.Text' | tr -d '\r' | grep -oE 'https?://[^ )<>"]+action-token\?[^ )<>"]+' | head -1; }
action_page() { local jar=$W/jar-page-$RANDOM; kcb -L -b "$jar" -c "$jar" -o "$W/page.html" "$1" 2>"$W/page.err" || { echo "curl failed: $(tr -d '\r\n' < "$W/page.err")"; return; }; grep -q 'kc-error-message' "$W/page.html" && echo error || echo ok; }
expect "$(ar "$R" '{.status.resendEffect}')" Replace "status.resendEffect says that sending again replaces the account"
OLDL=$(action_link $E_ADA); [ -n "$OLDL" ] && expect "$(action_page "$OLDL")" ok "control: the first link opens" || fail "no link in the first email"
# Without the confirmation nothing is changed.
kubectl -n $NS --as e2e-admin annotate accessrequest "$R" access.krateo.io/resend=unconfirmed >/dev/null
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R -o jsonpath='{.status.notReplacedCause}')\" = NotConfirmed ]" \
  && pass "a request without the confirmation is answered NotConfirmed" || fail "no NotConfirmed"
expect "$(kcmails $E_ADA)/$(kcuser e2eada)/$(ar "$R" '{.status.lastResend}')" "1/$ID/unconfirmed" "no email, the same account, the value used up"
SV="$(date +%s)"
kubectl -n $NS --as e2e-admin annotate accessrequest "$R" --overwrite access.krateo.io/resend="$SV" access.krateo.io/resend-confirmed="$SV" >/dev/null
for i in $(seq 1 200); do [ "$(kcmails $E_ADA)" -ge 2 ] && break; sleep 2; done
expect "$(kcmails $E_ADA)" 2 "resend: a second set-password email arrived"
expect "$(kcusers e2eada)" 1 "still one Keycloak user named e2eada"
NEWID=$(kcuser e2eada); [ -n "$NEWID" ] && [ "$NEWID" != "$ID" ] && pass "it is a new account" || fail "the account was not replaced"
expect "$(ar "$R" '{.status.keycloakUserId}')/$(ar "$R" '{.status.replacement}')" "$NEWID/" "status names the new account and no replacement is left"
expect "$(ar "$R" '{.status.resendEffect}')" Replace "status.resendEffect stands for the new account too"
expect "$(A -o /dev/null -w '%{http_code}' "$KC/admin/realms/krateo/users/$ID" 2>/dev/null)" 404 "the first account is deleted"
expect "$(A "$KC/admin/realms/krateo/users/$NEWID/groups" | jq -r '[.[].name]|join(",")')" "tenants" "the new account is in group tenants"
expect "$(action_page "$OLDL")" error "the first link does not work any more"
expect "$(action_page "$(action_link $E_ADA)")" ok "the newest link opens"

step "10. Conflict at approval: names taken after they were chosen; each case writes nothing"
# Chosen while available (the confirmation page's check), then taken before the approval: the
# approval checks again, fail closed.
for u in e2etaken e2ecc e2erb e2ecrb e2ecbu e2ecsa; do file "$u@e2e.example.invalid" "$u"; done
A -X POST "$KC/admin/realms/krateo/users" -d '{"username":"e2etaken","enabled":true,"email":"other@e2e.example.invalid","firstName":"O","lastName":"T"}'
take_claimed e2ecc # authn's verdict: an identity already holds the name (name_claimed)
# Bindings are authn's verdict (name_bound: it lists every binding, uncached); the controller
# reads none of its own.
take_bound e2erb
kubectl create clusterrolebinding e2e-bound-e2ecrb --clusterrole=view --user=e2ecrb >/dev/null
# Provisioned after it was chosen: a basic User and a ServiceAccount mapping that never signed in.
take_provisioned_user e2ecbu
take_provisioned_sa e2ecsa
expect "$(never_signed_in e2ecbu)/$(never_signed_in e2ecsa)" never/never "e2ecbu, e2ecsa have never signed in (no -clientconfig)"
for u in e2etaken e2ecc e2erb e2ecrb e2ecbu e2ecsa; do decide "$(arname "$u@e2e.example.invalid")" Approved >/dev/null; done
for u in e2etaken e2ecc e2erb e2ecrb e2ecbu e2ecsa; do
  r=$(arname "$u@e2e.example.invalid")
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.phase}')\" = Conflict ]" \
    && pass "$u: Conflict ($(ready_reason "$r"))" || fail "$u: phase $(ar "$r" '{.status.phase}')"
  expect "$(kcmails "$u@e2e.example.invalid")" 0 "$u: no set-password email"
done
expect "$(kcusers e2ecc)$(kcusers e2erb)$(kcusers e2ecrb)$(kcusers e2ecbu)$(kcusers e2ecsa)" "00000" "no Keycloak user created for a conflict"
expect "$(kcusers e2etaken)" 1 "the existing e2etaken user untouched (still one)"
expect "$(ar "$(arname e2ecc@e2e.example.invalid)" '{.status.conditions[?(@.type=="Ready")].message}' | grep -o 'name_claimed')" "name_claimed" "e2ecc: the Conflict names authn's reason"
for u in e2ecbu e2ecsa; do
  expect "$(ar "$(arname "$u@e2e.example.invalid")" '{.status.conditions[?(@.type=="Ready")].message}' | grep -o 'name_provisioned')" "name_provisioned" "$u: the Conflict names authn's reason (name_provisioned, not claimed)"
done

step "10b0. a Conflict is retried with backoff, then says it gave up (ConflictRetriesExhausted), and still resolves"
# values: conflictRetry 2s .. 4s, 3 attempts. A dedicated request, whose name authn holds as claimed.
E_CX=cx@e2e.example.invalid; RCX=$(arname $E_CX)
file $E_CX e2ecx
take_claimed e2ecx
decide "$RCX" Approved >/dev/null
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RCX -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = ConflictRetriesExhausted ]" \
  && pass "e2ecx: Ready reason ConflictRetriesExhausted" || fail "e2ecx reason: $(ready_reason "$RCX")"
expect "$(ar "$RCX" '{.status.phase}/{.status.conflict.attempts}/{.status.conflict.maxAttempts}')" "Conflict/3/3" "the phase stays Conflict; attempts 3 of 3"
expect "$(ar "$RCX" '{.status.conflict.exhaustedAt}' | grep -c .)/$(ar "$RCX" '{.status.conflict.nextAttemptAt}' | grep -c .)" "1/0" "exhaustedAt set, no next attempt"
expect "$(kubectl -n $NS get events --field-selector involvedObject.name=$RCX,reason=ConflictRetriesExhausted -o name | wc -l | tr -d ' ')" 1 "one Warning event ConflictRetriesExhausted"
expect "$(kcusers e2ecx)" 0 "nothing was written for it"
# Exhausted ends the fast retries, not the checking: free the name and the regular poll provisions it.
kubectl -n krateo-system delete secret e2ecx-clientconfig >/dev/null
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RCX -o jsonpath='{.status.phase}')\" != Conflict ]" \
  && pass "e2ecx: provisioned once the name was freed" || fail "e2ecx still $(ar "$RCX" '{.status.phase}')"
expect "$(ar "$RCX" '{.status.conflict}')" "" "status.conflict is cleared"

step "10b. the username check fails closed, visibly"
expect "$(kubectl -n krateo-system logs deploy/authn 2>/dev/null | grep -c '"username checked"' | awk '{print ($1>0)?"yes":"no"}')" yes "authn answered the controller's checks (its identity-free log line)"
expect "$(kubectl -n krateo-system logs deploy/authn 2>/dev/null | grep -c 'caller not authenticated')" 0 "authn authenticated every call (projected token, audience authn)"
E_NC=namecheck@e2e.example.invalid; RNC=$(arname $E_NC)
file $E_NC e2enamecheck
authn_refuse
decide "$RNC" Approved >/dev/null
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RNC -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = NameCheckMisconfigured ]" \
  && pass "authn 403: Ready NameCheckMisconfigured" || fail "Ready: $(ar "$RNC" '{.status.conditions}')"
expect "$(ar "$RNC" '{.status.conditions[?(@.type=="NameCheck")].reason}')" "UsernameCheckNotAllowed" "the NameCheck condition names authn's cause"
authn_down
authn_allow # authn is down: the controller cannot see the change until it is back
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RNC -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = NameCheckUnavailable ]" \
  && pass "authn 503: Ready NameCheckUnavailable (distinct from a misconfigured opt-in)" || fail "Ready: $(ar "$RNC" '{.status.conditions}')"
expect "$(kcusers e2enamecheck)/$(kcmails $E_NC)" "0/0" "fail closed: no user, no email"
authn_up
waitFor 120 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RNC -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "authn back: the approval proceeds (EmailQueued)" || fail "no recovery: $(ar "$RNC" '{.status.phase} {.status.conditions}')"
expect "$(ar "$RNC" '{.status.conditions[?(@.type=="NameCheck")].status}')" "True" "NameCheck True again"

step "10c. twenty wrong tokens never discard the submission; the right one still files"
E_WR=wrong@e2e.example.invalid
file_unconfirmed $E_WR e2ewrong
await_link $E_WR
for i in $(seq 1 20); do
  route=username-checks; [ $((i % 2)) = 0 ] && route=confirmations
  page_post $route "$LSUB" "$(python3 -I -c 'import secrets; print(secrets.token_urlsafe(32)[:43])')" e2ewrong >/dev/null
done
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequestsubmission $LSUB -o jsonpath='{.status.failures}')\" = 20 ]" \
  && pass "20 wrong tokens counted" || fail "failures: $(kubectl -n $NS get accessrequestsubmission $LSUB -o jsonpath='{.status.failures}')"
expect "$(kubectl -n $NS get accessrequestsubmission $LSUB -o jsonpath='{.status.nameChecks}')" "" "wrong tokens spent no check"
expect "$(kubectl -n $NS get accessrequest "$(arname $E_WR)" -o name 2>/dev/null)" "" "wrong tokens filed nothing"
expect "$(curl -sf http://localhost:18081/metrics | awk '/^krateo_accessrequest_confirmation_mismatches_total/ {s+=$2} END {print s+0}')" "26" "the mismatch metric counts all 26 wrong tokens (6 in step 6 + 20)"
expect "$(ask username-checks "$LSUB" "$LTOK" e2ewrong)/$(ask confirmations "$LSUB" "$LTOK" e2ewrong)" "available/filed" "the right token still checks and files"

step "10d. the config route serves the one ttl; a resend adds a second link and leaks nothing"
# The lifetime the public pages show is the controller's own confirmation.ttl (4m here), not a copy.
expect "$(curl -s -o "$W/cfg" -w '%{http_code}' "$PAGE/config")/$(jq -r .confirmationTtlSeconds "$W/cfg")" "200/240" "GET /config serves confirmation.ttl (4m) in seconds"
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="IDENTITY_LIFECYCLE_AR_CONFIRM_TTL")].value}')" \
  "$(kubectl -n krateo-system get deploy identity-lifecycle-intake -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="IDENTITY_LIFECYCLE_INTAKE_CONFIRMATION_TTL")].value}')" "the controller and the intake are given the same ttl value"
expect "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "$PAGE/config")" 405 "the config route answers GET only"
resend_post() { curl -s -o "$W/rresp" -w '%{http_code}' -H 'Content-Type: application/json' -d "$(jq -nc --arg e "$1" '{email:$e}')" "$PAGE/resend"; }
sha() { printf %s "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }
rstat() { kubectl -n $NS get accessrequestsubmission $RSUB -o jsonpath="$1"; }
confcount() { curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200" | jq -r --arg c "$CONFIRM_SUBJECT" '[.messages[] | select((.Subject | test($c)))] | length'; }
E_RE=resend@e2e.example.invalid
file_unconfirmed $E_RE e2eresend
await_link $E_RE
TOK0=$LTOK; RSUB=$LSUB
# A pending request, one that never existed, and (below) one already confirmed answer alike.
expect "$(resend_post $E_RE)/$(cat "$W/rresp")" "202/$ACCEPTED" "resend of a pending request: the generic 202"
waitFor 60 sh -c "[ \"\$(curl -sf '$MP/api/v1/search?query=to:%22$E_RE%22&limit=200' | jq -r '[.messages[] | select((.Subject | test(\"$CONFIRM_SUBJECT\")))] | length')\" = 2 ]" \
  && pass "a second confirmation email arrives" || fail "no resent email: $(confmails $E_RE) confirmation emails"
link_parts $E_RE
TOK1=$LTOK
[ -n "$TOK1" ] && [ "$TOK1" != "$TOK0" ] && pass "the resent link carries a new token" || fail "the resent token equals the first"
expect "$(rstat '{.status.tokenHash}')/$(rstat '{.status.nextTokenHash}')" "$(sha "$TOK0")/$(sha "$TOK1")" "the requester's link is kept; the resent one is stored beside it (two slots)"
expect "$(rstat '{.status.resends}')" 1 "one resend spent on the request"
expect "$(resend_post nobody-here@e2e.example.invalid)/$(cat "$W/rresp")" "202/$ACCEPTED" "resend for an address with no request: the same 202, the same body"
sleep 5
expect "$(confcount nobody-here@e2e.example.invalid)" 0 "and nothing is mailed to it"
# Inside the interval: the same 202, no new mail (the controller's persisted interval drops it).
expect "$(resend_post $E_RE)/$(cat "$W/rresp")" "202/$ACCEPTED" "a second resend inside the interval: the same 202"
sleep 5
expect "$(confcount $E_RE)/$(rstat '{.status.resends}')" "2/1" "but no third email and no second spend (rate limited per request)"
expect "$(resend_post not-an-address)/$(jq -r '.fields|join(",")' "$W/rresp")" "400/email" "a malformed address is a 400 naming the field"
# The new link, used first, is promoted and the first one stops working.
expect "$(ask username-checks "$RSUB" "$TOK1" e2eresend)" available "the resent link checks"
expect "$(rstat '{.status.tokenHash}')/$(rstat '{.status.nextTokenHash}')" "$(sha "$TOK1")/" "it was promoted and the next slot cleared"
expect "$(ask username-checks "$RSUB" "$TOK0" e2eresend)" expired "the first link stops working once the new one is used"
# After the interval a resend works again; the current link, used after it, clears the next one.
sleep 22
resend_post $E_RE >/dev/null
waitFor 60 sh -c "[ \"\$(curl -sf '$MP/api/v1/search?query=to:%22$E_RE%22&limit=200' | jq -r '[.messages[] | select((.Subject | test(\"$CONFIRM_SUBJECT\")))] | length')\" = 3 ]" \
  && pass "after the interval a third confirmation email arrives" || fail "no third email: $(confmails $E_RE)"
link_parts $E_RE
TOK2=$LTOK
expect "$(rstat '{.status.tokenHash}')/$(rstat '{.status.nextTokenHash}')" "$(sha "$TOK1")/$(sha "$TOK2")" "at most two links: the current one and the resent one"
expect "$(ask username-checks "$RSUB" "$TOK1" e2eresend)" available "the link already in use still works after a resend"
expect "$(rstat '{.status.nextTokenHash}')" "" "and using it cleared the next slot"
expect "$(ask username-checks "$RSUB" "$TOK2" e2eresend)" expired "so the resent link is dead"
expect "$(ask confirmations "$RSUB" "$TOK1" e2eresend)" filed "the current link files the request"
waitFor 30 kubectl -n $NS get accessrequest "$(arname $E_RE)" || fail "no request after the link"
# Confirmed: a resend now is a dropped ticket, answered like any other.
expect "$(resend_post $E_RE)/$(cat "$W/rresp")" "202/$ACCEPTED" "resend once the request is confirmed: the same 202"
sleep 5
expect "$(confcount $E_RE)" 3 "and no email (only a pending request resends)"
expect "$(kubectl -n $NS get accessrequestconfirmations -o name | wc -l | tr -d ' ')" 0 "no resend ticket is left behind"
kubectl -n $NS delete accessrequest "$(arname $E_RE)" >/dev/null
# The requests quota counts asynchronously: wait until its usage matches the stored requests, so the
# cap step later reads a settled count (its cap Event needs stored >= cap).
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get resourcequota identity-lifecycle-access-requests -o jsonpath='{.status.used.count/accessrequests\\.identity\\.krateo\\.io}')\" = \"\$(kubectl -n $NS get accessrequests -o name | wc -l | tr -d ' ')\" ]" \
  && pass "the requests quota usage matches the stored requests" || fail "quota usage did not settle"

step "10a. adoption: a lost status write after the user create, then the next pass adopts the user"
E_AD=adopt@e2e.example.invalid; R_AD=$(arname $E_AD)
file $E_AD e2eadopt
AD_UID=$(ar "$R_AD" '{.metadata.uid}')
# The answer of the create is lost: an admission policy refuses, for this request only, every
# write that would record status.keycloakUserId.
kubectl apply -f - >/dev/null <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: e2e-lose-the-create-answer}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: [identity.krateo.io]
      apiVersions: ["*"]
      operations: [UPDATE]
      resources: [accessrequests, accessrequests/status]
  validations:
  - expression: "object.metadata.name != '$R_AD' || !has(object.status) || !has(object.status.keycloakUserId) || size(object.status.keycloakUserId) == 0"
    message: "e2e: the write recording status.keycloakUserId is refused (the create's answer is lost)"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: e2e-lose-the-create-answer}
spec:
  policyName: e2e-lose-the-create-answer
  validationActions: [Deny]
EOF
sleep 5 # the policy takes effect
decide "$R_AD" Approved >/dev/null
for i in $(seq 1 30); do [ "$(kcusers e2eadopt)" = 1 ] && break; sleep 2; done
AD_KID=$(kcuser e2eadopt)
expect "$(kcusers e2eadopt)" 1 "the create reached Keycloak"
expect "$(A "$KC/admin/realms/krateo/users/$AD_KID" | jq -r '.attributes["krateo-access-request-uid"][0] // "none"')" "$AD_UID" "the user carries this request's UID"
sleep 30 # several passes while the answer is lost
expect "$(ar "$R_AD" '{.status.keycloakUserId}')" "" "the id is not recorded (the status write is refused)"
expect "$(kcusers e2eadopt)/$(kcmails $E_AD)" "1/0" "while it is lost: still one user, no email"
kubectl delete validatingadmissionpolicybinding e2e-lose-the-create-answer >/dev/null; kubectl delete validatingadmissionpolicy e2e-lose-the-create-answer >/dev/null
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_AD -o jsonpath='{.status.keycloakUserId}')\" = $AD_KID ]" \
  && pass "the next pass adopted the user: status.keycloakUserId = the created user's id" || fail "not adopted: $(ar "$R_AD" '{.status.phase} {.status.conditions[?(@.type=="Ready")].message}')"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_AD -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "adopted, then joined and emailed: EmailQueued" || fail "phase $(ar "$R_AD" '{.status.phase}')"
for i in $(seq 1 15); do [ "$(kcmails $E_AD)" -ge 1 ] && break; sleep 2; done
expect "$(kcusers e2eadopt)/$(kcmails $E_AD)" "1/1" "no second create (one user), one set-password email"
expect "$(A "$KC/admin/realms/krateo/users/$AD_KID/groups" | jq -r '[.[].name]|join(",")')" "tenants" "the adopted user is in group tenants"
# The negative cases: a user holding the name with another request's UID, or with none.
for u in e2eotheruid e2enoattr; do file "$u@e2e.example.invalid" "$u"; done # chosen while free, then taken
A -X POST "$KC/admin/realms/krateo/users" -d "{\"username\":\"e2eotheruid\",\"enabled\":true,\"email\":\"ou@e2e.example.invalid\",\"firstName\":\"O\",\"lastName\":\"U\",\"attributes\":{\"krateo-access-request-uid\":[\"$(python3 -I -c 'import uuid; print(uuid.uuid4())')\"]}}"
A -X POST "$KC/admin/realms/krateo/users" -d '{"username":"e2enoattr","enabled":true,"email":"na@e2e.example.invalid","firstName":"N","lastName":"A"}'
expect "$(A "$KC/admin/realms/krateo/users?username=e2eotheruid&exact=true" | jq -r '.[0].attributes["krateo-access-request-uid"][0] | length')" 36 "e2eotheruid carries another request's UID"
for u in e2eotheruid e2enoattr; do decide "$(arname "$u@e2e.example.invalid")" Approved >/dev/null; done
for u in e2eotheruid e2enoattr; do
  r=$(arname "$u@e2e.example.invalid")
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.phase}')\" = Conflict ]" \
    && pass "$u: Conflict ($(ready_reason "$r")), not adopted" || fail "$u: phase $(ar "$r" '{.status.phase}')"
  expect "$(ar "$r" '{.status.keycloakUserId}')/$(kcusers $u)/$(kcmails "$u@e2e.example.invalid")" "/1/0" "$u: no id recorded, still one user, no email"
done

step "10e. an approval whose GroupMembership the API server refuses: it says so, sends no email, and completes once admitted"
# A control first: an ordinary approval, with nothing denied, never shows GroupMembershipNotAdmitted.
E_NA0=notadm-ctl@e2e.example.invalid; R_NA0=$(arname $E_NA0)
file $E_NA0 e2enactl
decide "$R_NA0" Approved >/dev/null
waitFor 120 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_NA0 -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "control: an approval with nothing refused reaches EmailQueued" || fail "control phase: $(ar "$R_NA0" '{.status.phase}')"
[ "$(ar "$R_NA0" '{.status.conditions[?(@.type=="Ready")].reason}')" != GroupMembershipNotAdmitted ] && pass "control: its Ready reason is not GroupMembershipNotAdmitted" || fail "control shows GroupMembershipNotAdmitted"
expect "$(kubectl -n $NS get events --field-selector "involvedObject.name=$R_NA0,reason=GroupMembershipNotAdmitted" -o name 2>/dev/null | wc -l | tr -d ' ')" 0 "control: no GroupMembershipNotAdmitted event"
expect "$(kcmails $E_NA0)" 1 "control: one set-password email"
# Now the refusal, for this arm only: a ValidatingAdmissionPolicy that denies the membership kind, removed below.
E_NA=notadm@e2e.example.invalid; R_NA=$(arname $E_NA)
file $E_NA e2enotadm
kubectl apply -f - >/dev/null <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: e2e-deny-membership}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: [keycloak.ogen.krateo.io]
      apiVersions: ["*"]
      operations: [CREATE]
      resources: [keycloakusergroupmemberships]
  validations:
  - expression: "false"
    message: "e2e-deny-membership: this kind is not admitted here"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: e2e-deny-membership}
spec:
  policyName: e2e-deny-membership
  validationActions: [Deny]
EOF
sleep 5 # the policy takes effect
decide "$R_NA" Approved >/dev/null
waitFor 120 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_NA -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = GroupMembershipNotAdmitted ]" \
  && pass "the request's Ready reason is GroupMembershipNotAdmitted" || fail "Ready: $(ar "$R_NA" '{.status.conditions[?(@.type=="Ready")].reason}: {.status.conditions[?(@.type=="Ready")].message}')"
NAM=$(ar "$R_NA" '{.status.conditions[?(@.type=="Ready")].message}')
grep -qF "${R_NA}-join" <<<"$NAM" && pass "it names the GroupMembership ${R_NA}-join" || fail "message lacks the GroupMembership: $NAM"
grep -qF "e2e-deny-membership: this kind is not admitted here" <<<"$NAM" && pass "and carries the policy's own words" || fail "message lacks the policy's words: $NAM"
for i in $(seq 1 15); do [ "$(kubectl -n $NS get events --field-selector "involvedObject.name=$R_NA,reason=GroupMembershipNotAdmitted,type=Warning" -o name 2>/dev/null | wc -l | tr -d ' ')" -ge 1 ] && break; sleep 2; done
[ "$(kubectl -n $NS get events --field-selector "involvedObject.name=$R_NA,reason=GroupMembershipNotAdmitted,type=Warning" -o name 2>/dev/null | wc -l | tr -d ' ')" -ge 1 ] && pass "a Warning event GroupMembershipNotAdmitted exists on the request" || fail "no Warning event"
sleep 20 # several passes while refused
expect "$(kcusers e2enotadm)/$(kcmails $E_NA)" "1/0" "while refused: the user exists, NO set-password email was sent"
expect "$(ar "$R_NA" '{.status.phase}')" UserCreated "while refused: the phase is UserCreated, not EmailQueued"
kubectl delete validatingadmissionpolicybinding e2e-deny-membership >/dev/null; kubectl delete validatingadmissionpolicy e2e-deny-membership >/dev/null
waitFor 180 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_NA -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "policy lifted: the membership joins and the request completes (EmailQueued)" || fail "phase after lifting: $(ar "$R_NA" '{.status.phase}') $(ar "$R_NA" '{.status.conditions[?(@.type=="Ready")].reason}')"
for i in $(seq 1 15); do [ "$(kcmails $E_NA)" -ge 1 ] && break; sleep 2; done
sleep 10
expect "$(kcmails $E_NA)" 1 "the set-password email went out exactly once"
expect "$(A "$KC/admin/realms/krateo/users/$(kcuser e2enotadm)/groups" | jq -r '[.[].name]|join(",")')" "tenants" "the user is in group tenants"

step "11. reject"
file rej@e2e.example.invalid e2erej
decide "$(arname rej@e2e.example.invalid)" Rejected >/dev/null
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $(arname rej@e2e.example.invalid) -o jsonpath='{.status.phase}')\" = Rejected ]" \
  && pass "Rejected" || fail "reject: $(ar "$(arname rej@e2e.example.invalid)" '{.status.phase}')"
expect "$(kcusers e2erej)/$(kcmails rej@e2e.example.invalid)" "0/0" "a rejection writes nothing to Keycloak and sends nothing"
expect "$(ar "$(arname rej@e2e.example.invalid)" '{.status.rejectReason}')" "" "status.rejectReason is empty without a reason"

step "11b. the portal page's decision body: admitted for a decider, stamped like any approval"
# The page PATCHes the request with metadata (name, namespace) beside the decision. A separate request
# from step 8's so both body shapes stay covered.
file pg@e2e.example.invalid e2epg
RPG=$(arname pg@e2e.example.invalid)
PAGE_BODY=$(jq -nc --arg n "$RPG" --arg ns "$NS" '{metadata:{name:$n,namespace:$ns},spec:{decision:"Approved"}}')
kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$RPG" --type merge -p "$PAGE_BODY" >/dev/null \
  && pass "the page's body (metadata + spec.decision) is admitted for a decider" || fail "the page's body was refused for a decider"
expect "$(ar "$RPG" '{.metadata.annotations.access\.krateo\.io/decided-by}/{.metadata.annotations.access\.krateo\.io/decided-value}')" \
  "e2e-admin/Approved" "Kyverno stamped the decider and the decision for the page's body"
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RPG -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "page-approved request: phase EmailQueued" || { fail "page-approved phase: $(ar "$RPG" '{.status.phase} {.status.conditions}')"; diagnose; }
expect "$(ar "$RPG" '{.status.decidedBy}')" "e2e-admin" "status.decidedBy from the stamp (page body)"
expect "$(kcusers e2epg)" 1 "the page-approved request has its Keycloak user"

step "11c. a decider deletes only a Rejected request (the decided-by policy's DELETE rule)"
# e2e-decider is in the decider group admins and bound to nothing else, so only the chart's grant applies;
# the refusal below is Kyverno's (RBAC allows the delete), not an RBAC denial.
DEC=(--as e2e-decider --as-group admins)
MSG='a decider deletes only a Rejected AccessRequest'
file pend@e2e.example.invalid e2epend
RPEND=$(arname pend@e2e.example.invalid)
expect "$(ar "$RPEND" '{.spec.decision}')" "Pending" "the control request is Pending"
out=$(kubectl -n $NS "${DEC[@]}" delete accessrequest "$RPEND" --wait=false 2>&1) \
  && fail "a decider deleted a Pending request" || { grep -q "$MSG" <<<"$out" && pass "Kyverno refuses a decider's delete of a Pending request" || fail "Pending delete: $out"; }
expect "$(ar "$RPEND" '{.spec.decision}')" "Pending" "the Pending request is still there"
out=$(kubectl -n $NS "${DEC[@]}" delete accessrequest "$RPG" --wait=false 2>&1) \
  && fail "a decider deleted an Approved request" || { grep -q "$MSG" <<<"$out" && pass "Kyverno refuses a decider's delete of an Approved request" || fail "Approved delete: $out"; }
expect "$(ar "$RPG" '{.spec.decision}')" "Approved" "the Approved request is still there"
RREJ=$(arname rej@e2e.example.invalid)
kubectl -n $NS "${DEC[@]}" delete accessrequest "$RREJ" --wait=false >/dev/null \
  && pass "a decider may delete a Rejected request" || fail "a decider's delete of a Rejected request was refused"
waitFor 60 sh -c "! kubectl -n $NS get accessrequest $RREJ >/dev/null 2>&1" && pass "the Rejected request is gone" || fail "Rejected request still present: $(ar "$RREJ" '{.metadata.finalizers}')"
# Positive control: deleting it freed the one-request-per-email guard, so the same email files a new request.
# The first filing's confirmation mail is still in the sink: clear the address's mails so the second filing's is counted alone.
curl -sf -X DELETE "$MP/api/v1/search?query=to:%22rej@e2e.example.invalid%22" >/dev/null
file rej@e2e.example.invalid e2erej
expect "$(ar "$RREJ" '{.spec.decision}')" "Pending" "the same email files a new request after the Rejected one is deleted"
kubectl -n $NS delete accessrequest "$RPEND" "$RREJ" --wait=false >/dev/null 2>&1 || true

step "11d. the reject reason: admission and status"
# One decider rejects with a reason (markup and an ampersand, to see it escaped); the policy refuses the
# reason on a create, on an approval, from a non-decider, and as a change without a decision change.
RR1=rr1@e2e.example.invalid; RR2=rr2@e2e.example.invalid
file $RR1 e2err1; file $RR2 e2err2
A1=$(arname $RR1); A2=$(arname $RR2)
REASON='outside the supported regions <b>here</b> & now'
out=$(kubectl -n $NS --as e2e-nonadmin patch accessrequest "$A1" --type merge -p "$(jq -nc --arg r "$REASON" '{spec:{decision:"Rejected",rejectReason:$r}}')" 2>&1)
grep -q 'only a member of the decider groups' <<<"$out" && pass "a non-decider cannot reject with a reason (refused: only a decider changes the decision)" || fail "non-decider reason: $out"
expect "$(ar "$A1" '{.spec.decision}/{.spec.rejectReason}')" "Pending/" "the refused request is unchanged"
out=$(kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$A1" --type merge -p "$(jq -nc --arg r "$REASON" '{spec:{rejectReason:$r}}')" 2>&1)
grep -q 'only while spec.decision is Rejected' <<<"$out" && pass "a reason on a Pending request is refused" || fail "reason on Pending: $out"
out=$(kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$A1" --type merge -p "$(jq -nc --arg r "$REASON" '{spec:{decision:"Approved",rejectReason:$r}}')" 2>&1)
grep -q 'only while spec.decision is Rejected' <<<"$out" && pass "a reason on an approval is refused" || fail "reason on an approval: $out"
expect "$(ar "$A1" '{.spec.decision}')" Pending "no refused patch changed the decision"
out=$(kubectl create -f - 2>&1 <<EOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: direct-reason, namespace: $NS}
spec: {firstName: "Ex", lastName: "Why", email: "direct-reason@e2e.example.invalid", company: "C", country: "IT", username: "e2edirectreason",
       useCase: "u", consentProcessing: true, source: "portal", decision: "Pending", rejectReason: "sneaky"}
EOF
)
grep -q 'filed without spec.rejectReason' <<<"$out" && pass "a request filed with a reason is refused" || fail "create with a reason: $out"
out=$(kubectl create -f - 2>&1 <<EOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: direct-long-reason, namespace: $NS}
spec: {firstName: "Ex", lastName: "Why", email: "direct-long-reason@e2e.example.invalid", company: "C", country: "IT", username: "e2elongreason",
       useCase: "u", consentProcessing: true, source: "portal", decision: "Pending", rejectReason: "$(printf 'x%.0s' $(seq 1 501))"}
EOF
)
grep -q 'rejectReason' <<<"$out" && pass "the CRD refuses a 501-character reason" || fail "501-character reason: $out"
expect "$(kubectl -n $NS get accessrequest direct-reason direct-long-reason -o name 2>/dev/null | wc -l | tr -d ' ')" 0 "neither refused create left an object"

kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$A1" --type merge -p "$(jq -nc --arg r "$REASON" '{spec:{decision:"Rejected",rejectReason:$r}}')" >/dev/null \
  && pass "a decider rejects with a reason (admitted)" || fail "decider reject with a reason"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $A1 -o jsonpath='{.status.phase}')\" = Rejected ]" && pass "Rejected" || fail "rr1 phase: $(ar "$A1" '{.status.phase}')"
expect "$(ar "$A1" '{.status.rejectReason}')" "$REASON" "status.rejectReason is the reason, where Decided is shown"
expect "$(ar "$A1" '{.status.decidedBy}')" e2e-admin "decided by the stamped decider"
out=$(kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$A1" --type merge -p '{"spec":{"rejectReason":"edited later"}}' 2>&1)
grep -q 'changes only in the update that changes spec.decision' <<<"$out" && pass "a reason cannot be changed without a decision change" || fail "late edit: $out"
out=$(kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$A1" --type merge -p '{"spec":{"rejectReason":null}}' 2>&1)
grep -q 'changes only in the update that changes spec.decision' <<<"$out" && pass "a reason cannot be removed without a decision change" || fail "late removal: $out"
expect "$(ar "$A1" '{.spec.rejectReason}')" "$REASON" "the reason is as the decider set it"
expect "$(kcusers e2err1)" 0 "a rejection with a reason writes nothing to Keycloak"
expect "$(kcmails $RR1)" 0 "the reason is shown to deciders only: a rejected request gets no email"
kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$A2" --type merge -p '{"spec":{"decision":"Rejected"}}' >/dev/null && pass "a rejection without a reason is admitted"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $A2 -o jsonpath='{.status.phase}')\" = Rejected ]" && pass "rr2 Rejected" || fail "rr2 phase"
out=$(kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$A2" --type merge -p '{"spec":{"rejectReason":"added afterwards"}}' 2>&1)
grep -q 'changes only in the update that changes spec.decision' <<<"$out" && pass "a reason cannot be added to a Rejected request alone" || fail "late add: $out"
expect "$(ar "$A2" '{.status.rejectReason}')" "" "rr2 shows no reason"

step "12. deletion keeps the Keycloak user"
ADA_MAILS=$(kcmails $E_ADA)
kubectl -n $NS --as e2e-admin delete accessrequest "$R" --wait=false >/dev/null
waitFor 60 sh -c "! kubectl -n $NS get accessrequest $R >/dev/null 2>&1" && pass "the request is gone (finalizer released)" || fail "request still present: $(ar "$R" '{.metadata.finalizers}')"
expect "$(kcuser e2eada)" "$NEWID" "the Keycloak user is kept"
expect "$(kubectl -n $NS get groupmembership "$GMN" -o jsonpath='{.status.member}' 2>/dev/null)" true "deleting the request left its GroupMembership in place"
expect "$(A "$KC/admin/realms/krateo/users/$NEWID/groups" | jq -r '[.[].path]|join(",")')" "/tenants" "and the user stays in /tenants (per Keycloak)"
expect "$(kcmails $E_ADA)" "$ADA_MAILS" "deleting an approved request sent no email"

# (rr1 carries a reason: a decider's DELETE of a Rejected request with a rejectReason is admitted, below.)
step "12a. deleting a Rejected request: finalizer released, no Keycloak call, and the address files again"
USERS_BEFORE=$(A "$KC/admin/realms/krateo/users?max=500" | jq -r 'length')
MAILS_BEFORE=$(kcmails $RR1)
kubectl -n $NS "${ADMIN[@]}" delete accessrequest "$A1" --wait=false >/dev/null
waitFor 60 sh -c "! kubectl -n $NS get accessrequest $A1 >/dev/null 2>&1" && pass "the rejected request is gone (finalizer released)" || fail "rejected request still present: $(ar "$A1" '{.metadata.finalizers}')"
expect "$(A "$KC/admin/realms/krateo/users?max=500" | jq -r 'length')" "$USERS_BEFORE" "deleting a rejected request changed no Keycloak user"
expect "$(kcmails $RR1)" "$MAILS_BEFORE" "deleting a rejected request sent no email"
# The one-request-per-address guard is the request itself: with it gone, the same address files again.
file_unconfirmed $RR1 "rr1 again"
confmails_ge2() { [ "$(confmails "$1")" -ge 2 ]; }
waitFor 30 confmails_ge2 $RR1 && pass "the freed address gets a new confirmation email" || fail "no new confirmation email for the freed address"
link_parts $RR1
expect "$(ask username-checks "$LSUB" "$LTOK" e2err1)" available "e2err1: available again"
expect "$(ask confirmations "$LSUB" "$LTOK" e2err1)" filed "e2err1: filed again"
waitFor 30 kubectl -n $NS get accessrequest "$A1" && pass "a new request exists for the address" || fail "no new request"
expect "$(ar "$A1" '{.spec.decision}/{.spec.rejectReason}')" "Pending/" "the new request is Pending and carries no reason"
# Negative control: while a request exists the address is held (rr2 is still there, Rejected).
expect "$(post "$(body $RR2)")" 202 "intake: a second submission for rr2 is answered like the first"
sleep 10
expect "$(confmails $RR2)" 1 "a request that exists holds its address: no second confirmation email"
expect "$(kubectl -n $NS get accessrequestsubmission "$(subname $RR2)" -o name 2>/dev/null | wc -l | tr -d ' ')" 0 "the submission for a held address is dropped"


step "12b. HubSpot v2 webhook: fresh accepted, stale or no timestamp refused (signed with openssl)"
HSURL=http://localhost:18090/request-access/api/v1/hubspot
hsbody() { jq -nc --arg e "$1" --arg u "$2" --arg ts "$3" '{hs_object_id:"4242",firstname:"Hub",lastname:"Spot",email:$e,company:"C",
  country:"IT",krateo_demo_use_case:"e2e",consent_processing:"true"} + (if $ts == "" then {} else {submitted_at:$ts} end)'; }
v2post() { # v2post <body>: signs sha256(secret + POST + public URI + body), hex
  local sig; sig=$( { printf %s "$HSSECRET"; printf 'POSThttps://cmp.e2e.invalid/request-access/api/v1/hubspot'; printf %s "$1"; } | openssl dgst -sha256 -r | cut -d' ' -f1)
  curl -s -o "$W/resp" -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-HubSpot-Signature-Version: v2' -H "X-HubSpot-Signature: $sig" -d "$1" "$HSURL"
}
NOWMS=$(python3 -I -c 'import time; print(int(time.time()*1000))')
expect "$(v2post "$(hsbody hub@e2e.example.invalid e2ehub "$NOWMS")")" 202 "v2 with a fresh signed timestamp: 202"
waitFor 15 kubectl -n $NS get accessrequestsubmission "$(subname hub@e2e.example.invalid)" \
  && pass "  filed (unconfirmed), source $(kubectl -n $NS get accessrequestsubmission "$(subname hub@e2e.example.invalid)" -o jsonpath='{.spec.source}/{.spec.hubspotContactId}')" || fail "  no submission"
confirm_by_email hub@e2e.example.invalid e2ehub
expect "$(ar "$(arname hub@e2e.example.invalid)" '{.spec.source}/{.spec.hubspotContactId}/{.spec.decision}')" "agentiko.eu/4242/Pending" "the agentiko.eu request goes through the same confirmation and username choice, then is Pending"
expect "$(v2post "$(hsbody stale@e2e.example.invalid e2estale "$((NOWMS-3600000))")")" 401 "v2 replayed an hour later: 401"
expect "$(v2post "$(hsbody nots@e2e.example.invalid e2ents "")")" 401 "v2 without a signed timestamp: 401"
expect "$(kubectl -n $NS get accessrequestsubmission "$(subname stale@e2e.example.invalid)" "$(subname nots@e2e.example.invalid)" -o name 2>/dev/null | wc -l | tr -d ' ')" 0 "neither refused webhook filed anything"

step "12c. the caps: the intake's 503 is counted, and the request cap is an Event on its quota"
SQ=identity-lifecycle-access-request-submissions
SUSED=$(kubectl -n $NS get resourcequota $SQ -o jsonpath='{.status.used.count/accessrequestsubmissions\.identity\.krateo\.io}')
kubectl -n $NS patch resourcequota $SQ --type merge -p "{\"spec\":{\"hard\":{\"count/accessrequestsubmissions.identity.krateo.io\":\"$SUSED\"}}}" >/dev/null
waitFor 30 sh -c "[ \"\$(kubectl -n $NS get resourcequota $SQ -o jsonpath='{.status.hard.count/accessrequestsubmissions\.identity\.krateo\.io}')\" = $SUSED ]"
expect "$(post "$(body capped@e2e.example.invalid)")" 503 "the intake answers 503 at the submissions cap"
kubectl -n $NS patch resourcequota $SQ --type merge -p '{"spec":{"hard":{"count/accessrequestsubmissions.identity.krateo.io":"2000"}}}' >/dev/null
QN=identity-lifecycle-access-requests
# The quota's usage lags deletions (the quota controller replenishes asynchronously): cap it at the settled
# count, or the cap is set above the stored requests and never fills.
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get resourcequota $QN -o jsonpath='{.status.used.count/accessrequests\\.identity\\.krateo\\.io}')\" = \"\$(kubectl -n $NS get accessrequests -o name | wc -l | tr -d ' ')\" ]" \
  || fail "the requests quota usage did not settle before the cap"
USED=$(kubectl -n $NS get resourcequota $QN -o jsonpath='{.status.used.count/accessrequests\.identity\.krateo\.io}')
# The cap is set a few below the stored count, not at it: deletions still finishing in the namespace (the deletion
# arms above) can lower the count by one or two after it is read, and the Event needs used >= hard.
CAPV=$((USED > 4 ? USED - 3 : 1))
kubectl -n $NS patch resourcequota $QN --type merge -p "{\"spec\":{\"hard\":{\"count/accessrequests.identity.krateo.io\":\"$CAPV\"}}}" >/dev/null
pf krateo-system svc/identity-lifecycle-intake-metrics 19090 9090
waitFor 15 curl -sf -o /dev/null http://localhost:19090/metrics
curl -sf http://localhost:19090/metrics | grep '^krateo_accessrequest_intake_unavailable_total' | grep 'reason="cap"' | grep -q ' 1$' \
  && pass "krateo_accessrequest_intake_unavailable_total{reason=cap} counted" || fail "no cap counter: $(curl -sf http://localhost:19090/metrics | grep unavailable)"
waitFor 60 sh -c "kubectl -n $NS get events --field-selector involvedObject.kind=ResourceQuota,reason=AccessRequestCapReached -o name | grep -q ." \
  && pass "a Warning AccessRequestCapReached Event on the quota" || fail "no cap Event"
curl -sf http://localhost:18081/metrics | grep -E '^krateo_accessrequest_(stored|cap) ' | sed 's/^/      /'
kubectl -n $NS patch resourcequota $QN --type merge -p '{"spec":{"hard":{"count/accessrequests.identity.krateo.io":"200"}}}' >/dev/null

step "13. SMTP sink down: EmailFailed, then recovery (and a confirmation sent while it is down)"
E_MF=mailfail@e2e.example.invalid; RMF=$(arname $E_MF)
file $E_MF e2emailfail
kubectl -n mail scale deploy/mailpit --replicas=0 >/dev/null
waitFor 60 sh -c '[ -z "$(kubectl -n mail get pods -l app=mailpit -o name)" ]' || fail "mailpit did not stop"
decide "$RMF" Approved >/dev/null
E_CD=confdown@e2e.example.invalid; SCD=$(subname $E_CD)
file_unconfirmed $E_CD e2econfdown
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequestsubmission $SCD -o jsonpath='{.status.conditions[?(@.type==\"ConfirmationEmail\")].status}')\" = False ]" \
  && pass "the confirmation email failed while the sink is down: ConfirmationEmail False" || fail "confirmation: $(kubectl -n $NS get accessrequestsubmission $SCD -o jsonpath='{.status}')"
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RMF -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = EmailFailed ]" \
  && pass "Ready EmailFailed" || fail "Ready: $(ar "$RMF" '{.status.conditions}')"
# The event keeps the status code. The condition is written again by the next pass, in other words, so only what both say is asked of it.
case "$(ar "$RMF" '{.status.conditions[?(@.type=="Ready")].message}')" in
  *"; the account is replaced by a new one, which gets the email") pass "the condition says what happens next";; *) fail "the condition: $(ar "$RMF" '{.status.conditions}')";; esac
waitFor 30 sh -c "kubectl -n $NS get events --field-selector involvedObject.name=$RMF,reason=SetPasswordEmailFailed,type=Warning -o jsonpath='{range .items[*]}{.message}{\"\\n\"}{end}' | grep -q 'HTTP 500'" \
  && pass "the Warning event SetPasswordEmailFailed names HTTP 500" || fail "no event with HTTP 500: $(kubectl -n $NS get events --field-selector "involvedObject.name=$RMF" 2>&1 | tail -5)"
expect "$(ar "$RMF" '{.status.phase}')/$(ar "$RMF" '{.status.emailQueuedAt}')" "UserCreated/" "phase UserCreated, no emailQueuedAt"
METRIC=$(curl -sf http://localhost:18081/metrics | grep '^krateo_accessrequest_email_failures_total' || true)
echo "      $METRIC"
grep -q 'reason="http_500"' <<<"$METRIC" && pass "krateo_accessrequest_email_failures_total{reason=\"http_500\"} counted" || fail "no failure counter"
kubectl -n krateo-system logs "$CTRL_POD" --since=5m 2>/dev/null | grep -c 'cannot send the set-password email' | sed 's/^/      failed send attempts logged: /'
kubectl -n mail scale deploy/mailpit --replicas=1 >/dev/null
kubectl -n mail rollout status deploy/mailpit --timeout=180s >/dev/null
kill "${PFS[0]}" 2>/dev/null; pf mail svc/mailpit 18025 8025; waitFor 30 curl -sf -o /dev/null "$MP/api/v1/info"
SINK_UP=$(date +%s)
# The confirmation link first: it lives confirmation.ttl (4m) from its mail, and the set-password email
# below can take longer than that (after a server error the account is replaced before it is mailed).
for i in $(seq 1 120); do [ "$(confmails $E_CD)" -ge 1 ] && break; sleep 2; done
expect "$(confmails $E_CD)" 1 "recovery: the confirmation email arrived (retried with a new token)"
CD_ID=$(curl -sf "$MP/api/v1/search?query=to:%22$E_CD%22&limit=1" | jq -r '.messages[0].ID // ""')
echo "      info: the confirmation email is dated $(curl -sf "$MP/api/v1/message/$CD_ID" | jq -r .Date); its link is used at $(date -u +%FT%TZ) (confirmation.ttl 4m)"
confirm_by_email $E_CD e2econfdown
waitFor 420 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RMF -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "recovery: phase EmailQueued" || fail "no recovery: $(ar "$RMF" '{.status.phase} {.status.conditions}')"
echo "      info: EmailQueued $(( $(date +%s) - SINK_UP ))s after the sink was back; accounts replaced by themselves: $(ar "$RMF" '{.status.automaticReplacements}')"
for i in $(seq 1 15); do [ "$(kcmails $E_MF)" -ge 1 ] && break; sleep 2; done
expect "$(kcmails $E_MF)" 1 "recovery: the set-password email arrived"
expect "$(kcusers e2emailfail)" 1 "one Keycloak user named e2emailfail, also after the retry"
expect "$(ar "$RMF" '{.status.keycloakUserId}')" "$(kcuser e2emailfail)" "status names that user"

# An observation, not an assertion: what Keycloak itself records of the admin-triggered sends
# (the realm chart enables SEND_EXECUTE_ACTIONS and SEND_ERROR events).
kcevents() { # the count, or the HTTP code when the query is refused
  local tok code
  tok=$(printf %s "$ADMINPW" | curl -sf "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password \
    -d client_id=admin-cli -d username=admin --data-urlencode "password@-" | jq -r .access_token)
  code=$(printf 'Authorization: Bearer %s\n' "$tok" | curl -s -o "$W/events.json" -w '%{http_code}' -H @- "$KC/admin/realms/krateo/events?type=$1&max=100")
  if [ "$code" = 200 ]; then jq -r length "$W/events.json"; else echo "HTTP $code"; fi
}
# The realm chart's enabled event types, each queried by name: Keycloak answers 500 ("No enum
# constant") for a name that is not one of its event types, so such a realm records nothing.
for t in $(A "$KC/admin/realms/krateo/events/config" | jq -r '.enabledEventTypes[]'); do
  echo "      Keycloak user events of the realm's enabled type $t: $(kcevents "$t")"
done

step "13b. a name claimed by another identity is NOT this request's sign-in: it stays EmailQueued"
# Onboarded needs authn to say the claim is THIS user's (authn#146: claimedBy "you" for the realm
# issuer + the request's Keycloak id); a claim by anyone else must never onboard (second review,
# finding 5). Step 15 shows the real sign-in flipping it.
take_claimed e2emailfail
sleep 40
expect "$(ar "$RMF" '{.status.phase}')" EmailQueued "a bare name claim does not onboard (Onboarded waits for authn's claimant answer)"

step "13c. an unconfirmed submission expires (ttl 4m)"
SEXP=$(subname exp@e2e.example.invalid)
waitFor 180 sh -c "! kubectl -n $NS get accessrequestsubmission $SEXP >/dev/null 2>&1" && pass "the unconfirmed submission is deleted at its expiry" || fail "still there: $(kubectl -n $NS get accessrequestsubmission $SEXP -o jsonpath='{.status.expiresAt}')"
expect "$(kubectl -n $NS get accessrequest "$(arname exp@e2e.example.invalid)" -o name 2>/dev/null)" "" "an expired submission files nothing"

step "14. the controller's own updates pass the policies; no Forbidden"
# Step 10a's policy refuses the controller's writes on purpose: those denials name it, and are
# counted apart.
# The log shows an API error by its code and reason, and a refusal by an admission policy by the policy's name.
# A count of nothing says something only of a log that is there.
[ -n "$(kubectl -n krateo-system logs "$CTRL_POD" 2>/dev/null)" ] && pass "the controller pod of this run is there and has a log" \
  || fail "no log of the controller pod '$CTRL_POD' (no such pod, or an empty log): the counts of this step prove nothing"
LOST=$(kubectl -n krateo-system logs "$CTRL_POD" 2>/dev/null | grep -c 'Refused by policy e2e-lose-the-create-answer')
[ "$LOST" -ge 1 ] && pass "step 10a's lost writes are in the controller log ($LOST, refused by the e2e policy)" || fail "no refused write from step 10a in the log"
# Step 10e's policy refuses the membership create on purpose: those denials name it, and are counted apart.
DENIED=$(kubectl -n krateo-system logs "$CTRL_POD" 2>/dev/null | grep -c 'Refused by policy e2e-deny-membership')
[ "$DENIED" -ge 1 ] && pass "step 10e's refused membership creates are in the controller log ($DENIED, refused by the e2e policy)" || fail "no refused membership create from step 10e in the log"
expect "$(kubectl -n krateo-system logs "$CTRL_POD" 2>/dev/null | grep -i forbidden | grep -vc 'e2e-lose-the-create-answer\|the create.s answer is lost\|e2e-deny-membership')" 0 "no other Forbidden in the controller log"
expect "$(kubectl -n krateo-system logs deploy/identity-lifecycle-intake 2>/dev/null | grep -ci forbidden)" 0 "no Forbidden in the intake log"
expect "$(kubectl -n krateo-system logs "$CTRL_POD" 2>/dev/null | grep -i 'denied the request\|Refused by policy' | grep -vc 'e2e-lose-the-create-answer\|e2e-deny-membership')" 0 "no other admission denial of the controller's writes"

# After step 14: it upgrades the release, which replaces the controller pod that the steps above read.
[ -n "${UPGRADE_FROM:-}" ] || . "$ROOT/hack/e2e-accessrequest-decision-record.sh"

step "14a. the request wakes when its membership turns Member: the watch, not the poll"
# The poll interval is raised to 10m for this arm only, so that a prompt email can only be the watch on the
# GroupMembership (it has no ownerReference to the request): the membership turning Member must wake the request.
# HubSpot is switched off for it too: its unreachable fixture retries on a backoff of its own (30s and up) that
# shortens the request's requeue and would wake it without the watch (seen with the watch removed: 12 s).
IL_ENV=IDENTITY_LIFECYCLE_POLL_INTERVAL; HS_ENV=IDENTITY_LIFECYCLE_AR_CRM_ENABLED
kubectl -n krateo-system set env deploy/identity-lifecycle-controller $IL_ENV=10m $HS_ENV=false >/dev/null
kubectl -n krateo-system rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null 2>&1 \
  && pass "the controller runs with a 10m poll interval and no HubSpot for this arm" || fail "rollout with the 10m poll"
wait_leader 90 "the 10m poll"
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath="{.spec.template.spec.containers[0].env[?(@.name==\"$IL_ENV\")].value}")" 10m "the poll interval is 10m"
E_WM=watchjoin@e2e.example.invalid; R_WM=$(arname $E_WM)
file $E_WM e2ewatchjoin
decide "$R_WM" Approved >/dev/null
gm_phase() { kubectl -n $NS get groupmembership "${R_WM}-join" -o jsonpath='{.status.phase}' 2>/dev/null; }
T_MEMBER=0
for i in $(seq 1 240); do [ "$(gm_phase)" = Member ] && { T_MEMBER=$(date +%s); break; }; sleep 1; done
[ "$T_MEMBER" != 0 ] && pass "the join GroupMembership turned Member" || fail "the join GroupMembership never turned Member: $(gm_phase)"
T_EMAIL=0
for i in $(seq 1 120); do [ "$(ar "$R_WM" '{.status.phase}')" = EmailQueued ] && { T_EMAIL=$(date +%s); break; }; sleep 1; done
LAG=$((T_EMAIL - T_MEMBER))
[ "$T_EMAIL" != 0 ] && [ "$LAG" -le 30 ] && pass "the request reached EmailQueued $LAG s after the membership turned Member (poll interval 10m: the watch woke it)" \
  || fail "the request did not follow the membership within 30 s (poll 10m): phase $(ar "$R_WM" '{.status.phase}') after 120 s"
expect "$(kcmails $E_WM)" 1 "one set-password email"
kubectl -n krateo-system set env deploy/identity-lifecycle-controller $IL_ENV=15s $HS_ENV=true >/dev/null
kubectl -n krateo-system rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null 2>&1 \
  && pass "the poll interval (15s) and HubSpot are restored" || fail "rollout restoring the poll interval"
wait_leader 90 "the restored poll"

step "14b. a leaver: Deprovisioned only after the objects a RoleBinding owns are gone (foreground deletion)"
# What an adapter does to make namespaced objects deletable on deprovision without granting the
# controller `delete` on their kinds: label the user's RoleBinding with identity.krateo.io/user and
# make the other objects (here a ConfigMap and a Role) its dependents, with an ownerReference to it
# and blockOwnerDeletion: true. The controller deletes the RoleBinding with propagationPolicy
# Foreground: it stays (deletionTimestamp, foregroundDeletion finalizer) until Kubernetes garbage
# collection has deleted the dependents, so it is still counted in status.remainingGrants and the
# phase stays Deprovisioning. The Role carries a finalizer of this test, so the wait is observable;
# the control user's ConfigMap has no ownerReference and must survive.
FGNS=e2e-fg; FGU=e2e-fg-leaver; FGC=e2e-fg-control; FGHOLD=e2e.krateo.io/hold
kubectl create ns $FGNS >/dev/null 2>&1
ul() { kubectl get userlifecycle "$1" -o jsonpath="$2" 2>/dev/null; }
kubectl -n $FGNS create rolebinding "$FGU-grant" --clusterrole=view --user="$FGU" >/dev/null
kubectl -n $FGNS label rolebinding "$FGU-grant" "identity.krateo.io/user=$FGU" >/dev/null
RBUID=$(kubectl -n $FGNS get rolebinding "$FGU-grant" -o jsonpath='{.metadata.uid}')
OWNER="[{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"RoleBinding\",\"name\":\"$FGU-grant\",\"uid\":\"$RBUID\",\"blockOwnerDeletion\":true}]"
printf '%s' "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"$FGU-data\",\"namespace\":\"$FGNS\",\"labels\":{\"identity.krateo.io/user\":\"$FGU\"},\"ownerReferences\":$OWNER},\"data\":{\"k\":\"v\"}}" | kubectl create -f - >/dev/null
printf '%s' "{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"Role\",\"metadata\":{\"name\":\"$FGU-role\",\"namespace\":\"$FGNS\",\"labels\":{\"identity.krateo.io/user\":\"$FGU\"},\"finalizers\":[\"$FGHOLD\"],\"ownerReferences\":$OWNER},\"rules\":[{\"apiGroups\":[\"\"],\"resources\":[\"configmaps\"],\"verbs\":[\"get\"]}]}" | kubectl create -f - >/dev/null
expect "$(kubectl -n $FGNS get configmap/$FGU-data role/$FGU-role rolebinding/$FGU-grant -o name 2>/dev/null | wc -l | tr -d ' ')" 3 "the leaver's RoleBinding, and the ConfigMap and Role it owns (blockOwnerDeletion), exist"
# The control user: the same shape with a ConfigMap that nothing owns.
kubectl -n $FGNS create rolebinding "$FGC-grant" --clusterrole=view --user="$FGC" >/dev/null
kubectl -n $FGNS label rolebinding "$FGC-grant" "identity.krateo.io/user=$FGC" >/dev/null
kubectl -n $FGNS create configmap "$FGC-data" --from-literal=k=v >/dev/null
kubectl -n $FGNS label configmap "$FGC-data" "identity.krateo.io/user=$FGC" >/dev/null

for u in $FGU $FGC; do
  kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: $u
spec:
  username: $u
  state: Active
YAML
done
waitFor 30 sh -c "[ \"\$(kubectl get userlifecycle $FGU -o jsonpath='{.status.phase}')\" = Active ]" && pass "UserLifecycle $FGU is Active, nothing deleted" || fail "UserLifecycle $FGU never Active: '$(ul $FGU '{.status.phase}')'"
expect "$(kubectl -n $FGNS get rolebinding/$FGU-grant -o name 2>/dev/null)" "rolebinding.rbac.authorization.k8s.io/$FGU-grant" "an Active user's RoleBinding is untouched"

# Deprovision. Sample while waiting: every sample reads the phase first, then the objects (they
# only ever disappear), so a Deprovisioned phase with any of the three still there is a violation.
kubectl patch userlifecycle $FGU --type merge -p '{"spec":{"state":"Deactivated"}}' >/dev/null
kubectl patch userlifecycle $FGC --type merge -p '{"spec":{"state":"Deactivated"}}' >/dev/null
FGVIOL=0; FGSAMPLES=""; FGSEEN_WAIT=0
fg_objs() { kubectl -n $FGNS get configmap/$FGU-data role/$FGU-role rolebinding/$FGU-grant -o name 2>/dev/null | wc -l | tr -d ' '; }
for _ in $(seq 1 60); do
  PH=$(ul $FGU '{.status.phase}'); RG=$(ul $FGU '{.status.remainingGrants}'); PD=$(ul $FGU '{.status.pendingDependentDeletions}')
  N=$(fg_objs)
  FGSAMPLES="$FGSAMPLES [$PH remaining=$RG pending=$PD objects=$N]"
  [ "$PH" = Deprovisioned ] && [ "$N" != 0 ] && FGVIOL=$((FGVIOL+1))
  RBTS=$(kubectl -n $FGNS get rolebinding $FGU-grant -o jsonpath='{.metadata.deletionTimestamp}' 2>/dev/null)
  if [ -n "$RBTS" ] && [ "$PD" = 1 ]; then FGSEEN_WAIT=1; break; fi
  sleep 2
done
echo "      samples while waiting for the cascade:$FGSAMPLES"
[ "$FGSEEN_WAIT" = 1 ] && pass "the RoleBinding is terminating and status.pendingDependentDeletions is 1 while its Role is held" || fail "never saw the RoleBinding waiting on its dependents"
# Garbage collection deletes the dependents right after the RoleBinding is marked: allow it a moment.
waitFor 30 sh -c "! kubectl -n $FGNS get configmap $FGU-data >/dev/null 2>&1" && pass "the owned ConfigMap is gone (garbage collection, through the RoleBinding's foreground deletion)" || fail "the owned ConfigMap still exists"
waitFor 30 sh -c "kubectl -n $FGNS get role $FGU-role -o jsonpath='{.metadata.deletionTimestamp}' | grep -q ." && pass "the owned Role is terminating, held by its finalizer" || fail "the owned Role was not marked for deletion"
expect "$(kubectl -n $FGNS get rolebinding $FGU-grant -o jsonpath='{.metadata.finalizers}' 2>/dev/null)" '["foregroundDeletion"]' "the RoleBinding stays with the foregroundDeletion finalizer"
expect "$(ul $FGU '{.status.remainingGrants}')" 1 "status.remainingGrants counts the RoleBinding that waits (1)"
expect "$(ul $FGU '{.status.phase}')" Deprovisioning "the phase is Deprovisioning, not Deprovisioned, while the Role is held"
expect "$(ul $FGU '{.status.conditions[?(@.type=="Ready")].reason}')" WaitingForDependents "the Ready reason is WaitingForDependents"
case "$(ul $FGU '{.status.conditions[?(@.type=="Ready")].message}')" in *"RoleBinding $FGNS/$FGU-grant"*) pass "the Ready message names the RoleBinding $FGNS/$FGU-grant";; *) fail "the Ready message does not name the binding: $(ul $FGU '{.status.conditions[?(@.type=="Ready")].message}')";; esac
# More reconcile passes (pollInterval 15s) with the dependent still held: the binding is not
# force-removed and the phase does not move.
sleep 40
expect "$(kubectl -n $FGNS get rolebinding $FGU-grant -o jsonpath='{.metadata.finalizers}' 2>/dev/null)" '["foregroundDeletion"]' "after more reconcile passes the RoleBinding is still held (no finalizer was removed)"
expect "$(ul $FGU '{.status.phase}')" Deprovisioning "still Deprovisioning after more passes"
# Release the dependent: garbage collection finishes, the RoleBinding goes, then the phase moves.
kubectl -n $FGNS patch role $FGU-role --type merge -p '{"metadata":{"finalizers":null}}' >/dev/null
for _ in $(seq 1 60); do
  PH=$(ul $FGU '{.status.phase}'); RG=$(ul $FGU '{.status.remainingGrants}'); N=$(fg_objs)
  FGSAMPLES="$FGSAMPLES [$PH remaining=$RG objects=$N]"
  [ "$PH" = Deprovisioned ] && [ "$N" != 0 ] && FGVIOL=$((FGVIOL+1))
  [ "$PH" = Deprovisioned ] && break
  sleep 2
done
echo "      samples after the release:$FGSAMPLES"
expect "$(ul $FGU '{.status.phase}')" Deprovisioned "the phase is Deprovisioned once the dependent is released"
expect "$(fg_objs)" 0 "the ConfigMap, the Role and the RoleBinding are all absent when it is"
expect "$FGVIOL" 0 "Deprovisioned was never observed while any of the three existed"
expect "$(ul $FGU '{.status.remainingGrants}')/$(ul $FGU '{.status.pendingDependentDeletions}')" "0/0" "remainingGrants and pendingDependentDeletions are 0"
# Control: no ownerReference, so nothing but the RoleBinding was deleted.
waitFor 60 sh -c "[ \"\$(kubectl get userlifecycle $FGC -o jsonpath='{.status.phase}')\" = Deprovisioned ]" && pass "control: $FGC is Deprovisioned" || fail "control: $FGC phase '$(ul $FGC '{.status.phase}')'"
expect "$(kubectl -n $FGNS get rolebinding $FGC-grant -o name 2>/dev/null)" "" "control: the RoleBinding is deleted"
expect "$(kubectl -n $FGNS get configmap $FGC-data -o name 2>/dev/null)" "configmap/$FGC-data" "control: the ConfigMap with no ownerReference still exists (the cascade is what removed the owned one)"
# Clean up: the lifecycles (the controller releases them) and the namespace.
kubectl delete userlifecycle $FGU $FGC --wait --timeout=120s >/dev/null 2>&1
expect "$(kubectl get userlifecycle $FGU $FGC -o name 2>/dev/null)" "" "the test UserLifecycles are removed"
kubectl delete ns $FGNS --wait=false >/dev/null 2>&1

step "14c. a leaver whose username is not label-safe: the Bounded label form, vouched by the annotation, and a foreign object that is not deleted"
# The adapter contract: the label identity.krateo.io/user carries usernames.Bounded(username, 56) when the plain
# username is not a valid label value, and the annotation identity.krateo.io/username ALWAYS carries the exact
# username. The controller selects with `in (plain, bounded)` and deletes an object carrying the hashed form only
# when the annotation names this exact username. The hashed form below is derived here, independently of the
# controller, from the frozen algorithm: the username with every character outside [a-z0-9-] replaced by '-',
# cut to 42, then "--" and the first 12 hex digits of sha256(username).
BU='e2e.fg.bounded@example.com'; BUL=e2e-fg-bounded; BNS=e2e-fgb
BH=$(python3 -I -c 'import hashlib,re,sys; u=sys.argv[1]; print(re.sub("[^a-z0-9-]","-",u)[:42]+"--"+hashlib.sha256(u.encode()).hexdigest()[:12])' "$BU")
kubectl create ns $BNS >/dev/null 2>&1
expect "$(printf %s "$BH" | grep -Ec '^[a-z0-9][a-z0-9-]{0,40}[a-z0-9]--[0-9a-f]{12}$')" 1 "the username $BU has a hashed label form ($BH), and the plain username is not a valid label value"
kubectl -n $BNS create rolebinding bounded-grant --clusterrole=view --user="$BU" >/dev/null
kubectl -n $BNS label rolebinding bounded-grant "identity.krateo.io/user=$BH" >/dev/null
kubectl -n $BNS annotate rolebinding bounded-grant "identity.krateo.io/username=$BU" >/dev/null
BRBUID=$(kubectl -n $BNS get rolebinding bounded-grant -o jsonpath='{.metadata.uid}')
printf '%s' "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"bounded-data\",\"namespace\":\"$BNS\",\"ownerReferences\":[{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"RoleBinding\",\"name\":\"bounded-grant\",\"uid\":\"$BRBUID\",\"blockOwnerDeletion\":true}]},\"data\":{\"k\":\"v\"}}" | kubectl create -f - >/dev/null
# The control: the same Bounded label, but the annotation names someone else (a different username that collides).
kubectl -n $BNS create rolebinding foreign-grant --clusterrole=view --user=someone.else >/dev/null
kubectl -n $BNS label rolebinding foreign-grant "identity.krateo.io/user=$BH" >/dev/null
kubectl -n $BNS annotate rolebinding foreign-grant "identity.krateo.io/username=someone.else@example.com" >/dev/null
# spec.username takes any string: the CRD has no pattern on it.
kubectl apply -f - >/dev/null <<YAML && pass "the CRD accepts the username $BU (no validation on spec.username)" || fail "the CRD rejected the username $BU"
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: $BUL
spec:
  username: $BU
  state: Deactivated
YAML
FGVIOL=0; FGSAMPLES=""
bobjs() { kubectl -n $BNS get configmap/bounded-data rolebinding/bounded-grant -o name 2>/dev/null | wc -l | tr -d ' '; }
for _ in $(seq 1 60); do
  PH=$(ul $BUL '{.status.phase}'); N=$(bobjs)
  FGSAMPLES="$FGSAMPLES [$PH remaining=$(ul $BUL '{.status.remainingGrants}') skipped=$(ul $BUL '{.status.skippedForeignMatches}') objects=$N]"
  [ "$PH" = Deprovisioned ] && [ "$N" != 0 ] && FGVIOL=$((FGVIOL+1))
  [ "$PH" = Deprovisioned ] && break
  sleep 2
done
echo "      samples:$FGSAMPLES"
expect "$(ul $BUL '{.status.phase}')" Deprovisioned "$BU is Deprovisioned"
expect "$(bobjs)" 0 "the RoleBinding labelled with the Bounded form and annotated with the username is deleted, and the ConfigMap it owns went with it"
expect "$FGVIOL" 0 "Deprovisioned was never observed while the RoleBinding or its ConfigMap existed"
expect "$(ul $BUL '{.status.conditions[?(@.type=="Ready")].reason}')" Available "the username is label-safe through its Bounded form: no UsernameNotLabelSafe"
# Control.
expect "$(kubectl -n $BNS get rolebinding foreign-grant -o name 2>/dev/null)" "rolebinding.rbac.authorization.k8s.io/foreign-grant" "control: the RoleBinding with the same Bounded label and a different annotation survives"
expect "$(ul $BUL '{.status.skippedForeignMatches}')" 1 "control: status.skippedForeignMatches is 1"
case "$(ul $BUL '{.status.conditions[?(@.type=="Ready")].message}')" in *"RoleBinding $BNS/foreign-grant"*) pass "control: the Ready message names the skipped RoleBinding";; *) fail "control: the Ready message does not name it: $(ul $BUL '{.status.conditions[?(@.type=="Ready")].message}')";; esac
waitFor 30 sh -c "kubectl get events -A --field-selector reason=ForeignLabelMatchSkipped -o name | grep -q ." && pass "control: a Warning event ForeignLabelMatchSkipped was emitted" || fail "control: no ForeignLabelMatchSkipped event"
kubectl delete userlifecycle $BUL --wait --timeout=120s >/dev/null 2>&1
kubectl delete ns $BNS --wait=false >/dev/null 2>&1

if [ -n "${TENANT_POLICY:-}" ]; then
step "15. the whole journey: request -> confirm -> username -> approval -> set password -> OIDC sign-in -> tenant"
# Everything a person does, through the deployed pieces only: the intake, the confirmation page's
# routes, the admin's approval, the set-password email's link in Keycloak's own pages, the sign-in
# through Keycloak and authn (code + PKCE, as the portal does), and the tenant generated by the
# tenant policy given in TENANT_POLICY (demo's, verbatim) from the Secret authn writes.
# Keycloak is reached as the cluster names it, so the token's issuer is the one authn validates.
KCH=keycloak.idp.svc.cluster.local:8080
kcb() { curl -sS --connect-to "$KCH:127.0.0.1:18180" "$@"; }
J=e2ejourney; JMAIL=journey@e2e.example.invalid; REDIR=https://cmp.example.com/auth?kind=oidc
echo "tenant policy: $TENANT_POLICY sha256=$(shasum -a 256 "$TENANT_POLICY" | cut -c1-16)"
# The policy author's RBAC: Kyverno checks it for the kinds a generate rule creates.
kubectl create clusterrolebinding e2e-tenant-policy-author --clusterrole=cluster-admin \
  --user="$(kubectl auth whoami -o jsonpath='{.status.userInfo.username}')" >/dev/null 2>&1
for f in "${TENANT_POLICY_RBAC:-/nonexistent}"/*.json; do [ -f "$f" ] && jq 'del(.metadata.resourceVersion,.metadata.uid,.metadata.creationTimestamp,.metadata.managedFields)' "$f" | kubectl apply -f - >/dev/null; done
kubectl apply -f "$TENANT_POLICY" >/dev/null 2>&1 && pass "the tenant policy is applied" || fail "the tenant policy"
# Ready is the policy's own status: the Ready condition (ClusterPolicy) or conditionStatus.ready
# (GeneratingPolicy, policies.kyverno.io/v1), whichever kind the file holds. Kyverno marks a generate
# policy Ready only after its webhook is configured and its controllers' RBAC is granted, so a short
# fixed wait is fragile: on an earlier run a 60 s wait failed while the policy became Ready afterwards
# and the tenant was provisioned. Measured (GeneratingPolicy, Kyverno 1.19.2, kind): Ready 2 s after the
# apply (WebhookConfigured and RBACPermissionsGranted both stamped 2 s later). The bound is
# TENANT_POLICY_READY_TIMEOUT seconds, default 120, about 60x that, for a loaded runner; the pass line prints the
# time it took. On timeout the policy's status is printed and the check fails, it is not loosened.
policy_ready() { kubectl get -f "$TENANT_POLICY" -o json 2>/dev/null | jq -e '.status | ((.conditions // []) | map(select(.type == "Ready" and .status == "True")) | length > 0) or (.conditionStatus.ready == true)' >/dev/null; }
POLICY_T0=$(date +%s); POLICY_TMO=${TENANT_POLICY_READY_TIMEOUT:-120}
while ! policy_ready; do
  [ $(( $(date +%s) - POLICY_T0 )) -ge "$POLICY_TMO" ] && break
  sleep 2
done
if policy_ready; then
  pass "the tenant policy is Ready (after $(( $(date +%s) - POLICY_T0 )) s of at most $POLICY_TMO s)"
else
  fail "the tenant policy is not Ready after $POLICY_TMO s; its status:"
  kubectl get -f "$TENANT_POLICY" -o json 2>&1 | jq -c '{kind, name: .metadata.name, status: .status}' 2>&1 | sed 's/^/      /'
fi
# The portal's and the IDE's clients, from the realm chart's own KeycloakClients (both public,
# PKCE S256, groups mapper; the IDE's adds the MCP audience). Selected by clientId: both are public.
PORTAL_CLIENT_ID=${PORTAL_CLIENT_ID:-krateo-portal}; IDE_CLIENT_ID=${IDE_CLIENT_ID:-krateo-ide}
MCP_AUD=${MCP_AUD:-https://cmp.example.com/mcp}
realm_client() { # realm_client <clientId>: that KeycloakClient's spec, as Keycloak's representation
  jq -s --arg c "$1" '[.[] | select(.kind=="KeycloakClient" and .spec.clientId == $c)] | if length == 1 then .[0].spec | del(.configurationRef, .realm) else error("want exactly one KeycloakClient \($c) in the realm chart, got \(length)") end' \
    <(python3 -I -c 'import sys,yaml,json; [print(json.dumps(d)) for d in yaml.safe_load_all(open(sys.argv[1])) if d]' "$REALM_RENDERED")
}
realm_client "$PORTAL_CLIENT_ID" > "$W/client.json"
expect "$(jq -r '[.publicClient, .standardFlowEnabled] | @tsv' "$W/client.json")" "$(printf 'true\ttrue')" "the realm chart's portal client is public with the code flow"
A -X POST "$KC/admin/realms/krateo/clients" -d @"$W/client.json" -o /dev/null && pass "the realm chart's portal client is created" || fail "portal client"
REDIR=$(jq -r '.redirectUris[0]' "$W/client.json")
kubectl apply -f - >/dev/null <<EOF
apiVersion: oidc.authn.krateo.io/v1alpha1
kind: OIDCConfig
metadata: {name: keycloak, namespace: krateo-system}
spec:
  discoveryURL: http://$KCH/realms/krateo/.well-known/openid-configuration
  issuer: http://$KCH/realms/krateo
  redirectURI: "$REDIR"
  clientID: $(jq -r .clientId "$W/client.json")
  allowedGroups: [tenants, admins]
EOF
[ $? -eq 0 ] && pass "authn's OIDCConfig keycloak (public client, as on demo)" || fail "OIDCConfig"

# 1-3: the form, the email, the username.
file "$JMAIL" "$J"
RJ=$(arname "$JMAIL")
waitFor 30 sh -c "kubectl -n $NS get accessrequest $RJ" && pass "the request is filed (Pending)" || fail "no request for the journey"
# 4: the admin approves; Keycloak user + the set-password email.
decide "$RJ" Approved >/dev/null
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RJ -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && pass "approved: Keycloak user created, set-password email queued" || fail "phase after approval: $(ar "$RJ" '{.status.phase}')"
journey_mail() { [ "$(kcmails "$JMAIL")" -ge 1 ]; }   # a function: waitFor runs it in this shell
waitFor 60 journey_mail && pass "the set-password email arrived" || fail "no set-password email"
MID=$(curl -sf "$MP/api/v1/search?query=to:%22$JMAIL%22&limit=50" | jq -r --arg c "$CONFIRM_SUBJECT" '[.messages[] | select((.Subject | test($c) | not))][0].ID')
LINK=$(curl -sf "$MP/api/v1/message/$MID" | jq -r '.HTML // .Text' | grep -oE "http://$KCH/realms/krateo/login-actions/action-token\?[^\"<> ]+" | head -1 | sed 's/&amp;/\&/g')
[ -n "$LINK" ] && pass "the email carries Keycloak's action link" || fail "no action link in the email"
# 5: the user opens the link and sets a password (Keycloak's own pages, followed like a browser).
JPW="$(openssl rand -hex 12)Aa1!"   # a fresh test password, only in this shell
JAR=$W/jar-actions; HD=$W/ah.txt; BD=$W/ab.html; DONE=""
kcb -b "$JAR" -c "$JAR" -D "$HD" -o "$BD" "$LINK"
for _ in $(seq 1 8); do
  loc=$(sed -nE 's/^[Ll]ocation: (.*)$/\1/p' "$HD" | tr -d '\r')
  if [ -n "$loc" ]; then case "$loc" in http://$KCH*) kcb -b "$JAR" -c "$JAR" -D "$HD" -o "$BD" "$loc"; continue;; *) DONE=redirect; break;; esac; fi
  act=$(grep -oE '<form[^>]*action="[^"]*"' "$BD" | head -1 | sed -E 's/.*action="([^"]*)".*/\1/; s/&amp;/\&/g')
  if grep -q 'name="password-new"' "$BD"; then
    printf 'password-new=%s&password-confirm=%s' "$JPW" "$JPW" | kcb -b "$JAR" -c "$JAR" -D "$HD" -o "$BD" --data-binary @- "$act"; continue
  fi
  prc=$(grep -oE 'href="[^"]*login-actions[^"]*"' "$BD" | head -1 | sed -E 's/href="([^"]*)"/\1/; s/&amp;/\&/g')
  if [ -n "$prc" ]; then kcb -b "$JAR" -c "$JAR" -D "$HD" -o "$BD" "$prc"; continue; fi
  grep -qiE 'account has been updated|email address has been verified|kc-info-message' "$BD" && { DONE=info; break; }
  break
done
[ -n "$DONE" ] && pass "the user verified the email and set a password through the link" || fail "the action pages: $(grep -oE '<title>[^<]*' "$BD" | head -1)"
J_ID=$(kcuser "$J")
expect "$(A "$KC/admin/realms/krateo/users/$J_ID" | jq -r '[.emailVerified, (.requiredActions|length)] | @tsv')" "$(printf 'true\t0')" "Keycloak: email verified, no pending action"
# 6: the sign-in, as the portal does it: authn's authorize URL + a PKCE challenge, Keycloak's
# login form, then the code and the verifier to authn.
# A fresh port-forward to authn's public port: the one opened at 5a died with the pod that
# steps 11-12 restarted (a port-forward is bound to one pod).
pf krateo-system svc/authn 18192 8082
waitFor 30 curl -sf -o /dev/null http://localhost:18192/strategies || fail "authn public port-forward"
AURL=$(curl -sf http://localhost:18192/strategies | jq -r '.[] | select(.kind=="oidc" and .name=="keycloak") | .extensions.authCodeURL')
[ -n "$AURL" ] && pass "authn advertises the keycloak sign-in" || fail "no oidc strategy keycloak on authn"
# The portal's sign-in for <user> with the password in $2: authn's authorize URL + a fresh PKCE
# challenge, Keycloak's login form followed like a browser, then the code. Sets CODE and VER.
# kc_code <user> <password> <authorize URL> <redirect prefix> <cookie jar>: Keycloak's login form,
# followed like a browser until Keycloak redirects to <redirect prefix>. Sets CODE ("" on failure).
kc_code() {
  local u=$1 pw=$2 url=$3 back=$4 jar=$5 loc act
  CODE=""
  kcb -b "$jar" -c "$jar" -D "$HD" -o "$BD" "$url"
  for _ in $(seq 1 8); do
    loc=$(sed -nE 's/^[Ll]ocation: (.*)$/\1/p' "$HD" | tr -d '\r')
    if [ -n "$loc" ]; then
      case "$loc" in "$back"*) CODE=$(sed -nE 's/.*[?&]code=([^&]*).*/\1/p' <<<"$loc"); break;; esac
      kcb -b "$jar" -c "$jar" -D "$HD" -o "$BD" "$loc"; continue
    fi
    act=$(grep -oE '<form[^>]*action="[^"]*"' "$BD" | head -1 | sed -E 's/.*action="([^"]*)".*/\1/; s/&amp;/\&/g')
    grep -q 'name="password"' "$BD" || break
    printf 'username=%s&password=%s&credentialId=' "$u" "$pw" | kcb -b "$jar" -c "$jar" -D "$HD" -o "$BD" --data-binary @- "$act"
  done
}
pkce_pair() { # sets VER and CH: a fresh PKCE verifier and its S256 challenge
  VER=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64)
  CH=$(printf %s "$VER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
}
oidc_code() {
  local url=$AURL
  pkce_pair
  case "$url" in *code_challenge=*) ;; *) url="$url&code_challenge=$CH&code_challenge_method=S256";; esac
  kc_code "$1" "$2" "$url" https://cmp.example.com/ "$W/jar-login-$1"
}

if [ -n "${BRIDGE_RENDERED:-}" ]; then
# The IDE's sign-in, as Claude Code or Cursor does it: Keycloak's krateo-ide client, code + PKCE,
# a loopback redirect (no listener is needed: the code is read from Keycloak's redirect), then the
# code for an access token at Keycloak's token endpoint. An MCP bridge, mapped in authn as an agent
# allowed to exchange this realm's access tokens for MCP_AUD, then calls /delegate with its own
# projected ServiceAccount token. Tokens live in shell variables and 0600 files only, never in argv.
# The bridge and its mapping are agentiko-mcp-server's own (BRIDGE_RENDERED): what is asked for and
# expected (its name, principal, the one audience it may ask for) is read from that mapping.
IDE_REDIR=http://127.0.0.1:53682/callback
python3 -I - "$BRIDGE_RENDERED" "$W/bridge-mapping.json" "$W/bridge-sa.json" <<'BPY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
m = [d for d in docs if d["apiVersion"].startswith("serviceaccount.authn.krateo.io/") and d["kind"] == "ServiceAccount"]
assert len(m) == 1, "BRIDGE_RENDERED must render exactly one authn ServiceAccount mapping (auth.mode=exchange)"
ref = m[0]["spec"]["serviceAccountRef"]
sa = [d for d in docs if d["apiVersion"] == "v1" and d["kind"] == "ServiceAccount" and d["metadata"]["name"] == ref["name"]]
assert len(sa) == 1, "BRIDGE_RENDERED must render the ServiceAccount its mapping names"
json.dump(m[0], open(sys.argv[2], "w")); json.dump(sa[0], open(sys.argv[3], "w"))
BPY
[ $? -eq 0 ] && pass "agentiko-mcp-server's chart renders its authn mapping and ServiceAccount" || fail "BRIDGE_RENDERED"
BRIDGE=$(jq -r .metadata.name "$W/bridge-mapping.json")
BRIDGE_PRINCIPAL=$(jq -r '.spec.principal // "service"' "$W/bridge-mapping.json")
# The bridge's mapping has no default audience (audienceRequired): every /delegate names the downstream it
# calls. The e2e models "the bridge calling Agentiko", which is the A2A path through the agent gateway.
# Per the agentiko-mcp-server owner, the mapping lists three audiences (auth.delegate.*): the agent gateway
# (A2A, the normal one), snowplow and krateo-sse-proxy; never Agentiko's own name.
ISSUED_AUD=krateo-agent-gateway.krateo-system
AGENTIKO_AUD=agentiko
expect "$(jq -r --arg a "$ISSUED_AUD" --arg g "$AGENTIKO_AUD" '.spec.delegation | [.audienceRequired, .maxDepth, (.audiences | index($a) != null), (.audiences | index($g) == null), (.audiences | length)] | @tsv' "$W/bridge-mapping.json")" \
  "$(printf 'true\t1\ttrue\ttrue\t3')" "precondition: the bridge's mapping requires an audience, maxDepth 1, lists $ISSUED_AUD (and two more) and not $AGENTIKO_AUD"
expect "$(jq -r --arg a "$MCP_AUD" '[.spec.delegation.allowed, (.spec.delegation.subjectTokens == [{"oidcConfig": "keycloak", "audiences": [$a]}]), (.spec.serviceAccountRef.namespace == .metadata.namespace)] | @tsv' "$W/bridge-mapping.json")" \
  "$(printf 'true\ttrue\ttrue')" "the bridge's mapping exchanges only the keycloak OIDCConfig's tokens for $MCP_AUD, its ServiceAccount in authn's namespace"
ide_token() { # ide_token <user> <password> <jar tag>: sets IDE_AT ("" on failure)
  local ver
  IDE_AT=""
  pkce_pair; ver=$VER
  kc_code "$1" "$2" "http://$KCH/realms/krateo/protocol/openid-connect/auth?client_id=$IDE_CLIENT_ID&response_type=code&scope=openid&state=e2e&redirect_uri=$(jq -rn --arg u "$IDE_REDIR" '$u|@uri')&code_challenge=$CH&code_challenge_method=S256" \
    "$IDE_REDIR" "$W/jar-ide-$1-$3"
  [ -n "$CODE" ] || return 1
  ( umask 077; printf 'grant_type=authorization_code&client_id=%s&code=%s&redirect_uri=%s&code_verifier=%s' \
      "$IDE_CLIENT_ID" "$CODE" "$(jq -rn --arg u "$IDE_REDIR" '$u|@uri')" "$ver" > "$W/ide-form" )
  IDE_AT=$(kcb --data-binary @"$W/ide-form" -H 'Content-Type: application/x-www-form-urlencoded' \
    "http://$KCH/realms/krateo/protocol/openid-connect/token" | jq -r '.access_token // empty')
  rm -f "$W/ide-form"
  [ -n "$IDE_AT" ]
}
jwt_claims() { python3 -I -c 'import sys,json,base64; p=sys.stdin.read().strip().split(".")[1]; print(json.dumps(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))))'; }
delegate() { # delegate <access token> [audience]: the bridge's exchange (as $DELEGATE_SA if set); sets DCODE, the body in $W/delegate.json; $DELEGATE_STT overrides the subject_token_type
  ( umask 077
    printf 'Authorization: Bearer %s\n' "$(kubectl -n krateo-system create token "${DELEGATE_SA:-$BRIDGE}" --audience authn --duration 10m)" > "$W/delegate-hdr"
    printf 'grant_type=%s&subject_token_type=%s&subject_token=%s' urn:ietf:params:oauth:grant-type:token-exchange \
      "${DELEGATE_STT:-urn:ietf:params:oauth:token-type:access_token}" "$1" > "$W/delegate-form"
    [ -n "${2:-}" ] && printf '&audience=%s' "$(jq -rn --arg u "$2" '$u|@uri')" >> "$W/delegate-form"
    [ -n "${DELEGATE_EXTRA:-}" ] && printf '%s' "$DELEGATE_EXTRA" >> "$W/delegate-form" )
  DCODE=$(curl -s -o "$W/delegate.json" -w '%{http_code}' -H @"$W/delegate-hdr" -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-binary @"$W/delegate-form" http://localhost:18192/delegate)
  rm -f "$W/delegate-hdr" "$W/delegate-form"
}
realm_client "$IDE_CLIENT_ID" > "$W/ide-client.json"
expect "$(jq -r --arg a "$MCP_AUD" '[.publicClient, ([.protocolMappers[]? | select(.protocolMapper=="oidc-audience-mapper") | .config["included.custom.audience"]] == [$a])] | @tsv' "$W/ide-client.json")" \
  "$(printf 'true\ttrue')" "the realm chart's IDE client is public and carries exactly the MCP audience $MCP_AUD"
A -X POST "$KC/admin/realms/krateo/clients" -d @"$W/ide-client.json" -o /dev/null && pass "the realm chart's IDE client is created" || fail "IDE client"
kubectl apply -f "$W/bridge-sa.json" >/dev/null && pass "the bridge's ServiceAccount $BRIDGE (from its chart)" || fail "ServiceAccount $BRIDGE"
kubectl apply -f "$W/bridge-mapping.json" >/dev/null && pass "authn maps $BRIDGE (from its chart): principal $BRIDGE_PRINCIPAL, may ask for $ISSUED_AUD" || fail "authn mapping $BRIDGE"
# Before the first portal sign-in: the person is real and in tenants, the token is valid, and yet
# no credential says the name is theirs, so authn refuses the exchange (the claim-first rule).
ide_token "$J" "$JPW" pre && pass "the IDE gets a Keycloak access token for $J (krateo-ide, code + PKCE)" || fail "no IDE access token for $J: $(grep -oE '(kc-feedback-text|input-error)[^>]*>[^<]+' "$BD" | head -1)"
expect "$(printf %s "$IDE_AT" | jwt_claims | jq -r --arg a "$MCP_AUD" '[((.aud | if type == "array" then . else [.] end) | index($a) != null), .typ] | @tsv')" \
  "$(printf 'true\tBearer')" "the IDE's token is a Keycloak access token for $MCP_AUD"
delegate "$IDE_AT" "$ISSUED_AUD"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "403/SubjectNotSignedIn" "/delegate refuses $J before the first portal sign-in: 403 SubjectNotSignedIn"
expect "$(kubectl -n krateo-system get secret "$J-clientconfig" -o name 2>/dev/null)" "" "the refused exchange wrote no credential for $J"
else
  echo "SKIPPED  the IDE sign-in before the first portal sign-in (the bridge mapping, the IDE client, the SubjectNotSignedIn refusal): BRIDGE_RENDERED is unset (the MCP bridge chart, agentiko-mcp-server, is in a private repository, so a public CI run cannot render it)"
fi

oidc_code "$J" "$JPW"
[ -n "$CODE" ] && pass "Keycloak signed the user in and returned a code" || fail "no code from Keycloak: $(grep -oE '(kc-feedback-text|input-error)[^>]*>[^<]+' "$BD" | head -1)"
LST=$(curl -s -o "$W/login.json" -w '%{http_code}' -H "X-Auth-Code: $CODE" -H "X-Code-Verifier: $VER" "http://localhost:18192/oidc/login?name=keycloak")
expect "$LST" 200 "authn accepts the sign-in (code + PKCE verifier)"
# 7: authn's credential, then the tenant.
waitFor 30 sh -c "kubectl -n krateo-system get secret $J-clientconfig -o json | jq -e '.data | has(\"client-certificate-data\")'" \
  && pass "authn wrote the user's credential ($J-clientconfig, with a client certificate)" || fail "no credential Secret for $J"
expect "$(kubectl -n krateo-system get secret "$J-clientconfig" -o json | jq -r '.metadata.annotations | [.["authn.krateo.io/strategy"], .["authn.krateo.io/groups"]] | @tsv')" "$(printf 'oidc\ttenants')" "the credential says oidc, group tenants"
waitFor 60 sh -c "[ \"\$(kubectl get ns tenant-$J -o jsonpath='{.status.phase}')\" = Active ]" \
  && pass "the tenant namespace tenant-$J is provisioned by the tenant policy" || fail "no tenant namespace tenant-$J"
waitFor 60 sh -c "kubectl -n tenant-$J get rolebinding tenant-composition-rolebinding -o json | jq -e --arg u $J '.subjects[0].name==\$u'" \
  && pass "the tenant's RoleBinding grants user $J" || fail "no RoleBinding for $J in tenant-$J"
# Kyverno generates each rule's object on its own: wait for all three, not one instant count.
tenant_objects() { [ "$(kubectl -n "tenant-$J" get role/tenant-composition-role limitrange/tenant-default-requests resourcequota/tenant-quota --no-headers 2>/dev/null | wc -l | tr -d ' ')" = 3 ]; }
waitFor 30 tenant_objects && pass "the tenant's Role, LimitRange and ResourceQuota exist (the policy's names)" \
  || fail "the tenant's objects: $(kubectl -n "tenant-$J" get role,limitrange,resourcequota --no-headers 2>&1 | awk '{print $1}' | tr '\n' ' ')"
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $RJ -o jsonpath='{.status.phase}')\" = Onboarded ]" \
  && pass "the request is Onboarded: authn says the name's claim is THIS user's (issuer + Keycloak id)" || fail "phase after the sign-in: $(ar "$RJ" '{.status.phase}')"

if [ -n "${BRIDGE_RENDERED:-}" ]; then
step "15c. the IDE sign-in after the first portal sign-in: /delegate exchanges the IDE's token for the person"
ide_token "$J" "$JPW" post && pass "the IDE gets a fresh Keycloak access token for $J" || fail "no IDE access token for $J after the portal sign-in"
delegate "$IDE_AT" "$ISSUED_AUD"
expect "$DCODE" 200 "/delegate exchanges the IDE's token for $J"
DCLAIMS=$(jq -r '.access_token // empty' "$W/delegate.json" | jwt_claims 2>/dev/null)
expect "$(jq -r --arg u "$J" --arg i "$J_ID" '[(.sub == $u or .sub == $i), .username, ((.groups // []) | index("tenants") != null), .act.sub, .act.principal, (.aud | if type == "array" then join(",") else . end)] | @tsv' <<<"$DCLAIMS")" \
  "$(printf 'true\t%s\ttrue\t%s\t%s\t%s' "$J" "$BRIDGE" "$BRIDGE_PRINCIPAL" "$ISSUED_AUD")" "the token is for $J (sub, group tenants), acted by $BRIDGE as a $BRIDGE_PRINCIPAL, for $ISSUED_AUD"
expect "$(jq -r '[.token_type, (.expires_in > 0 and .expires_in <= 900)] | @tsv' "$W/delegate.json")" "$(printf 'Bearer\ttrue')" "a Bearer token living at most 15 minutes"
( umask 077; jq -r '.access_token // empty' "$W/delegate.json" > "$W/delegated-token" )
# Negative control: the same valid token and person, asking for the MCP audience (the subject
# token's, not one the mapping allows to be issued).
delegate "$IDE_AT" "$MCP_AUD"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "400/InvalidTarget" "control: asking for $MCP_AUD (outside the mapping's audiences) is refused (400 InvalidTarget)"
expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "an audience the mapping does not name: no token issued"
# The bridge must never hold a token addressed to Agentiko: its mapping does not name it.
delegate "$IDE_AT" "$AGENTIKO_AUD"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "400/InvalidTarget" "the bridge cannot obtain a token addressed to $AGENTIKO_AUD (400 InvalidTarget)"
expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "audience $AGENTIKO_AUD: no token issued"
# Refusal arm (authn asked): a subject token minted for ANOTHER audience. The same person, signed in,
# through the portal client (krateo-portal: no MCP audience mapper), exchanged at Keycloak's token
# endpoint like the portal's backend would. Precondition asserted, so the 401 is about the audience:
# the token is a valid Keycloak access token for $J that does NOT carry $MCP_AUD.
oidc_code "$J" "$JPW"
PREDIR=$(sed -nE 's/.*[?&]redirect_uri=([^&]*).*/\1/p' <<<"$AURL")
( umask 077; printf 'grant_type=authorization_code&client_id=%s&code=%s&redirect_uri=%s&code_verifier=%s' \
    "$PORTAL_CLIENT_ID" "$CODE" "$PREDIR" "$VER" > "$W/portal-form" )
PORTAL_AT=$(kcb --data-binary @"$W/portal-form" -H 'Content-Type: application/x-www-form-urlencoded' \
  "http://$KCH/realms/krateo/protocol/openid-connect/token" | jq -r '.access_token // empty')
rm -f "$W/portal-form"; unset JPW
expect "$(printf %s "$PORTAL_AT" | jwt_claims | jq -r --arg a "$MCP_AUD" --arg u "$J" '[.preferred_username == $u, ((.aud // [] | if type == "array" then . else [.] end) | index($a) == null), .azp] | @tsv')" \
  "$(printf 'true\ttrue\t%s' "$PORTAL_CLIENT_ID")" "precondition: a valid portal access token for $J that does not carry $MCP_AUD"
delegate "$PORTAL_AT" "$ISSUED_AUD"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "401/SubjectTokenInvalid" "/delegate refuses a subject token minted for another audience: 401 SubjectTokenInvalid"
expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "the refused exchange issued no token"
unset PORTAL_AT
# Refusal arm (authn asked): GroupNotAllowed on /delegate comes from the OIDCConfig the mapping's
# subjectTokens[].oidcConfig names (spec.allowedGroups), not from the mapping. So: a test-only
# OIDCConfig identical to `keycloak` except allowedGroups [admins] ($J is in tenants only),
# and a test-only ServiceAccount + mapping identical to the bridge's except the name and that one
# subjectTokens entry. The bridge's render and the real `keycloak` OIDCConfig are not touched, and
# no portal sign-in is routed through the test OIDCConfig (its allowedGroups would gate that too).
GC=e2e-delegate-groupcheck
kubectl -n krateo-system get oidcconfigs.oidc.authn.krateo.io keycloak -o json \
  | jq --arg n "$GC" '{apiVersion, kind, metadata: {name: $n, namespace: .metadata.namespace}, spec: (.spec | .allowedGroups = ["admins"])}' \
  | kubectl apply -f - >/dev/null && pass "a test-only OIDCConfig $GC: keycloak's, admitting only admins" || fail "OIDCConfig $GC"
jq --arg n "$GC" '.metadata = {name: $n, namespace: .metadata.namespace}' "$W/bridge-sa.json" | kubectl apply -f - >/dev/null \
  && pass "a test-only ServiceAccount $GC" || fail "ServiceAccount $GC"
jq --arg n "$GC" '.metadata = {name: $n, namespace: .metadata.namespace} | .spec.serviceAccountRef.name = $n
    | .spec.delegation.subjectTokens = [.spec.delegation.subjectTokens[0] | .oidcConfig = $n]' "$W/bridge-mapping.json" > "$W/gc-mapping.json"
expect "$(jq -S 'del(.metadata, .spec.serviceAccountRef.name, .spec.delegation.subjectTokens[0].oidcConfig)' "$W/gc-mapping.json")" \
  "$(jq -S 'del(.metadata, .spec.serviceAccountRef.name, .spec.delegation.subjectTokens[0].oidcConfig)' "$W/bridge-mapping.json")" \
  "the test mapping equals the bridge's apart from its name and the OIDCConfig it names"
kubectl apply -f "$W/gc-mapping.json" >/dev/null && pass "authn maps $GC (the bridge's mapping, naming OIDCConfig $GC)" || fail "authn mapping $GC"
# delegate_mapped <delegate args>: authn may need a moment to see a new mapping, and until it does it answers
# 403/NoMapping (the actor is not mapped yet). Retry ONLY while that is the answer (<= 30 s); any other answer,
# a token included, ends the loop and is what the caller asserts. DMAPWAIT counts the not-mapped answers
# seen; DSAWTOKEN is 1 if any attempt issued a token. DELEGATE_SA and DELEGATE_STT pass through.
delegate_mapped() {
  DMAPWAIT=0; DSAWTOKEN=0
  for _ in $(seq 1 10); do
    delegate "$@"
    [ -n "$(jq -r '.access_token // empty' "$W/delegate.json")" ] && DSAWTOKEN=1
    [ "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" = "403/NoMapping" ] || break
    DMAPWAIT=$((DMAPWAIT+1)); sleep 3
  done
}
# The not-mapped answer, observed: a ServiceAccount with a valid token and no authn mapping.
UM=e2e-delegate-unmapped
kubectl -n krateo-system create serviceaccount "$UM" >/dev/null 2>&1
DELEGATE_SA=$UM delegate "$IDE_AT" "$ISSUED_AUD"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "403/NoMapping" "an actor with no authn mapping is refused 403 NoMapping (the only answer the retries below wait through)"
kubectl -n krateo-system delete serviceaccount "$UM" --ignore-not-found >/dev/null
# The step-15c IDE token is reused (still valid: minutes old).
DELEGATE_SA=$GC delegate_mapped "$IDE_AT" "$ISSUED_AUD"
echo "      not-mapped answers seen before $GC was visible: $DMAPWAIT"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "403/GroupNotAllowed" "/delegate through a mapping whose OIDCConfig admits only admins refuses $J (tenants): 403 GroupNotAllowed"
expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "the refused exchange issued no token"
# Control on the same run: the real bridge, same token and person, is still admitted.
delegate "$IDE_AT" "$ISSUED_AUD"
expect "$DCODE" 200 "control: the bridge's own mapping still exchanges the same token (the refusal was the OIDCConfig's groups)"
# Two audiences in one request: authn never issues a multi-audience token -> 400 InvalidRequestBody.
DELEGATE_EXTRA="&audience=$(jq -rn --arg u "$MCP_AUD" '$u|@uri')" delegate "$IDE_AT" "$ISSUED_AUD"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "400/InvalidRequestBody" "two audiences in one request are refused (400 InvalidRequestBody)"
expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "two audiences: no token issued"
# testmap <name> <jq filter on the mapping's spec>: a test-only ServiceAccount + mapping equal to the
# bridge's apart from the name and what the filter changes. Removed at the end of the step.
testmap() {
  jq --arg n "$1" '.metadata = {name: $n, namespace: .metadata.namespace}' "$W/bridge-sa.json" | kubectl apply -f - >/dev/null
  jq --arg n "$1" ".metadata = {name: \$n, namespace: .metadata.namespace} | .spec.serviceAccountRef.name = \$n | .spec |= ($2)" "$W/bridge-mapping.json" | kubectl apply -f - >/dev/null
}
refuse_as() { # refuse_as <sa> <expected code/cause> <label>: wait only through 403/NoMapping, then assert the answer
  DELEGATE_SA=$1 delegate_mapped "$IDE_AT" "$ISSUED_AUD"
  expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "$2" "$3"
  expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "$3: no token issued"
}
# The subject token's issuer is not one the mapping lists: a test-only OIDCConfig for Keycloak's OWN
# master realm (a real, different issuer), named by an otherwise-identical mapping -> 403 DelegationNotAllowed.
OI=e2e-delegate-otherissuer
kubectl -n krateo-system get oidcconfigs.oidc.authn.krateo.io keycloak -o json \
  | jq --arg n "$OI" '{apiVersion, kind, metadata: {name: $n, namespace: .metadata.namespace}, spec: (.spec | .issuer |= sub("/realms/krateo$"; "/realms/master") | .discoveryURL |= sub("/realms/krateo/"; "/realms/master/"))}' \
  | kubectl apply -f - >/dev/null && pass "a test-only OIDCConfig $OI for Keycloak's master realm (another issuer)" || fail "OIDCConfig $OI"
testmap "$OI" '.delegation.subjectTokens = [.delegation.subjectTokens[0] | .oidcConfig = "'"$OI"'"]'
refuse_as "$OI" "403/DelegationNotAllowed" "a mapping that lists only another issuer refuses the krateo realm's token (403 DelegationNotAllowed)"
# An empty subjectTokens list: the mapping accepts no subject token at all -> 403 DelegationNotAllowed.
NS0=e2e-delegate-nosubject
testmap "$NS0" '.delegation.subjectTokens = []'
refuse_as "$NS0" "403/DelegationNotAllowed" "a mapping with an empty subjectTokens list refuses every subject token (403 DelegationNotAllowed)"
# Chaining: the token /delegate itself issued (it carries act) offered back as the subject. Whatever the
# cause, it must be refused with no token: the bridge's maxDepth is 1. The cause is recorded, not assumed.
# NOT pinned yet: this block runs only with BRIDGE_RENDERED (see the head of this file), so the usual runs do not print the
# cause that comes back; pin it here (per arm if it differs) from the first run that prints it, never from a guess.
DTOK=$(cat "$W/delegated-token"); rm -f "$W/delegated-token"
expect "$(printf %s "$DTOK" | jwt_claims | jq -r '.act.sub')" "$BRIDGE" "precondition: the re-offered token is the delegated one (act.sub $BRIDGE)"
delegate "$DTOK" "$ISSUED_AUD"
CHAIN="$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")"
case "$CHAIN" in 200/*) fail "a delegated token re-offered as the subject was EXCHANGED ($CHAIN)";; *) pass "a delegated token re-offered as the subject is refused ($CHAIN)";; esac
expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "re-offered delegated token: no token issued"
# That refusal is the identity-provider path: subject_token_type access_token matches the issuer against
# subjectTokens. As a JWT the same token is verified against authn's OWN keys. Per the authn owner
# (authn >= 0.57.0, delegate.go), the handler's order is: the actor is authenticated; its mapping has
# delegation.allowed and maxDepth; the requested audience is one of the actor's spec.delegation.audiences;
# the subject token is verified (a jwt subject must carry an aud listed in the ACTOR's
# spec.delegation.subjectAudiences; no aud is always accepted; subjectAudiences omitted = only aud-less
# tokens; a mismatch is 403 SubjectAudienceNotAllowed); then the depth is checked (403 DelegationTooDeep).
JWT_STT=urn:ietf:params:oauth:token-type:jwt
# (a) The bridge re-offers its own delegated token: that token is addressed to $ISSUED_AUD and the bridge's
# mapping lists no subjectAudiences, so it is not a recipient: refused at the subject, before the depth.
expect "$(printf %s "$DTOK" | jwt_claims | jq -r '[(.aud | if type == "array" then join(",") else . end), (.act.sub)] | @tsv')" \
  "$(printf '%s\t%s' "$ISSUED_AUD" "$BRIDGE")" "precondition: the re-offered token is addressed to $ISSUED_AUD, acted by $BRIDGE"
expect "$(jq -r '.spec.delegation.subjectAudiences // [] | length' "$W/bridge-mapping.json")" 0 "precondition: the bridge's mapping (its chart) sets no subjectAudiences"
DELEGATE_STT=$JWT_STT delegate "$DTOK" "$ISSUED_AUD"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "403/SubjectAudienceNotAllowed" "the bridge cannot chain: its own delegated token as a JWT subject is refused, it is not a recipient (403 SubjectAudienceNotAllowed)"
expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "chained exchange by a non-recipient: no token issued"
# (b) Positive depth 2: a test-only mapping equal to the bridge's but maxDepth 2 and subjectAudiences
# [$ISSUED_AUD] (the gateway is the recipient) exchanges the same token; it nests the actors (act.act).
D2=e2e-delegate-depth2
testmap "$D2" '.delegation.maxDepth = 2 | .delegation.subjectAudiences = ["'"$ISSUED_AUD"'"]'
DELEGATE_SA=$D2 DELEGATE_STT=$JWT_STT delegate_mapped "$DTOK" "$ISSUED_AUD"
echo "      not-mapped answers seen before $D2 was visible: $DMAPWAIT"
expect "$DCODE" 200 "control: a recipient mapping allowing depth 2 exchanges the bridge's delegated token"
D2CLAIMS=$(jq -r '.access_token // empty' "$W/delegate.json" | jwt_claims 2>/dev/null)
expect "$(jq -r '[.act.sub, .act.act.sub] | @tsv' <<<"$D2CLAIMS")" \
  "$(printf '%s\t%s' "$D2" "$BRIDGE")" "the depth-2 token nests the actors: act.sub $D2, act.act.sub $BRIDGE"
# The issued aud is one of the depth-2 mapping's own audiences, and never the bridge.
kubectl -n krateo-system get serviceaccounts.serviceaccount.authn.krateo.io "$D2" -o json > "$W/d2-applied.json"
expect "$(jq -r --slurpfile m "$W/d2-applied.json" '[(.aud | if type == "array" then . else [.] end) as $a | ($a | length), ($a | all(. as $x | $m[0].spec.delegation.audiences | index($x) != null)), ($a | index("'"$BRIDGE"'") == null)] | @tsv' <<<"$D2CLAIMS")" \
  "$(printf '1\ttrue\ttrue')" "the depth-2 token's aud is one of $D2's own audiences and does not name $BRIDGE"
# (c) Depth is still enforced: the same recipient mapping with maxDepth 1 refuses the same token.
D1=e2e-delegate-depth1
testmap "$D1" '.delegation.maxDepth = 1 | .delegation.subjectAudiences = ["'"$ISSUED_AUD"'"]'
DELEGATE_SA=$D1 DELEGATE_STT=$JWT_STT delegate_mapped "$DTOK" "$ISSUED_AUD"
echo "      not-mapped answers seen before $D1 was visible: $DMAPWAIT"
[ "$DSAWTOKEN" = 0 ] && pass "no attempt against $D1 issued a token" || fail "an attempt against $D1 ISSUED a token (depth not enforced)"
expect "$DCODE/$(jq -r '.details.causes[0].reason // empty' "$W/delegate.json")" "403/DelegationTooDeep" "a recipient mapping with maxDepth 1 refuses the same token for depth (403 DelegationTooDeep)"
expect "$(jq -r '.access_token // empty' "$W/delegate.json")" "" "chained exchange beyond maxDepth: no token issued"
unset D2CLAIMS
unset DTOK
for n in "$D1" "$D2" "$OI" "$NS0"; do
  kubectl -n krateo-system delete serviceaccounts.serviceaccount.authn.krateo.io "$n" --ignore-not-found >/dev/null
  kubectl -n krateo-system delete serviceaccount "$n" --ignore-not-found >/dev/null
done
kubectl -n krateo-system delete oidcconfigs.oidc.authn.krateo.io "$OI" --ignore-not-found >/dev/null
kubectl -n krateo-system delete serviceaccounts.serviceaccount.authn.krateo.io "$GC" --ignore-not-found >/dev/null
kubectl -n krateo-system delete serviceaccount "$GC" --ignore-not-found >/dev/null
kubectl -n krateo-system delete oidcconfigs.oidc.authn.krateo.io "$GC" --ignore-not-found >/dev/null
rm -f "$W/delegate.json"; unset IDE_AT DCLAIMS
else
  echo "SKIPPED  step 15c (the IDE sign-in after the first portal sign-in): BRIDGE_RENDERED is unset (the MCP bridge chart, agentiko-mcp-server, is in a private repository, so a public CI run cannot render it)"
fi

step "15b. allowedGroups is enforced: a realm user in no admitted group is refused at sign-in"
# The OIDCConfig above admits [tenants, admins] (the path-mode install's decided shape). A realm group
# outside that list must not reach a credential, whatever else the user can do in Keycloak. The user
# is made by the admin API, NOT by the joiner: the subject here is authn's filter, and the joiner
# only ever puts users in `group` (tenants). The positive control is the same user admitted once
# moved into tenants, so the refusal is proven to be about the group and nothing else.
O=e2eoutsider; OPW="$(openssl rand -hex 12)Aa1!"
A -X POST "$KC/admin/realms/krateo/groups" -d '{"name":"e2e-outsider"}' -o /dev/null && pass "a realm group outside allowedGroups (e2e-outsider)" || fail "group e2e-outsider"
OG=$(A "$KC/admin/realms/krateo/groups?search=e2e-outsider&exact=true" | jq -r '.[] | select(.name=="e2e-outsider") | .id')
A -X POST "$KC/admin/realms/krateo/users" -d "{\"username\":\"$O\",\"enabled\":true,\"emailVerified\":true,\"email\":\"outsider@e2e.example.invalid\",\"firstName\":\"O\",\"lastName\":\"S\"}" -o /dev/null
O_ID=$(kcuser "$O")
( umask 077; jq -n --arg v "$OPW" '{type:"password",value:$v,temporary:false}' > "$W/opw.json" )
A -X PUT "$KC/admin/realms/krateo/users/$O_ID/reset-password" -d @"$W/opw.json" -o /dev/null; rm -f "$W/opw.json"
A -X PUT "$KC/admin/realms/krateo/users/$O_ID/groups/$OG" -o /dev/null
expect "$(A "$KC/admin/realms/krateo/users/$O_ID/groups" | jq -r '[.[].name] | join(",")')" "e2e-outsider" "$O is in e2e-outsider only"
oidc_code "$O" "$OPW"
[ -n "$CODE" ] && pass "Keycloak signs $O in (Keycloak itself has no group filter)" || fail "no code from Keycloak for $O"
LST=$(curl -s -o "$W/login-o.json" -w '%{http_code}' -H "X-Auth-Code: $CODE" -H "X-Code-Verifier: $VER" "http://localhost:18192/oidc/login?name=keycloak")
expect "$LST/$(jq -r '.details.causes[0].reason // empty' "$W/login-o.json")" "403/GroupNotAllowed" "authn refuses $O: 403 GroupNotAllowed"
expect "$(kubectl -n krateo-system get secret "$O-clientconfig" -o name 2>/dev/null)" "" "no credential for $O"
# Control: the same user, moved into tenants, is admitted.
TG=$(A "$KC/admin/realms/krateo/groups?search=tenants&exact=true" | jq -r '.[] | select(.name=="tenants") | .id')
A -X DELETE "$KC/admin/realms/krateo/users/$O_ID/groups/$OG" -o /dev/null
A -X PUT "$KC/admin/realms/krateo/users/$O_ID/groups/$TG" -o /dev/null
oidc_code "$O" "$OPW"
LST=$(curl -s -o "$W/login-o2.json" -w '%{http_code}' -H "X-Auth-Code: $CODE" -H "X-Code-Verifier: $VER" "http://localhost:18192/oidc/login?name=keycloak")
expect "$LST" 200 "control: $O in tenants is admitted (the refusal was the group, nothing else)"
unset OPW
else
  echo "SKIPPED  steps 15, 15b and 15c (the whole journey, allowedGroups, the IDE sign-in): TENANT_POLICY is unset, and they need the tenant onboarding policy"
fi

# Consent versions: off at the start of this run, on, refusals, the record, off again.
CONSENT_VALUES=(-f "$W/values.yaml")
. "$ROOT/hack/e2e-consent.sh"


[ -z "${CONSENT_FORM_HOLD:-}" ] || [ "${CONSENT_FORM_HOLD_AT:-}" = start ] || hold_for_form

# Last: it upgrades the release and rolls it back, which replaces the controller pod that the steps above read.
[ -n "${UPGRADE_FROM:-}" ] || . "$ROOT/hack/e2e-accessrequest-owner-unproven.sh"

echo
kubectl -n $NS get accessrequests -o wide
echo
echo "$PASSES passed, $FAILS failed"
echo "SUMMARY FAILS=$FAILS PASSES=$PASSES"
[ "$FAILS" -gt 0 ] && { diagnose; exit 1; }
echo "all AccessRequest e2e checks passed"
