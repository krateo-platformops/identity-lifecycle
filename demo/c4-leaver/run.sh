#!/usr/bin/env bash
# C4 (JML leaver) demo runbook driver. Every kubectl call honours KUBECONFIG / --context as usual; nothing here
# reads or prints a Secret value. The credentials exist only inside the cluster.
#
#   set -a; . ./demo.env; set +a        # the demo's Keycloak inputs (edit KC_INTERNAL_URL if pods reach it elsewhere)
#   ./run.sh apply | session | check-before | leave | check-after | params | cleanup
#
# Inputs (environment):
#   KC_INTERNAL_URL     Keycloak as the demo's pods reach it, no trailing slash. Required for session, check-before,
#                       leave, check-after.
#   IL_IDP_BASE_URL     UserLifecycle spec.identityProvider.baseURL: where the identity-lifecycle controller reaches
#                       Keycloak. Required for leave.
#   IL_IDP_REALM        spec.identityProvider.realm (default krateo; the demo's own CRs also name realm krateo)
#   IL_IDP_CLIENT_ID    spec.identityProvider.clientID (default identity-lifecycle)
#   IL_IDP_SECRET_NAME  spec.identityProvider.clientSecretRef.name (default identity-lifecycle-idp, namespace krateo-system)
#   IL_IDP_SECRET_KEY   ... .key (default clientSecret)
#   KC_ISSUER           the realm's issuer exactly as set (informational; printed by params, never rebuilt)
#   IDENTITY_RESOURCE   optional <group>/<version>/<resource> to list in the UserLifecycle (default none: the demo's
#                       RoleBinding-only shape, 3 Events / 3 audit records; with one, 4 / 4)
#   DECLARE_ENABLED     set to 1 ONLY for the CI conflict arm: declares `enabled: true` on the target's KeycloakUser
#                       (shows keycloak-config-kog reverting the deactivation). Never set it on demo.
#   IL_ROLE_PREFIX      name prefix of identity-lifecycle's Role(s) (default identity-lifecycle)
#   NS                  control-plane namespace (default krateo-system; the manifests name krateo-system)
set -euo pipefail
cd "$(dirname "$0")"

NS="${NS:-krateo-system}"
WAIT="${WAIT:-5m}"
K=(kubectl -n "$NS")
LABEL=app.kubernetes.io/part-of=c4-leaver-demo
RUN_CM=c4-leaver-run
# Named access uses the fully qualified Kind/name form: `kubectl <verb> keycloakuser <name>` was refused by the
# rehearsal cluster with "you must specify only one resource".
KU=keycloakuser.keycloak.ogen.krateo.io
KCL=keycloakclient.keycloak.ogen.krateo.io
KSARM=keycloakserviceaccountrolemapping.keycloak.ogen.krateo.io
UL=userlifecycle.identity.krateo.io/c4-leaver-target

need_kc() {
  : "${KC_INTERNAL_URL:?set KC_INTERNAL_URL to the in-cluster Keycloak URL}"
  KC_INTERNAL_URL="${KC_INTERNAL_URL%/}"
}
need_il() {
  : "${IL_IDP_BASE_URL:?set IL_IDP_BASE_URL to the identityProvider baseURL the controller uses}"
  IL_IDP_BASE_URL="${IL_IDP_BASE_URL%/}"
  IL_IDP_REALM="${IL_IDP_REALM:-krateo}"; IL_IDP_CLIENT_ID="${IL_IDP_CLIENT_ID:-identity-lifecycle}"
  IL_IDP_SECRET_NAME="${IL_IDP_SECRET_NAME:-identity-lifecycle-idp}"; IL_IDP_SECRET_KEY="${IL_IDP_SECRET_KEY:-clientSecret}"
}
expect_identity() { if [ -n "${IDENTITY_RESOURCE:-}" ]; then echo 1; else echo 0; fi; }
subst() {
  sed -e "s|KC_URL_PLACEHOLDER|${KC_INTERNAL_URL:-}|g" -e "s|IDP_BASE_URL_PLACEHOLDER|${IL_IDP_BASE_URL:-}|g" \
      -e "s|IDP_REALM_PLACEHOLDER|${IL_IDP_REALM:-}|g" -e "s|IDP_CLIENT_ID_PLACEHOLDER|${IL_IDP_CLIENT_ID:-}|g" \
      -e "s|IDP_SECRET_NAME_PLACEHOLDER|${IL_IDP_SECRET_NAME:-}|g" -e "s|IDP_SECRET_KEY_PLACEHOLDER|${IL_IDP_SECRET_KEY:-}|g" \
      -e "s|MODE_PLACEHOLDER|${MODE:-}|g" -e "s|EXPECT_IDENTITY_PLACEHOLDER|$(expect_identity)|g" "$1" \
  | awk -v res="${IDENTITY_RESOURCE:-}" -v en="${DECLARE_ENABLED:-}${CREATE_ENABLED:-}" '
      /ENABLED_PLACEHOLDER/ { if (en != "") print "  enabled: true"; next }
      /IDENTITY_RESOURCES_PLACEHOLDER/ {
        if (res != "") { split(res, p, "/"); print "  identityResources:"; print "    - group: " p[1]; print "      version: " p[2]; print "      resource: " p[3] }
        next }
      { print }'
}
# precheck: the controller can read the UserLifecycle's client Secret only if one of its Roles in $NS allows `get` on
# secrets with no resourceNames, or with this Secret's name. Reads the Roles' rules only, never the Secret.
precheck() {
  need_il
  local prefix="${IL_ROLE_PREFIX:-identity-lifecycle}" r ok=""
  for r in "$prefix-idp-secrets" "$prefix-idp-secret-refs"; do
    if "${K[@]}" get role "$r" -o json 2>/dev/null | jq -e --arg n "$IL_IDP_SECRET_NAME" '
        [.rules[]? | select((.resources // [] | index("secrets")) and (.verbs // [] | index("get"))
          and ((.resourceNames // []) | (length == 0 or index($n))))] | length > 0' >/dev/null; then
      echo "precheck ok: Role $NS/$r allows get on Secret $IL_IDP_SECRET_NAME"; ok=1; break
    fi
  done
  [ -n "$ok" ] || { echo "precheck FAILED: no Role $prefix-idp-secrets or $prefix-idp-secret-refs in $NS lets the controller get Secret $IL_IDP_SECRET_NAME; nothing was created" >&2; return 1; }
}
ready() { local kind=$1; shift; for n in "$@"; do "${K[@]}" wait --for=condition=Ready "$kind/$n" --timeout="$WAIT"; done; }
# run_job <job name> <manifest>: apply a Job (fresh), wait for it to finish, print its log, fail if it failed.
run_job() {
  local name=$1 rc=0
  "${K[@]}" delete job "$name" --ignore-not-found --wait=true
  subst "$2" | "${K[@]}" apply -f -
  local s f
  for _ in $(seq 1 90); do
    s=$("${K[@]}" get job "$name" -o jsonpath='{.status.succeeded}')
    f=$("${K[@]}" get job "$name" -o jsonpath='{.status.failed}')
    [ "${s:-0}" -ge 1 ] && break
    [ "${f:-0}" -ge 1 ] && { rc=1; break; }
    sleep 4
  done
  "${K[@]}" logs "job/$name" || true
  [ "$rc" = 0 ] && [ "${s:-0}" -ge 1 ] || { echo "job $name did not succeed" >&2; return 1; }
}

apply() {
  precheck
  echo "== test namespace"; kubectl apply -f 00-namespace.yaml
  echo "== scripts and RBAC"; "${K[@]}" apply -k .
  kubectl apply -f 10-test-namespace-rbac.yaml
  echo "== secrets, generated inside the cluster (names only are printed)"
  run_job c4-leaver-seed 20-seed-job.yaml
  echo "== test client and read-only reader client (with its view-users mapping), then the two users"
  "${K[@]}" apply -f 13-client.yaml -f 14-reader.yaml
  ready keycloakclient c4-leaver-test c4-leaver-reader
  "${K[@]}" apply -f 15-reader-roles.yaml
  ready keycloakserviceaccountrolemapping c4-leaver-reader-roles
  CREATE_ENABLED=1 subst 12-users.yaml | "${K[@]}" apply -f -
  ready keycloakuser c4-leaver-target c4-leaver-control
  echo "== release the users' enabled field to identity-lifecycle (re-apply without it)"
  subst 12-users.yaml | "${K[@]}" apply -f -
  ready keycloakuser c4-leaver-target c4-leaver-control
  echo "== RoleBindings"
  kubectl apply -f 11-rolebindings.yaml
  echo "== CRs"; "${K[@]}" get keycloakuser,keycloakclient,keycloakserviceaccountrolemapping -l "$LABEL"
}

session() { need_kc; run_job c4-leaver-session 21-session-job.yaml; }

check() { need_kc; MODE=$1 run_job "c4-leaver-check-$1" 40-check-job.yaml; }

leave() {
  need_kc; precheck
  # t0: just before the leaver step, UTC. Printed, and kept (with the inputs) in a ConfigMap for `params`.
  local t0; t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  "${K[@]}" create configmap "$RUN_CM" --from-literal=t0="$t0" \
    --from-literal=keycloak_base_url="$KC_INTERNAL_URL" --from-literal=identityProvider_baseURL="$IL_IDP_BASE_URL" \
    --from-literal=identityProvider_realm="$IL_IDP_REALM" --from-literal=identityProvider_clientID="$IL_IDP_CLIENT_ID" \
    --from-literal=identityProvider_clientSecretRef="$IL_IDP_SECRET_NAME/$IL_IDP_SECRET_KEY" \
    --from-literal=issuer="${KC_ISSUER:-<not set>}" --from-literal=identity_resource="${IDENTITY_RESOURCE:-<none>}" \
    --dry-run=client -o yaml | "${K[@]}" label --local -f - "$LABEL" -o yaml | "${K[@]}" apply -f -
  echo "t0=$t0"
  echo "== leaver step: UserLifecycle for c4-leaver-target"
  subst 30-userlifecycle.yaml | kubectl apply -f -
  echo "ul_uid=$(kubectl get $UL -o jsonpath='{.metadata.uid}')"
  for _ in $(seq 1 60); do
    [ "$(kubectl get $UL -o jsonpath='{.status.phase}')" = Deprovisioned ] && break
    sleep 5
  done
  kubectl get $UL
}

params() {
  echo "user=c4-leaver-target"
  echo "control=c4-leaver-control"
  echo "ul_uid=$(kubectl get $UL -o jsonpath='{.metadata.uid}')"
  local k
  for k in t0 keycloak_base_url issuer identityProvider_baseURL identityProvider_realm identityProvider_clientID identityProvider_clientSecretRef identity_resource; do
    echo "$k=$("${K[@]}" get configmap "$RUN_CM" -o jsonpath="{.data.$k}")"
  done
}

cleanup() {
  echo "== Jobs"
  "${K[@]}" delete job c4-leaver-seed c4-leaver-session c4-leaver-check-before c4-leaver-check-after --ignore-not-found --wait=true
  echo "== the UserLifecycle"
  kubectl delete $UL --ignore-not-found
  echo "== the KeycloakUser CRs (default deletion policy: the realm users go)"
  "${K[@]}" delete $KU/c4-leaver-target $KU/c4-leaver-control --ignore-not-found --wait=true --timeout="$WAIT"
  echo "== the reader's role mapping, then the reader client and the test client"
  "${K[@]}" delete $KSARM/c4-leaver-reader-roles --ignore-not-found --wait=true --timeout="$WAIT"
  "${K[@]}" delete $KCL/c4-leaver-reader $KCL/c4-leaver-test --ignore-not-found --wait=true --timeout="$WAIT"
  echo "== the test namespace (its RoleBindings and Role go with it)"
  kubectl delete namespace c4-leaver-test --ignore-not-found --wait=true
  echo "== Secrets, by name"
  "${K[@]}" delete secret c4-leaver-target-user c4-leaver-control-user c4-leaver-reader-client --ignore-not-found
  echo "== the static parts and the run ConfigMap"
  "${K[@]}" delete configmap "$RUN_CM" --ignore-not-found
  "${K[@]}" delete -k . --ignore-not-found
  echo "== verify: both KeycloakUser CRs gone (their finalizer deleted the realm users)"
  local rc=0 out
  for u in c4-leaver-target c4-leaver-control; do
    out=$("${K[@]}" get "$KU/$u" 2>&1 || true)
    case "$out" in
      *"not found"*) echo "gone     keycloakuser/$u" ;;
      *) echo "PRESENT? keycloakuser/$u: $out" >&2; rc=1 ;;
    esac
  done
  echo "== left in the cluster (should be empty):"
  "${K[@]}" get keycloakuser,keycloakclient,keycloakserviceaccountrolemapping,job,secret,configmap,serviceaccount,role,rolebinding -l "$LABEL" --ignore-not-found
  kubectl get userlifecycle,namespace,clusterrole,clusterrolebinding -l "$LABEL" --ignore-not-found
  return $rc
}

case "${1:-}" in
  apply) apply ;;
  session) session ;;
  check-before) check before ;;
  leave) leave ;;
  check-after) check after ;;
  params) params ;;
  precheck) precheck ;;
  cleanup) cleanup ;;
  *) echo "usage: $0 apply|session|check-before|leave|check-after|params|precheck|cleanup (inputs: see the header)" >&2; exit 2 ;;
esac
