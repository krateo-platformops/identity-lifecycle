#!/usr/bin/env bash
# C4 (JML leaver) demo runbook driver. Every kubectl call honours KUBECONFIG / --context as usual; nothing here
# reads or prints a Secret value. The credentials exist only inside the cluster.
#
#   KC_INTERNAL_URL=http://keycloak-service.keycloak-system.svc.cluster.local:8080 ./run.sh apply
#   KC_INTERNAL_URL=... ./run.sh session
#   KC_INTERNAL_URL=... ./run.sh check-before
#   KC_INTERNAL_URL=... [IL_IDP_BASE_URL=...] ./run.sh leave
#   KC_INTERNAL_URL=... ./run.sh check-after
#   ./run.sh params
#   ./run.sh cleanup
#
# KC_INTERNAL_URL  Keycloak as the demo's pods reach it (the Service URL, no trailing slash). Required for session,
#                  check-before, leave and check-after.
# IL_IDP_BASE_URL  Where the identity-lifecycle controller reaches Keycloak: demo's own identityProvider baseURL.
#                  Default: KC_INTERNAL_URL.
# NS               control-plane namespace (default krateo-system; the manifests name krateo-system, so another
#                  value needs them edited).
set -euo pipefail
cd "$(dirname "$0")"

NS="${NS:-krateo-system}"
WAIT="${WAIT:-5m}"
K=(kubectl -n "$NS")
LABEL=app.kubernetes.io/part-of=c4-leaver-demo
# Named access uses the fully qualified Kind/name form: `kubectl <verb> keycloakuser <name>` was refused by the
# rehearsal cluster with "you must specify only one resource".
KU=keycloakuser.keycloak.ogen.krateo.io
KCL=keycloakclient.keycloak.ogen.krateo.io
T0_CM=c4-leaver-run

need_url() {
  : "${KC_INTERNAL_URL:?set KC_INTERNAL_URL to the in-cluster Keycloak URL}"
  KC_INTERNAL_URL="${KC_INTERNAL_URL%/}"
  IL_IDP_BASE_URL="${IL_IDP_BASE_URL:-$KC_INTERNAL_URL}"; IL_IDP_BASE_URL="${IL_IDP_BASE_URL%/}"
}
subst() { sed -e "s|KC_URL_PLACEHOLDER|${KC_INTERNAL_URL:-}|g" -e "s|IDP_BASE_URL_PLACEHOLDER|${IL_IDP_BASE_URL:-}|g" -e "s|MODE_PLACEHOLDER|${MODE:-}|g" "$1"; }
ready() { local kind=$1; shift; for n in "$@"; do "${K[@]}" wait --for=condition=Ready "$kind/$n" --timeout="$WAIT"; done; }
# run_job <job name> <manifest> ...: apply a Job (fresh), wait for it to finish, print its log, fail if it failed.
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
  echo "== test namespace"; kubectl apply -f 00-namespace.yaml
  echo "== scripts and RBAC"; "${K[@]}" apply -k .
  kubectl apply -f 10-test-namespace-rbac.yaml
  echo "== passwords, generated inside the cluster (names only are printed)"
  run_job c4-leaver-seed 20-seed-job.yaml
  echo "== test client, then the two users (Keycloak accounts, through the KOG)"
  "${K[@]}" apply -f 13-client.yaml
  ready keycloakclient c4-leaver-test
  "${K[@]}" apply -f 12-users.yaml
  ready keycloakuser c4-leaver-target c4-leaver-control
  echo "== RoleBindings"
  kubectl apply -f 11-rolebindings.yaml
  echo "== CRs"; "${K[@]}" get keycloakuser,keycloakclient -l "$LABEL"
}

session() { need_url; run_job c4-leaver-session 21-session-job.yaml; }

check() { need_url; MODE=$1 run_job "c4-leaver-check-$1" 40-check-job.yaml; }

leave() {
  need_url
  # t0: just before the leaver step, UTC. Kept in a ConfigMap so `params` can print it later.
  local t0; t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  "${K[@]}" create configmap "$T0_CM" --from-literal=t0="$t0" --dry-run=client -o yaml \
    | "${K[@]}" label --local -f - "$LABEL" -o yaml | "${K[@]}" apply -f -
  echo "t0=$t0"
  # keycloak-config-kog reconciles the KeycloakUser CRs and would set the account's enabled back to true (the CR
  # says enabled: true). Pausing the TARGET's CR leaves the disabling to identity-lifecycle alone.
  "${K[@]}" patch $KU/c4-leaver-target --type merge -p '{"metadata":{"annotations":{"krateo.io/paused":"true"}}}'
  echo "== leaver step: UserLifecycle for c4-leaver-target"
  subst 30-userlifecycle.yaml | kubectl apply -f -
  for _ in $(seq 1 60); do
    [ "$(kubectl get userlifecycle.identity.krateo.io/c4-leaver-target -o jsonpath='{.status.phase}')" = Deprovisioned ] && break
    sleep 5
  done
  kubectl get userlifecycle.identity.krateo.io/c4-leaver-target
}

params() {
  echo "user=c4-leaver-target"
  echo "control=c4-leaver-control"
  echo "ul_uid=$(kubectl get userlifecycle.identity.krateo.io/c4-leaver-target -o jsonpath='{.metadata.uid}')"
  echo "t0=$("${K[@]}" get configmap "$T0_CM" -o jsonpath='{.data.t0}')"
}

cleanup() {
  echo "== Jobs"
  "${K[@]}" delete job c4-leaver-seed c4-leaver-session c4-leaver-check-before c4-leaver-check-after --ignore-not-found --wait=true
  echo "== the UserLifecycle"
  kubectl delete userlifecycle.identity.krateo.io/c4-leaver-target --ignore-not-found
  echo "== the KeycloakUser CRs (default deletion policy: the realm users go) and the test client"
  "${K[@]}" patch $KU/c4-leaver-target --type merge -p '{"metadata":{"annotations":{"krateo.io/paused":null}}}' >/dev/null 2>&1 || true
  "${K[@]}" delete $KU/c4-leaver-target $KU/c4-leaver-control --ignore-not-found --wait=true --timeout="$WAIT"
  "${K[@]}" delete $KCL/c4-leaver-test --ignore-not-found --wait=true --timeout="$WAIT"
  echo "== the test namespace (its RoleBindings and Role go with it)"
  kubectl delete namespace c4-leaver-test --ignore-not-found --wait=true
  echo "== Secrets, by name"
  "${K[@]}" delete secret c4-leaver-target-user c4-leaver-control-user --ignore-not-found
  echo "== the static parts and the run ConfigMap"
  "${K[@]}" delete configmap "$T0_CM" --ignore-not-found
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
  "${K[@]}" get keycloakuser,keycloakclient,job,secret,configmap,serviceaccount,role,rolebinding -l "$LABEL" --ignore-not-found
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
  cleanup) cleanup ;;
  *) echo "usage: KC_INTERNAL_URL=... $0 apply|session|check-before|leave|check-after|params|cleanup" >&2; exit 2 ;;
esac
