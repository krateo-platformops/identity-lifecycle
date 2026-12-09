#!/usr/bin/env bash
# Leaver demo runbook driver. Nothing here reads or prints a Secret value; credentials exist only inside the cluster.
#
#   ./run.sh --kubeconfig <file> --context <name> [--yes] <command>
#   commands: precheck | apply | session | check-before | leave | check-after | params | cleanup
#
# There is NO implicit cluster: a kubeconfig file (--kubeconfig, or KUBECONFIG) and a context (--context, or CONTEXT) are
# required, passed to every kubectl call. apply, session, leave and cleanup print the API server and context and ask you
# to type the context name; --yes skips the question (CI only).
#
# Inputs (environment; copy demo.env.template to demo.local.env and fill it in):
#   KC_INTERNAL_URL     Keycloak as the Jobs reach it, no trailing slash. Required for session, check-before, leave, check-after.
#   IL_IDP_BASE_URL     UserLifecycle spec.identityProvider.baseURL. Required for apply and leave.
#   IL_IDP_REALM        spec.identityProvider.realm (default krateo; the demo's own CRs also name realm krateo)
#   IL_IDP_CLIENT_ID    spec.identityProvider.clientID (default identity-lifecycle)
#   IL_IDP_SECRET_NAME  spec.identityProvider.clientSecretRef.name (default identity-lifecycle-idp, namespace krateo-system)
#   IL_IDP_SECRET_KEY   ... .key (default clientSecret)
#   KC_ISSUER           the realm's issuer exactly as set (informational; printed by params, never rebuilt)
#   IDENTITY_RESOURCE   optional <group>/<version>/<resource> to list in the UserLifecycle (default none: the demo's
#                       RoleBinding-only shape, 3 Events / 3 audit records; with one, 4 / 4)
#   DECLARE_ENABLED     CI conflict arm ONLY: keeps `enabled: true` declared on the users. Never set it on demo.
#   IL_ROLE_PREFIX      name prefix of identity-lifecycle's Role(s) (default identity-lifecycle)
#   NS                  control-plane namespace (default krateo-system; the manifests name krateo-system)
set -euo pipefail
cd "$(dirname "$0")"

KCFG="${KUBECONFIG:-}"; CTX="${CONTEXT:-}"; YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --kubeconfig) KCFG="${2:?--kubeconfig needs a file}"; shift 2 ;;
    --context) CTX="${2:?--context needs a name}"; shift 2 ;;
    --yes) YES=1; shift ;;
    *) break ;;
  esac
done
CMD="${1:-}"
[ -n "$CMD" ] || { sed -n 2,6p "$0" >&2; exit 2; }
[ -n "$KCFG" ] && [ -f "$KCFG" ] || { echo "a kubeconfig file is required (--kubeconfig or KUBECONFIG)" >&2; exit 2; }
[ -n "$CTX" ] || { echo "a context is required (--context or CONTEXT)" >&2; exit 2; }

# A <placeholder> copied from demo.env.template and not filled in is refused before anything runs.
for v in IL_IDP_BASE_URL IL_IDP_REALM IL_IDP_CLIENT_ID IL_IDP_SECRET_NAME IL_IDP_SECRET_KEY KC_ISSUER KC_INTERNAL_URL; do
  case "${!v:-}" in *"<"*">"*) echo "$v still holds a placeholder: fill in your local env file (see demo.env.template)" >&2; exit 2 ;; esac
done

NS="${NS:-krateo-system}"
WAIT="${WAIT:-5m}"
PART_OF=leaver-demo
LABEL="app.kubernetes.io/part-of=$PART_OF"
RUN_CM=leaver-run
UL_USER=leaver-target
# Every kind fully qualified.
KU=keycloakusers.keycloak.ogen.krateo.io
KUC=keycloakuserconfigurations.keycloak.ogen.krateo.io
KCL=keycloakclients.keycloak.ogen.krateo.io
KSARM=keycloakserviceaccountrolemappings.keycloak.ogen.krateo.io
ULR=userlifecycles.identity.krateo.io
JOB=jobs.batch
ROLE=roles.rbac.authorization.k8s.io
RB=rolebindings.rbac.authorization.k8s.io
CROLE=clusterroles.rbac.authorization.k8s.io
CRB=clusterrolebindings.rbac.authorization.k8s.io
NSR=namespaces
CM=configmaps
SEC=secrets
SA=serviceaccounts

k() { kubectl --kubeconfig "$KCFG" --context "$CTX" "$@"; }
kn() { k -n "$NS" "$@"; }

confirm() { # confirm <what is about to happen>
  k get --raw /version >/dev/null || { echo "cannot reach the cluster of context $CTX" >&2; exit 1; }
  echo "kubeconfig: $KCFG"
  echo "context:    $CTX"
  echo "API server: $(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
  echo "$1"
  [ "$YES" = 1 ] && return 0
  local a; read -r -p "type the context name to continue: " a
  [ "$a" = "$CTX" ] || { echo "aborted" >&2; exit 1; }
}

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
ready() { local kind=$1; shift; for n in "$@"; do kn wait --for=condition=Ready "$kind/$n" --timeout="$WAIT"; done; }

# ---- the run's own objects: label guard, uid record -------------------------------------------------------------
# Every object this run creates, as "<resource>|<namespace or ->|<name>". Objects inside the test namespace go with it.
OWN=(
  "$NSR|-|leaver-test"
  "$SA|$NS|leaver-seed" "$SA|$NS|leaver-session" "$SA|$NS|leaver-check"
  "$ROLE|$NS|leaver-seed" "$RB|$NS|leaver-seed"
  "$CROLE|-|leaver-check" "$CRB|-|leaver-check"
  "$CM|$NS|leaver-scripts"
  "$ROLE|default|leaver-check-events" "$RB|default|leaver-check-events"
  "$SEC|$NS|leaver-target-user" "$SEC|$NS|leaver-control-user" "$SEC|$NS|leaver-reader-client"
  "$JOB|$NS|leaver-seed" "$JOB|$NS|leaver-session" "$JOB|$NS|leaver-check-before" "$JOB|$NS|leaver-check-after"
  "$KCL|$NS|leaver-test" "$KCL|$NS|leaver-reader" "$KSARM|$NS|leaver-reader-roles"
  "$KU|$NS|leaver-target" "$KU|$NS|leaver-control"
  "$ULR|-|$UL_USER"
)
getobj() { # getobj <res> <ns|-> <name>: JSON on stdout, non-zero when absent
  if [ "$2" = - ]; then k get "$1" "$3" -o json 2>/dev/null; else k -n "$2" get "$1" "$3" -o json 2>/dev/null; fi
}
refuse_unlabelled() {
  local e res ns name out lab bad=0
  for e in "${OWN[@]}" "$CM|$NS|$RUN_CM"; do
    IFS='|' read -r res ns name <<<"$e"
    out=$(getobj "$res" "$ns" "$name") || continue
    lab=$(jq -r '.metadata.labels["app.kubernetes.io/part-of"] // ""' <<<"$out")
    [ "$lab" = "$PART_OF" ] || { echo "REFUSING: $res/$name already exists without the label $LABEL; nothing was created" >&2; bad=1; }
  done
  [ "$bad" = 0 ]
}
record_own() { # record_own <res> <ns|-> <name>...: keep the uid of what this run created (replaces an older line)
  local res=$1 ns=$2; shift 2
  local name out uid cur new
  cur=$(kn get $CM $RUN_CM -o jsonpath='{.data.own}' 2>/dev/null || true)
  for name in "$@"; do
    out=$(getobj "$res" "$ns" "$name") || { echo "cannot record $res/$name: absent" >&2; return 1; }
    uid=$(jq -r .metadata.uid <<<"$out")
    cur=$(printf '%s\n' "$cur" | grep -v -F "$res|$ns|$name|" || true)
    cur="$cur"$'\n'"$res|$ns|$name|$uid"
  done
  new=$(printf '%s\n' "$cur" | sed '/^$/d')
  kn patch $CM $RUN_CM --type merge -p "$(jq -n --arg v "$new" '{data:{own:$v}}')" >/dev/null
}
# Protected objects: every KeycloakUser and KeycloakUserConfiguration in $NS NOT carrying our label (the personas and
# the shared Configuration). Their uid is recorded at apply and re-checked at cleanup. Names and counts only are printed.
protected_snapshot() {
  { kn get $KU -o json; kn get $KUC -o json; } \
    | jq -r --arg p "$PART_OF" '.items[] | select((.metadata.labels["app.kubernetes.io/part-of"] // "") != $p) | "\(.kind) \(.metadata.name) \(.metadata.uid)"'
}
assert_protected() {
  local kind name uid res cur n=0 bad=0 names="" total=0 rec
  while read -r kind name uid; do
    [ -n "$name" ] || continue
    if [ "$kind" = KeycloakUser ]; then res=$KU; else res=$KUC; fi
    cur=$(kn get "$res" "$name" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)
    if [ "$cur" = "$uid" ]; then n=$((n+1)); names="$names $name"; else echo "PROTECTED OBJECT CHANGED: $kind/$name (uid differs or object is gone)" >&2; bad=1; fi
    total=$((total+1))
  done < <(rec=$(kn get $CM $RUN_CM -o jsonpath='{.data.protected}' 2>/dev/null || true); printf '%s\n' "$rec")
  echo "protected objects unchanged: $n of $total recorded (names:$names )"
  [ "$bad" = 0 ] && [ "$n" = "$total" ]
}
guard_username() { # the UserLifecycle's username must not be any protected user's username
  kn get $KU -o json | jq -e --arg u "$UL_USER" --arg p "$PART_OF" \
    '[.items[] | select((.metadata.labels["app.kubernetes.io/part-of"] // "") != $p) | select(.spec.username == $u)] | length == 0' >/dev/null \
    || { echo "REFUSING: $UL_USER is the username of a protected KeycloakUser" >&2; return 1; }
}
guarded_delete() { # guarded_delete <res> <ns|-> <name> <uid>: delete only a labelled object whose uid is the recorded one
  local res=$1 ns=$2 name=$3 uid=$4 out lab cur
  out=$(getobj "$res" "$ns" "$name") || { echo "already gone: $res/$name"; return 0; }
  lab=$(jq -r '.metadata.labels["app.kubernetes.io/part-of"] // ""' <<<"$out"); cur=$(jq -r .metadata.uid <<<"$out")
  if [ "$lab" != "$PART_OF" ] || [ "$cur" != "$uid" ]; then
    echo "NOT DELETING $res/$name: label or uid differs from what this run recorded" >&2; return 1
  fi
  if [ "$ns" = - ]; then k delete "$res" "$name" --wait=true --timeout="$WAIT"; else k -n "$ns" delete "$res" "$name" --wait=true --timeout="$WAIT"; fi
}

# run_job <job name> <manifest>: apply a Job (fresh), wait for it to finish, print its log, fail if it failed.
run_job() {
  local name=$1 rc=0 s f
  kn delete $JOB "$name" --ignore-not-found --wait=true
  subst "$2" | kn apply -f -
  record_own $JOB "$NS" "$name"
  for _ in $(seq 1 90); do
    s=$(kn get $JOB "$name" -o jsonpath='{.status.succeeded}')
    f=$(kn get $JOB "$name" -o jsonpath='{.status.failed}')
    [ "${s:-0}" -ge 1 ] && break
    [ "${f:-0}" -ge 1 ] && { rc=1; break; }
    sleep 4
  done
  kn logs "job.batch/$name" || true
  [ "$rc" = 0 ] && [ "${s:-0}" -ge 1 ] || { echo "job $name did not succeed" >&2; return 1; }
}

# precheck: the controller can read the UserLifecycle's client Secret only if one of its Roles in $NS allows `get` on
# secrets with no resourceNames, or with this Secret's name. Reads the Roles' rules only, never the Secret.
precheck() {
  need_il
  local prefix="${IL_ROLE_PREFIX:-identity-lifecycle}" r ok=""
  for r in "$prefix-idp-secrets" "$prefix-idp-secret-refs"; do
    if kn get $ROLE "$r" -o json 2>/dev/null | jq -e --arg n "$IL_IDP_SECRET_NAME" '
        [.rules[]? | select((.resources // [] | index("secrets")) and (.verbs // [] | index("get"))
          and ((.resourceNames // []) | (length == 0 or index($n))))] | length > 0' >/dev/null; then
      echo "precheck ok: Role $NS/$r allows get on Secret $IL_IDP_SECRET_NAME"; ok=1; break
    fi
  done
  [ -n "$ok" ] || { echo "precheck FAILED: no Role $prefix-idp-secrets or $prefix-idp-secret-refs in $NS lets the controller get Secret $IL_IDP_SECRET_NAME; nothing was created" >&2; return 1; }
}

apply() {
  confirm "apply: create the leaver demo objects (labelled $LABEL) and two Keycloak users through keycloak-config-kog"
  precheck
  refuse_unlabelled
  if ! kn get $CM $RUN_CM >/dev/null 2>&1; then
    local prot; prot=$(protected_snapshot || true)
    echo "protected objects recorded: $(printf '%s\n' "$prot" | sed '/^$/d' | wc -l | tr -d ' ') (names: $(printf '%s\n' "$prot" | awk 'NF{printf "%s ", $2}'))"
    kn create configmap "$RUN_CM" --from-literal=protected="$prot" --from-literal=own="" --dry-run=client -o yaml \
      | kn label --local -f - "$LABEL" -o yaml | kn apply -f -
  else
    echo "note: ConfigMap $RUN_CM exists (a re-run): its recorded protected objects and uids are kept"
  fi
  echo "== test namespace"; k apply -f 00-namespace.yaml; record_own $NSR - leaver-test
  echo "== scripts and RBAC"; kn apply -k .
  record_own $SA "$NS" leaver-seed leaver-session leaver-check
  record_own $ROLE "$NS" leaver-seed; record_own $RB "$NS" leaver-seed
  record_own $CROLE - leaver-check; record_own $CRB - leaver-check
  record_own $CM "$NS" leaver-scripts
  k apply -f 10-test-namespace-rbac.yaml -f 16-events-rbac.yaml
  record_own $ROLE default leaver-check-events; record_own $RB default leaver-check-events
  echo "== secrets, generated inside the cluster (names only are printed)"
  run_job leaver-seed 20-seed-job.yaml
  record_own $SEC "$NS" leaver-target-user leaver-control-user leaver-reader-client
  echo "== test client and read-only reader client (with its view-users mapping), then the two users"
  kn apply -f 13-client.yaml -f 14-reader.yaml
  record_own $KCL "$NS" leaver-test leaver-reader
  ready "$KCL" leaver-test leaver-reader
  kn apply -f 15-reader-roles.yaml; record_own $KSARM "$NS" leaver-reader-roles
  ready "$KSARM" leaver-reader-roles
  CREATE_ENABLED=1 subst 12-users.yaml | kn apply -f -
  record_own $KU "$NS" leaver-target leaver-control
  ready "$KU" leaver-target leaver-control
  echo "== release the users' enabled field to identity-lifecycle (re-apply without it)"
  subst 12-users.yaml | kn apply -f -
  ready "$KU" leaver-target leaver-control
  echo "== RoleBindings"
  k apply -f 11-rolebindings.yaml
  echo "== CRs"; kn get "$KU,$KCL,$KSARM" -l "$LABEL"
}

session() {
  need_kc
  confirm "session: the Jobs will contact Keycloak at $KC_INTERNAL_URL (https is not rehearsed in CI: check this URL is reachable from the pods)"
  run_job leaver-session 21-session-job.yaml
}

check() { need_kc; MODE=$1 run_job "leaver-check-$1" 40-check-job.yaml; }

leave() {
  need_kc; need_il
  confirm "leave: apply the UserLifecycle for $UL_USER (disables the account, ends its sessions, deletes its RoleBindings)"
  precheck
  guard_username
  # t0: just before the leaver step, UTC. Printed, and kept (with the inputs) in the run ConfigMap for `params`.
  local t0; t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  kn patch $CM $RUN_CM --type merge -p "$(jq -n --arg t0 "$t0" --arg kc "$KC_INTERNAL_URL" --arg bu "$IL_IDP_BASE_URL" \
      --arg realm "$IL_IDP_REALM" --arg cid "$IL_IDP_CLIENT_ID" --arg sref "$IL_IDP_SECRET_NAME/$IL_IDP_SECRET_KEY" \
      --arg iss "${KC_ISSUER:-<not set>}" --arg ir "${IDENTITY_RESOURCE:-<none>}" \
      '{data:{t0:$t0,keycloak_base_url:$kc,identityProvider_baseURL:$bu,identityProvider_realm:$realm,identityProvider_clientID:$cid,identityProvider_clientSecretRef:$sref,issuer:$iss,identity_resource:$ir}}')" >/dev/null
  echo "t0=$t0"
  echo "== leaver step: UserLifecycle for $UL_USER"
  subst 30-userlifecycle.yaml | k apply -f -
  record_own $ULR - "$UL_USER"
  echo "ul_uid=$(k get $ULR $UL_USER -o jsonpath='{.metadata.uid}')"
  local phase=""
  for _ in $(seq 1 60); do
    phase=$(k get $ULR $UL_USER -o jsonpath='{.status.phase}')
    [ "$phase" = Deprovisioned ] && break
    sleep 5
  done
  k get $ULR $UL_USER
  if [ "$phase" != Deprovisioned ]; then
    echo "leave FAILED: phase is '${phase:-<none>}', not Deprovisioned after 5 minutes. Conditions:" >&2
    k get $ULR $UL_USER -o json | jq -r '.status.conditions[]? | "  \(.type)=\(.status) \(.reason // "") \(.message // "")"' >&2
    return 1
  fi
}

params() {
  echo "user=$UL_USER"
  echo "control=leaver-control"
  echo "ul_uid=$(k get $ULR $UL_USER -o jsonpath='{.metadata.uid}')"
  local key
  for key in t0 keycloak_base_url issuer identityProvider_baseURL identityProvider_realm identityProvider_clientID identityProvider_clientSecretRef identity_resource; do
    echo "$key=$(kn get $CM $RUN_CM -o jsonpath="{.data.$key}")"
  done
}

cleanup() {
  confirm "cleanup: delete ONLY the objects this run recorded (label $LABEL and the recorded uid), then verify the protected objects"
  local line res ns name uid rc=0 own
  own=$(kn get $CM $RUN_CM -o jsonpath='{.data.own}' 2>/dev/null || true)
  [ -n "$own" ] || { echo "no recorded objects (ConfigMap $RUN_CM absent or empty): nothing to delete" >&2; }
  # Reverse creation order: the UserLifecycle and users first, the namespace and RBAC last.
  while IFS='|' read -r res ns name uid; do
    [ -n "$name" ] || continue
    echo "== $res/$name"
    guarded_delete "$res" "$ns" "$name" "$uid" || rc=1
  done < <(printf '%s\n' "$own" | awk 'NF{a[NR]=$0} END{for(i=NR;i>=1;i--) print a[i]}')
  echo "== verify: both KeycloakUser CRs gone (their finalizer deleted the realm users)"
  local u out
  for u in leaver-target leaver-control; do
    out=$(kn get "$KU/$u" 2>&1 || true)
    case "$out" in
      *"not found"*) echo "gone     keycloakuser/$u" ;;
      *) echo "PRESENT? keycloakuser/$u: $out" >&2; rc=1 ;;
    esac
  done
  echo "== verify: protected objects"
  assert_protected || rc=1
  kn delete $CM $RUN_CM --ignore-not-found
  echo "== labelled objects still present (should be empty):"
  kn get "$KU,$KCL,$KSARM,$JOB,$SEC,$CM,$SA,$ROLE,$RB" -l "$LABEL" --ignore-not-found
  k get "$ULR,$NSR,$CROLE,$CRB" -l "$LABEL" --ignore-not-found
  k -n default get "$ROLE,$RB" -l "$LABEL" --ignore-not-found
  return $rc
}

case "$CMD" in
  apply) apply ;;
  session) session ;;
  check-before) check before ;;
  leave) leave ;;
  check-after) check after ;;
  params) params ;;
  precheck) precheck ;;
  cleanup) cleanup ;;
  *) echo "unknown command: $CMD" >&2; exit 2 ;;
esac
