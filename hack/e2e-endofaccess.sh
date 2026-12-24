#!/usr/bin/env bash
# Ending a person's access end to end on a disposable kind cluster: the mark, the search everywhere, shared bindings, the second look,
# GrantsRemoved, the admission policies, and Active again. A real Keycloak, the controller image built from THIS tree with this tree's
# chart and CRDs, the audit plane (OTLP to an OpenTelemetry Collector that writes a file).
#
#   usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> hack/e2e-endofaccess.sh
#
# STAND-IN FOR THE POLICIES THAT MAKE BINDINGS. The platform's own policies are not public, so this script runs a loop (as the cluster
# administrator, from this shell) that does what such a policy does: for every namespace that is a person's (label example.com/tenant, annotation example.com/tenant-username)
# and does not carry the mark label, it makes two RoleBindings in it and one ClusterRoleBinding for the person; a marked namespace gets
# nothing. It proves the controller's side (the mark comes first, the bindings go and stay gone, the second look, GrantsRemoved). It does
# NOT prove the real policies: that needs them (and, for "the policy engine is down while marking", the engine itself).
#
# Proves (PASS/FAIL lines), numbered 1 to 8, as the proofs of ending a person's access:
#   1. mario's generated bindings (two RoleBindings in each of his two namespaces and a ClusterRoleBinding) are all gone, still gone
#      after 60 s, GrantsRemoved is True/NothingLeft with grantsRemovedObservedGeneration = generation; luigi (control) is untouched, same UIDs.
#   2. NEGATIVE CONTROL: with the mark switched off GrantsRemoved is never True (sara), the stand-in makes the bindings again.
#   3. (not run: needs the real policy engine, and the engine down.)
#   4. A binding that names mario and a colleague is not touched (same resourceVersion), is named (SharedBindings, status.left), the
#      colleague keeps their access; once an administrator takes mario out of it, GrantsRemoved becomes True.
#   7. Active again: the mark and the trigger annotation are off the namespaces, GrantsRemoved, left, deactivatedAt are gone; a second
#      deactivation has dates of its own and marks again; the audit trail has access.mark.set/remove records, one per real change.
#   8. The admission policies: the controller's ServiceAccount cannot change any other label or annotation of a namespace, nobody else
#      writes the mark, an administrator can; a person cannot deactivate themselves (kubectl as that person).
#   9. A username that is not in authn's form (a dot) and authn not asked: GrantsRemoved is False/NameNotMapped and never True, no
#      namespace is marked, the bindings under that name are still deleted. The other people's usernames are in the platform's form.
#  10. TLS for internal connections, an option (identityProvider.caBundle): the same Keycloak behind a TLS front whose certificate a CA made here
#      signs. COUNTER-CHECK first: without the bundle the account is not touched and nothing reaches the front; with it the account is disabled
#      through the https address; an object that is still on the http address is processed as before with the bundle on (the safe order).
#   And: no Forbidden in the controller logs; the "grants not removed" line has no name, username or namespace.
# Secrets are generated per run, live only in variables and in the kind cluster, and are never printed.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
: "${IL_IMAGE:?the controller image loaded into the cluster (repository:tag)}"
KC_IMAGE="${KC_IMAGE:-quay.io/keycloak/keycloak:26.8.3}"
KC_READY_SECONDS="${KC_READY_SECONDS:-900}"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
PF_PORT=18092
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/hack/audit-lines.sh"
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
PF=""; STANDIN=""
trap '[ -n "$PF" ] && kill $PF 2>/dev/null; [ -n "$STANDIN" ] && kill $STANDIN 2>/dev/null; rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { MAIN_FAILED=0; echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
# Every kubectl call is bounded; the port-forward and the rollouts, which last longer or bound themselves, use `command kubectl`. After the first failure of a group's main row the rows that depend on it wait only briefly (and do not sleep):
# one cause must not cost an hour. MAIN_FAILED is set by waitMain.
kubectl() { command timeout 180 kubectl "$@"; }
MAIN_FAILED=0
nap() { [ "$MAIN_FAILED" = 1 ] || sleep "$1"; }
waitMain() { # waitMain <tries> <command...>: the main row of a group; true when it held
  local t=$1; shift
  [ "$MAIN_FAILED" = 1 ] && t=5
  echo "waiting for: $* (at most $((t*2)) s)"
  waitFor "$t" "$@" && return 0
  MAIN_FAILED=1; return 1
}
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"; UPW="$(openssl rand -hex 12)Aa1!"

diagnose() {
  echo "--- diagnostics (krateo-system)"
  kubectl -n krateo-system get deploy,pods -o wide 2>&1 | head -20
  kubectl -n krateo-system get events --sort-by=.lastTimestamp 2>&1 | tail -15
  kubectl -n krateo-system logs deploy/identity-lifecycle-controller --tail=80 2>&1 | tail -80
  kubectl get userlifecycles -o yaml 2>&1 | head -200
}

step "1. Keycloak ($KC_IMAGE) in namespace idp"
kubectl create ns idp >/dev/null 2>&1
kubectl -n idp create secret generic kc-admin --from-literal=password="$ADMINPW" >/dev/null
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak}
spec:
  progressDeadlineSeconds: $KC_READY_SECONDS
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
---
apiVersion: v1
kind: Service
metadata: {name: keycloak}
spec: {selector: {app: keycloak}, ports: [{port: 8080, targetPort: 8080}]}
EOF
command kubectl -n idp rollout status deploy/keycloak --timeout="${KC_READY_SECONDS}s" >/dev/null && pass "keycloak up" || { fail "keycloak"; exit 1; }
command kubectl -n idp port-forward svc/keycloak $PF_PORT:8080 >/dev/null 2>&1 & PF=$!
KC=http://localhost:$PF_PORT
waitFor 30 curl -sf -o /dev/null "$KC/realms/master" || { fail "port-forward"; exit 1; }

step "2. Fixture: realm c4, service-account client, the people"
tok() { curl -sf --max-time 60 "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password=$ADMINPW" | jq -r .access_token; }
A() { curl -sf --max-time 60 -H "Authorization: Bearer $(tok)" -H 'Content-Type: application/json' "$@"; }
A -X POST "$KC/admin/realms" -d '{"realm":"c4","enabled":true}'
A -X POST "$KC/admin/realms/c4/clients" -d "{\"clientId\":\"identity-lifecycle\",\"publicClient\":false,\"serviceAccountsEnabled\":true,\"secret\":\"$CS\"}"
CID=$(A "$KC/admin/realms/c4/clients?clientId=identity-lifecycle" | jq -r '.[0].id')
SA=$(A "$KC/admin/realms/c4/clients/$CID/service-account-user" | jq -r .id)
RM=$(A "$KC/admin/realms/c4/clients?clientId=realm-management" | jq -r '.[0].id')
ROLES=$(for r in manage-users view-users; do A "$KC/admin/realms/c4/clients/$RM/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/c4/users/$SA/role-mappings/clients/$RM" -d "$ROLES"
# Keycloak >= 26.8.2 answers 401 at the admin API to a token without the client scope kc-admin-api (the realm chart gives it to this client).
ADMIN_SCOPE=$(A "$KC/admin/realms/c4/client-scopes" | jq -r '.[] | select(.name == "kc-admin-api") | .id')
[ -z "$ADMIN_SCOPE" ] || A -X PUT "$KC/admin/realms/c4/clients/$CID/default-client-scopes/$ADMIN_SCOPE" || { fail "assign kc-admin-api"; exit 1; }
# Control: with this client the controller can read a user. Without it every row below would fail for the same reason, an hour later.
CTOK=$(curl -sf "$KC/realms/c4/protocol/openid-connect/token" -d grant_type=client_credentials -d client_id=identity-lifecycle --data-urlencode "client_secret=$CS" | jq -r .access_token)
curl -sf -o /dev/null -H "Authorization: Bearer $CTOK" "$KC/admin/realms/c4/users?max=1" && pass "the controller's client can use the admin API" || { fail "the controller's client cannot use the admin API"; exit 1; }
for u in mariorossi luigiverdi saragialli elenariva anna.bianchi; do
  A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"$u\",\"enabled\":true,\"email\":\"$u@example.invalid\",\"emailVerified\":true,\"credentials\":[{\"type\":\"password\",\"value\":\"$UPW\",\"temporary\":false}]}"
done
enabled() { local v; v=$(A "$KC/admin/realms/c4/users?username=$1&exact=true" | jq -r '.[0].enabled'); echo "${v:-<read failed>}"; }
expect "$(enabled mariorossi)" "true" "mariorossi exists and is enabled"

mkns() { # mkns <namespace> <platform username of the owner>
  kubectl create ns "$1" >/dev/null && kubectl label ns "$1" example.com/tenant=true >/dev/null && kubectl annotate ns "$1" "example.com/tenant-username=$2" >/dev/null
}
step "3. Namespaces of the people, a stand-in for the policies that make bindings, and the grants"
for ns in person-mario-a person-mario-b; do
  mkns "$ns" mariorossi
done
mkns person-luigi luigiverdi
mkns person-sara saragialli
mkns person-elena elenariva
mkns person-anna anna.bianchi
kubectl create ns tenant-a >/dev/null
kubectl create ns krateo-system >/dev/null 2>&1
kubectl -n krateo-system create secret generic identity-lifecycle-idp --from-literal=clientSecret="$CS" >/dev/null
# What a policy that makes bindings does: for every namespace that names a person and is not marked, two RoleBindings in it and one
# ClusterRoleBinding for the person; a marked namespace gets nothing. It runs once a second, as the cluster administrator.
standin() {
  while :; do
    for row in $(kubectl get ns -l example.com/tenant=true -o json 2>/dev/null | jq -r '.items[] | select(.metadata.labels["example.com/access"] == null) | .metadata.name + ":" + .metadata.annotations["example.com/tenant-username"]'); do
      ns=${row%%:*}; who=${row#*:}
      for n in 1 2; do kubectl -n "$ns" create rolebinding "generated-$n" --clusterrole=view --user="$who" >/dev/null 2>&1; done
      kubectl create clusterrolebinding "generated-${who//./-}" --clusterrole=view --user="$who" >/dev/null 2>&1
    done
    sleep 1
  done
}
standin &
STANDIN=$!
waitFor 30 sh -c '[ "$(kubectl get rolebinding -A -o name | grep -c generated)" -ge 12 ]' && pass "the stand-in made the bindings (6 namespaces x 2 RoleBindings)" || fail "the stand-in made no bindings"
# A binding that names elena and a colleague (a shared binding), and a binding by hand of mario alone: no label, in a namespace nobody listed.
kubectl -n tenant-a create rolebinding team --clusterrole=view --user=elenariva --user=colleague >/dev/null
kubectl -n tenant-a create rolebinding anna-by-hand --clusterrole=view --user=anna.bianchi >/dev/null
kubectl -n tenant-a create rolebinding mario-by-hand --clusterrole=view --user=mariorossi >/dev/null
count_bindings() { # count_bindings <username>: RoleBindings and ClusterRoleBindings whose subjects include the user, wherever they are
  { kubectl get rolebinding -A -o json; kubectl get clusterrolebinding -o json; } | jq -s --arg u "$1" '[.[].items[] | select((.subjects // []) | any(.kind == "User" and .name == $u))] | length'
}
LUIGI_BEFORE="$(kubectl get rolebinding,clusterrolebinding -A -o json | jq -r --arg u luigiverdi '[.items[] | select((.subjects // []) | any(.kind == "User" and .name == $u)) | .metadata.uid] | sort | join(",")')"
[ -n "$LUIGI_BEFORE" ] && pass "luigi has bindings before (control)" || fail "luigi has no bindings"
expect "$(count_bindings mariorossi)" "6" "mario has 6 bindings before: 4 RoleBindings and 1 ClusterRoleBinding the stand-in made, and one made by hand"

step "3b. OTLP sink: an OpenTelemetry Collector (OTLP/HTTP in, file out) in namespace idp"
# The reader container shares the volume and only cats the file: the collector image has no shell.
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ConfigMap
metadata: {name: otel-config}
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
metadata: {name: otel}
spec:
  selector: {matchLabels: {app: otel}}
  template:
    metadata: {labels: {app: otel}}
    spec:
      volumes:
        - {name: data, emptyDir: {}}
        - {name: config, configMap: {name: otel-config}}
      containers:
        - name: collector
          image: $OTEL_IMAGE
          args: [--config=/etc/otel/config.yaml]
          ports: [{containerPort: 4318}]
          volumeMounts:
            - {name: data, mountPath: /data}
            - {name: config, mountPath: /etc/otel}
        - name: reader
          image: $READER_IMAGE
          command: [sleep, "86400"]
          volumeMounts:
            - {name: data, mountPath: /data}
---
apiVersion: v1
kind: Service
metadata: {name: otel}
spec: {selector: {app: otel}, ports: [{port: 4318, targetPort: 4318}]}
EOF
command kubectl -n idp rollout status deploy/otel --timeout=300s >/dev/null && pass "OTLP collector up" || { fail "OTLP collector"; kubectl -n idp describe pods -l app=otel 2>&1 | tail -20; exit 1; }

step "4. This tree's chart: CRDs, then the controller with everything on (mark, search everywhere, shared bindings reported)"
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
REPO=${IL_IMAGE%:*}; TAG=${IL_IMAGE##*:}
values() { # values <mark true|false>
  cat <<VALEOF
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
identityProvider:
  secretNamespaces:
    - krateo-system
controller:
  pollInterval: 10s
image:
  repository: $REPO
  tag: "$TAG"
  pullPolicy: Never
userLifecycle:
  accessMark:
    enabled: $1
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
  sessionLifetimeSeconds: 3600
  sessionEndMarginSeconds: 900
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.idp.svc:4318
VALEOF
}
values true > "$W/values.yaml"
helm install il-crds "$W/identity-lifecycle-crds" -n krateo-system --wait --timeout 2m > "$W/hc.log" 2>&1 \
  && pass "identity-lifecycle-crds installed" || { fail "CRD chart install"; cat "$W/hc.log"; diagnose; exit 1; }
helm install il "$W/identity-lifecycle" -n krateo-system -f "$W/values.yaml" --wait --timeout 5m > "$W/h.log" 2>&1 \
  && pass "identity-lifecycle installed" || { fail "chart install"; cat "$W/h.log"; diagnose; exit 1; }
expect "$(kubectl get validatingadmissionpolicy -o name | grep -c identity-lifecycle)" "2" "the two admission policies are installed"
CTRL_SA="system:serviceaccount:krateo-system:identity-lifecycle-controller"
expect "$(kubectl auth can-i patch namespaces --as=$CTRL_SA)" "yes" "the controller may patch namespaces (the mark is on)"
expect "$(kubectl auth can-i delete namespaces --as=$CTRL_SA)" "no" "the controller may not delete namespaces"
expect "$(kubectl auth can-i update rolebindings -A --as=$CTRL_SA)" "no" "the controller may not edit a binding (it deletes, never edits)"

ul() { # ul <name> <username> <state>
  cat <<ULEOF
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata: {name: $1}
spec:
  username: $2
  state: $3
  identityProvider:
    type: keycloak
    baseURL: http://keycloak.idp.svc:8080
    realm: c4
    clientID: identity-lifecycle
    clientSecretRef: {name: identity-lifecycle-idp, namespace: krateo-system, key: clientSecret}
ULEOF
}
gr() { kubectl get userlifecycle "$1" -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].$2}"; }
setstate() { kubectl patch userlifecycle "$1" --type merge -p "{\"spec\":{\"state\":\"$2\"}}" >/dev/null; }
marked() { kubectl get ns -l "example.com/access=none" -o json | jq --arg u "$1" '[.items[] | select(.metadata.annotations["example.com/tenant-username"] == $u)] | length'; }
audit_records() {
  kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}), body: (.body.stringValue // "")}]'
}
nrec() { audit_records | jq --arg act "$1" --arg u "$2" '[.[] | select(.a["krateo.action"] == $act and .a["krateo.audit.affected_user.name"] == $u)] | length'; }

step "5. (proof 1) Deactivate mariorossi: every generated binding goes and stays gone"
ul mario-rossi mariorossi Deactivated | kubectl apply -f - >/dev/null
waitMain 450 sh -c '[ "$(kubectl get userlifecycle mario-rossi -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].status}")" = True ]' \
  && pass "GrantsRemoved is True" || { fail "GrantsRemoved: $(gr mario-rossi status)/$(gr mario-rossi reason): $(gr mario-rossi message)"; diagnose; }
expect "$(gr mario-rossi reason)" "NothingLeft" "reason NothingLeft"
expect "$(count_bindings mariorossi)" "0" "no binding names mario any more: the 4 RoleBindings, the ClusterRoleBinding and the one made by hand are gone"
expect "$(marked mariorossi)" "2" "both of mario's namespaces carry the mark"
expect "$(marked luigiverdi)$(marked saragialli)$(marked elenariva)" "000" "nobody else's namespace is marked"
expect "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.grantsRemovedObservedGeneration}')" "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.metadata.generation}')" "grantsRemovedObservedGeneration is the generation"
expect "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.leftTotal}')" "0" "status.leftTotal is 0 (written, not missing)"
expect "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.left}')" "" "status.left is empty"
expect "$(kubectl get userlifecycle mario-rossi -o json | jq -r '(((.status.accessEndsBy | fromdate) - ([.status.accountDisabledAt, .status.accountDisabledSeenAt, .status.sessionsLoggedOutAt] | map(select(. != null) | fromdate) | max)) | tostring)')" "4500" "status.accessEndsBy is the latest of the disabling and sign-out times plus 3600 plus 900 seconds"
expect "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.deactivatedAt}' | grep -c 'Z$' | tr -d ' ')" "1" "status.deactivatedAt is set"
DEACT1="$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.deactivatedAt}')"
TRUE_SINCE="$(gr mario-rossi lastTransitionTime)"
expect "$(enabled mariorossi)" "false" "mario's account is disabled"
echo "waiting 60 s: the bindings must stay gone"
nap 60
expect "$(count_bindings mariorossi)" "0" "still no binding of mario after 60 s (the stand-in made nothing in a marked namespace)"
expect "$(gr mario-rossi status)" "True" "GrantsRemoved still True after 60 s"
expect "$(gr mario-rossi lastTransitionTime)" "$TRUE_SINCE" "its lastTransitionTime did not move"
expect "$(kubectl get rolebinding,clusterrolebinding -A -o json | jq -r --arg u luigiverdi '[.items[] | select((.subjects // []) | any(.kind == "User" and .name == $u)) | .metadata.uid] | sort | join(",")')" "$LUIGI_BEFORE" "luigi (control): the same bindings with the same UIDs"
for _ in $(seq 1 20); do [ "$(nrec access.mark.set mariorossi)" -ge 2 ] && break; sleep 2; done
expect "$(nrec access.mark.set mariorossi)" "2" "OTLP: two access.mark.set records for mario (one per namespace)"
expect "$(kubectl -n krateo-system logs deploy/identity-lifecycle-controller 2>&1 | grep 'grants not removed' | grep -ci 'mario')" "0" "the 'grants not removed' lines carry no name, username or namespace"
[ "$(kubectl -n krateo-system logs deploy/identity-lifecycle-controller 2>&1 | grep -c 'grants not removed')" -ge 1 ] && pass "the 'grants not removed' line was written while it was False" || fail "no 'grants not removed' line"

step "6. (proof 8) The admission policies"
kubectl create ns policy-probe >/dev/null
kubectl apply -f - >/dev/null <<PROBE_END
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: probe-namespaces}
rules:
  - {apiGroups: [""], resources: [namespaces], verbs: [get, patch, create]}
  - {apiGroups: [""], resources: [namespaces/status, namespaces/finalize], verbs: [get, update, patch]}
  - {apiGroups: [identity.krateo.io], resources: [userlifecycles], verbs: [get, create, update, patch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: probe-namespaces}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: probe-namespaces}
subjects:
  - {apiGroup: rbac.authorization.k8s.io, kind: User, name: eve}
  - {apiGroup: rbac.authorization.k8s.io, kind: User, name: mariorossi}
  - {apiGroup: rbac.authorization.k8s.io, kind: User, name: johndoe}
PROBE_END
refused() { # refused <text the refusal must carry> <kubectl args...>
  local want=$1 out; shift
  if out=$(kubectl "$@" 2>&1); then echo "accepted: $*"; return 1; fi
  case "$out" in *"$want"*) return 0 ;; *) echo "refused, but not by the policy: $out"; return 1 ;; esac
}
refused "may change the access mark label" --as="$CTRL_SA" label ns policy-probe other=1 && pass "the controller cannot change another label" || fail "the controller changed another label"
refused "and nothing else" --as="$CTRL_SA" annotate ns policy-probe other=1 && pass "the controller cannot change another annotation" || fail "the controller changed another annotation"
kubectl --as="$CTRL_SA" label ns policy-probe example.com/access=none >/dev/null && pass "the controller can set the mark" || fail "the controller cannot set the mark"
kubectl --as="$CTRL_SA" annotate ns policy-probe example.com/rechecked-at=now --overwrite >/dev/null && pass "the controller can change the trigger annotation" || fail "the controller cannot change the trigger annotation"
kubectl --as="$CTRL_SA" label ns policy-probe example.com/access- >/dev/null && pass "the controller can take the mark off" || fail "the controller cannot take the mark off"
refused "the identity-lifecycle controller and the named administrators only" --as=eve label ns policy-probe example.com/access=none && pass "nobody else sets the mark (eve may patch namespaces)" || fail "eve set the mark"
kubectl --as=eve label ns policy-probe harmless=1 >/dev/null && pass "eve can still change other labels (the policy limits the mark, not namespaces)" || fail "eve cannot change another label"
cat > "$W/probe-ns.yaml" <<PROBE_END
apiVersion: v1
kind: Namespace
metadata: {name: policy-probe-2, labels: {example.com/access: none}}
PROBE_END
refused "the identity-lifecycle controller and the named administrators only" --as=eve apply -f "$W/probe-ns.yaml" && pass "nobody else creates a namespace with the mark" || fail "eve created a namespace with the mark"
kubectl --as=an-administrator --as-group=system:masters label ns policy-probe example.com/access=none >/dev/null && pass "an administrator (system:masters) can set the mark" || fail "the administrator cannot set the mark"
kubectl --as=an-administrator --as-group=system:masters label ns policy-probe example.com/access=none --overwrite >/dev/null
# The labels of a namespace can be written through its subresources too: the mark is protected there as well.
refused "the identity-lifecycle controller and the named administrators only" --as=eve patch ns policy-probe --subresource=status --type merge -p '{"metadata":{"labels":{"example.com/access":null}}}' \
  && pass "nobody else takes the mark off through namespaces/status (eve may update it)" || fail "eve took the mark off through namespaces/status"
kubectl get ns policy-probe -o json | jq 'del(.metadata.labels["example.com/access"])' > "$W/probe-finalize.json"
refused "the identity-lifecycle controller and the named administrators only" --as=eve replace --raw /api/v1/namespaces/policy-probe/finalize -f "$W/probe-finalize.json" \
  && pass "nobody else takes the mark off through namespaces/finalize (eve may update it)" || fail "eve took the mark off through namespaces/finalize"
kubectl --as=an-administrator --as-group=system:masters patch ns policy-probe --subresource=status --type merge -p '{"metadata":{"labels":{"example.com/access":null}}}' >/dev/null \
  && pass "an administrator takes the mark off through namespaces/status" || fail "the administrator cannot take the mark off through namespaces/status"
expect "$(kubectl get ns policy-probe -o json | jq -r '.metadata.labels["example.com/access"] // "none-set"')" "none-set" "the mark is off after the administrator's write"
# A marked namespace can still be deleted: the namespace controller's own writes to status and finalize do not change the mark.
kubectl create ns policy-probe-3 >/dev/null
kubectl --as=an-administrator --as-group=system:masters label ns policy-probe-3 example.com/access=none >/dev/null
kubectl delete ns policy-probe-3 --wait=true --timeout=180s >/dev/null 2>&1 && pass "a marked namespace can be deleted" || fail "a marked namespace could not be deleted"
ul self-probe mariorossi Deactivated > "$W/self-deactivated.yaml"
ul self-probe mariorossi Active > "$W/self-active.yaml"
refused "cannot deactivate themselves" --as=mariorossi apply --dry-run=server -f "$W/self-deactivated.yaml" && pass "a person cannot deactivate themselves (kubectl)" || fail "mario deactivated himself"
kubectl --as=eve apply --dry-run=server -f "$W/self-deactivated.yaml" >/dev/null && pass "another person can deactivate mario (dry run)" || fail "eve cannot deactivate mario"
ul self-form john.doe Deactivated > "$W/form-deactivated.yaml"
ul other-form jane.doe Deactivated > "$W/other-deactivated.yaml"
refused "cannot deactivate themselves" --as=johndoe apply --dry-run=server -f "$W/form-deactivated.yaml" && pass "johndoe cannot deactivate john.doe (the platform's form of the name, before any name is noted)" || fail "johndoe deactivated john.doe"
kubectl --as=eve apply --dry-run=server -f "$W/form-deactivated.yaml" >/dev/null && pass "another administrator can deactivate john.doe" || fail "eve cannot deactivate john.doe"
kubectl --as=johndoe apply --dry-run=server -f "$W/other-deactivated.yaml" >/dev/null && pass "johndoe can deactivate jane.doe" || fail "johndoe cannot deactivate jane.doe"
expect "$(kubectl get validatingadmissionpolicy -o json | jq '[.items[] | select(.status.typeChecking.expressionWarnings != null)] | length')" "0" "the policies have no type-checking warnings"
kubectl --as=mariorossi apply --dry-run=server -f "$W/self-active.yaml" >/dev/null && pass "a person can have their own UserLifecycle that is Active" || fail "mario cannot create his own Active UserLifecycle"
# The probe users are not part of the rest of the run: a binding that names mario (and others) would be a shared binding of his.
kubectl delete clusterrolebinding,clusterrole probe-namespaces >/dev/null

step "7. (proof 7) mario is Active again, then deactivated a second time"
setstate mario-rossi Active
waitFor 60 sh -c '[ "$(kubectl get userlifecycle mario-rossi -o jsonpath={.status.phase})" = Active ]' && pass "mario-rossi is Active" || fail "phase: $(kubectl get userlifecycle mario-rossi -o jsonpath={.status.phase})"
expect "$(marked mariorossi)" "0" "the mark is off mario's namespaces"
expect "$(kubectl get ns person-mario-a -o jsonpath='{.metadata.annotations.example\.com/tenant-username}')" "mariorossi" "the owner annotation is where it was"
expect "$(gr mario-rossi status)" "" "GrantsRemoved is gone"
expect "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.leftTotal}{.status.grantsRemovedObservedGeneration}{.status.deactivatedAt}{.status.deprovisionedAt}{.status.accessEndsBy}')" "" "leftTotal, grantsRemovedObservedGeneration, deactivatedAt, deprovisionedAt and accessEndsBy are gone"
expect "$(enabled mariorossi)" "true" "mario's account is enabled again"
for _ in $(seq 1 20); do [ "$(nrec access.mark.remove mariorossi)" -ge 2 ] && break; sleep 2; done
expect "$(nrec access.mark.remove mariorossi)" "2" "OTLP: two access.mark.remove records for mario"
# The stand-in (the owner of such bindings) makes them again for a person who is Active: they are not restored by this controller.
waitFor 30 sh -c '[ "$(kubectl get rolebinding -n person-mario-a -o name | grep -c generated)" -ge 2 ]' && pass "whoever makes the bindings makes them again for an Active person" || fail "no binding made for the Active person"
nap 12
expect "$(count_bindings mariorossi)" "5" "the controller deletes none of them while mario is Active"
nap 5
setstate mario-rossi Deactivated
waitMain 450 sh -c '[ "$(kubectl get userlifecycle mario-rossi -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].status}")" = True ]' && pass "the second deactivation: GrantsRemoved is True again" || { fail "second deactivation: $(gr mario-rossi reason)"; diagnose; }
expect "$(count_bindings mariorossi)" "0" "no binding of mario after the second deactivation"
[ "$(kubectl get userlifecycle mario-rossi -o jsonpath='{.status.deactivatedAt}')" != "$DEACT1" ] && pass "the second deactivation has its own deactivatedAt" || fail "deactivatedAt is the first one"
for _ in $(seq 1 20); do [ "$(nrec access.mark.set mariorossi)" -ge 4 ] && break; sleep 2; done
expect "$(nrec access.mark.set mariorossi)" "4" "OTLP: four access.mark.set records for mario over two deactivations (not one per pass)"

step "8. (proof 4) A binding that names elena and a colleague"
SHARED_RV="$(kubectl -n tenant-a get rolebinding team -o jsonpath='{.metadata.resourceVersion}')"
ul elena-riva elenariva Deactivated | kubectl apply -f - >/dev/null
waitMain 450 sh -c '[ "$(kubectl get userlifecycle elena-riva -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].reason}")" = SharedBindings ]' && pass "GrantsRemoved is False, SharedBindings" || { fail "elena: $(gr elena-riva status)/$(gr elena-riva reason)"; diagnose; }
expect "$(kubectl -n tenant-a get rolebinding team -o jsonpath='{.metadata.resourceVersion}')" "$SHARED_RV" "the shared binding was not written (same resourceVersion)"
expect "$(kubectl -n tenant-a get rolebinding team -o jsonpath='{.subjects[*].name}')" "elenariva colleague" "both subjects are still in it"
expect "$(kubectl auth can-i list pods -n tenant-a --as=colleague)" "yes" "the colleague keeps their access"
expect "$(kubectl get userlifecycle elena-riva -o jsonpath='{.status.left[0].kind}/{.status.left[0].namespace}/{.status.left[0].name}/{.status.left[0].reason}/{.status.leftTotal}')" "RoleBinding/tenant-a/team/Shared/1" "status.left names the binding, reason Shared"
expect "$(count_bindings elenariva)" "1" "the only binding left that names elena is the shared one"
nap 40
expect "$(gr elena-riva status)" "False" "GrantsRemoved stays False while the shared binding is there (40 s later)"
kubectl -n tenant-a patch rolebinding team --type json -p '[{"op":"remove","path":"/subjects/0"}]' >/dev/null
waitMain 450 sh -c '[ "$(kubectl get userlifecycle elena-riva -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].status}")" = True ]' && pass "an administrator took elena out: GrantsRemoved is True" || { fail "elena after the edit: $(gr elena-riva reason)"; diagnose; }
expect "$(kubectl auth can-i list pods -n tenant-a --as=colleague)" "yes" "the colleague still has their access"

step "8b. A username that is not in authn's form (a dot), authn not asked: nothing is reported as done"
# The names are not certain here, so no namespace is marked and the stand-in keeps making bindings; the controller still deletes what
# names the person, at every pass, and says NameNotMapped. Never True.
ul anna-bianchi anna.bianchi Deactivated | kubectl apply -f - >/dev/null
waitFor 60 sh -c '[ "$(kubectl get userlifecycle anna-bianchi -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].reason}")" = NameNotMapped ]' && pass "anna.bianchi: GrantsRemoved is False, NameNotMapped" || fail "anna: $(gr anna-bianchi status)/$(gr anna-bianchi reason)"
waitFor 60 sh -c '! kubectl -n tenant-a get rolebinding anna-by-hand' && pass "the binding made by hand under that name is deleted all the same" || fail "the binding of anna made by hand is still there"
TRUE_SEEN=0
for _ in $(seq 1 15); do
  [ "$(gr anna-bianchi status)" = True ] && TRUE_SEEN=1
  nap 5
done
expect "$TRUE_SEEN" "0" "GrantsRemoved was never True for 75 s for a name that is not in authn's form"
expect "$(gr anna-bianchi status)/$(gr anna-bianchi reason)" "False/NameNotMapped" "it still says NameNotMapped"
expect "$(marked anna.bianchi)" "0" "no namespace of anna was marked"

step "9. (proof 2, negative control) the mark is switched off: GrantsRemoved is never True"
values false > "$W/values-off.yaml"
helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/values-off.yaml" --wait --timeout 5m > "$W/h-off.log" 2>&1 \
  && pass "the controller is upgraded with the mark off" || { fail "upgrade with the mark off"; cat "$W/h-off.log"; diagnose; exit 1; }
ul sara-gialli saragialli Deactivated | kubectl apply -f - >/dev/null
TRUE_SEEN=0
for _ in $(seq 1 15); do
  [ "$(gr sara-gialli status)" = True ] && TRUE_SEEN=1
  sleep 5
done
expect "$TRUE_SEEN" "0" "GrantsRemoved was never True for 75 s without the mark"
expect "$(gr sara-gialli status)" "False" "it is False (inside the ten minutes after the disabling it says Working)"
waitFor 330 sh -c '[ "$(kubectl get userlifecycle sara-gialli -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].reason}")" = Limited ]' && pass "after the ten minutes it says Limited" || fail "sara after the window: $(gr sara-gialli status)/$(gr sara-gialli reason)"
expect "$(gr sara-gialli status)" "False" "and it is still False"
expect "$(marked saragialli)" "0" "no namespace was marked"
# Limited says limitedByConfig, so that an alert can leave out what the settings chose. The one exception: grants that came back after they were deleted. The
# person has access then, and the alert must see the line. Sara is that case (the mark is off and the stand-in makes the bindings again), everybody else is not.
SARA_UID="$(kubectl get userlifecycle sara-gialli -o jsonpath='{.metadata.uid}')"
kubectl -n krateo-system logs deploy/identity-lifecycle-controller --tail=-1 2>/dev/null | grep 'grants not removed' | grep '"reason":"Limited"' > "$W/limited.txt" || true
[ -n "$SARA_UID" ] && pass "sara's object has a uid" || fail "sara's object has no uid"
expect "$([ "$(grep -vc "$SARA_UID" "$W/limited.txt")" -gt 0 ] && echo some)" "some" "there are Limited lines of people whose grants stayed away"
expect "$(grep -v "$SARA_UID" "$W/limited.txt" | grep -vc 'limitedByConfig')" "0" "each of those lines says limitedByConfig"
expect "$([ "$(grep "$SARA_UID" "$W/limited.txt" | grep -vc 'limitedByConfig')" -gt 0 ] && echo some)" "some" "a Limited line of the person whose grants came back does not say it: the alert sees the line"

step "10. TLS for internal connections, an option: a CA bundle for the calls to Keycloak (identityProvider.caBundle)"
# The same Keycloak (its realm is in its memory) behind a TLS front whose certificate is signed by a CA made here. A person is deactivated
# through the https address: first WITHOUT the bundle (the counter-check: the system roots do not trust that CA, nothing reaches Keycloak),
# then with it (the account is disabled, over a verified connection).
openssl ecparam -name prime256v1 -genkey -noout -out "$W/ca.key" 2>/dev/null
openssl req -x509 -new -key "$W/ca.key" -sha256 -days 2 -subj "/CN=e2e-internal-ca" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -out "$W/ca.crt" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$W/tls.key" 2>/dev/null
openssl req -new -key "$W/tls.key" -subj "/CN=keycloak-tls.idp.svc" -out "$W/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:keycloak-tls.idp.svc,DNS:keycloak-tls.idp.svc.cluster.local\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > "$W/ext.cnf"
openssl x509 -req -in "$W/tls.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 2 -sha256 -extfile "$W/ext.cnf" -out "$W/tls.crt" 2>/dev/null
[ -s "$W/tls.crt" ] && pass "a CA and a certificate signed by it were made" || { fail "the certificate was not made"; exit 1; }
kubectl -n idp create secret generic keycloak-tls --from-file=tls.crt="$W/tls.crt" --from-file=tls.key="$W/tls.key" >/dev/null
kubectl -n krateo-system create configmap platform-ca --from-file=ca.crt="$W/ca.crt" >/dev/null
kubectl -n idp apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ConfigMap
metadata: {name: keycloak-tls-conf}
data:
  default.conf: |
    server {
      listen 8443 ssl;
      ssl_certificate /tls/tls.crt;
      ssl_certificate_key /tls/tls.key;
      location / {
        proxy_pass http://keycloak.idp.svc:8080;
        proxy_set_header Host keycloak.idp.svc:8080;
        proxy_set_header X-Forwarded-Proto https;
      }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak-tls}
spec:
  selector: {matchLabels: {app: keycloak-tls}}
  template:
    metadata: {labels: {app: keycloak-tls}}
    spec:
      volumes:
        - {name: tls, secret: {secretName: keycloak-tls}}
        - {name: conf, configMap: {name: keycloak-tls-conf}}
      containers:
        - name: nginx
          image: ${NGINX_IMAGE:-nginx:1.27-alpine}
          ports: [{containerPort: 8443}]
          volumeMounts:
            - {name: tls, mountPath: /tls, readOnly: true}
            - {name: conf, mountPath: /etc/nginx/conf.d}
---
apiVersion: v1
kind: Service
metadata: {name: keycloak-tls}
spec: {selector: {app: keycloak-tls}, ports: [{port: 8443, targetPort: 8443}]}
EOF
command kubectl -n idp rollout status deploy/keycloak-tls --timeout=300s >/dev/null && pass "the TLS front is up" || { fail "the TLS front"; kubectl -n idp describe pods -l app=keycloak-tls 2>&1 | tail -20; exit 1; }
A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"tlsperson\",\"enabled\":true,\"email\":\"tlsperson@example.invalid\",\"emailVerified\":true}"
expect "$(enabled tlsperson)" "true" "tlsperson exists and is enabled"
tls_requests() { kubectl -n idp logs deploy/keycloak-tls 2>/dev/null | grep -c 'openid-connect/token' || true; }
synced() { kubectl get userlifecycle "$1" -o json | jq -r '[.status.conditions[]? | select(.type == "Synced") | .message] | join(" ")'; }
ulat() { ul "$1" "$2" "$3" | sed "s#baseURL: http://keycloak.idp.svc:8080#baseURL: https://keycloak-tls.idp.svc:8443#"; }
ulat tls-person tlsperson Deactivated | kubectl apply -f - >/dev/null
nap 45
expect "$(enabled tlsperson)" "true" "COUNTER-CHECK: without the bundle the account is not touched (the system roots do not trust the CA)"
expect "$(tls_requests)" "0" "COUNTER-CHECK: no request reached Keycloak through the front (the handshake failed)"
expect "$(synced tls-person | grep -c 'x509')" "1" "COUNTER-CHECK: the condition says the certificate is not trusted"
values false > "$W/values-ca.yaml"
helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/values-ca.yaml" --set identityProvider.caBundle.configMap=platform-ca --wait --timeout 5m > "$W/h-ca.log" 2>&1 \
  && pass "the controller is upgraded with identityProvider.caBundle" || { fail "upgrade with the CA bundle"; cat "$W/h-ca.log"; diagnose; exit 1; }
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o json | jq -r '[.spec.template.spec.containers[0].env[] | select(.name == "IDENTITY_LIFECYCLE_KEYCLOAK_CA_FILE") | .value] | join("")')" "/etc/identity-lifecycle/keycloak-ca/ca.crt" "the controller is pointed at the mounted bundle"
tls_disabled() { [ "$(enabled tlsperson)" = false ]; }
waitFor 60 tls_disabled \
  && pass "WITH the bundle the account is disabled through the https address" || fail "tlsperson is still enabled: $(synced tls-person | cut -c1-300)"
expect "$([ "$(tls_requests)" -ge 1 ] && echo yes)" "yes" "the requests went through the TLS front (the front logged the token request)"
# The safe order: with the bundle on, an object whose own address is still http:// goes on working exactly as before (no refusal). A new
# person on the http address is deactivated and processed now, with the bundle already on.
A -X POST "$KC/admin/realms/c4/users" -d "{\"username\":\"httpperson\",\"enabled\":true,\"email\":\"httpperson@example.invalid\",\"emailVerified\":true}"
expect "$(enabled httpperson)" "true" "httpperson exists and is enabled"
ul http-person httpperson Deactivated | kubectl apply -f - >/dev/null
http_disabled() { [ "$(enabled httpperson)" = false ]; }
waitFor 60 http_disabled \
  && pass "WITH the bundle on, an object on the http address is still processed (the account is disabled)" || fail "httpperson is still enabled: $(synced http-person | cut -c1-300)"
expect "$(synced http-person | grep -c 'https://')" "0" "and no condition complains about the address"

if CTRL_LOGS="$(kubectl -n krateo-system logs deploy/identity-lifecycle-controller --all-containers --tail=-1 2>&1)" && [ -n "$CTRL_LOGS" ]; then
  expect "$(printf '%s\n' "$CTRL_LOGS" | grep -ci forbidden)" "0" "no Forbidden in the controller logs"
else
  fail "controller logs unreadable"
fi

echo
[ "$FAILS" -gt 0 ] && { echo "$FAILS check(s) failed"; diagnose; exit 1; }
echo "ALL PASS"
