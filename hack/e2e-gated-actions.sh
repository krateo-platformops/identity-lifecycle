#!/usr/bin/env bash
# The installer's step-up "gated actions" policy against identity-lifecycle's AccessRequest, on a
# disposable kind cluster.
#
#   usage: KUBECONFIG=<disposable kind cluster> hack/e2e-gated-actions.sh
#
# The policy objects are NOT copied here: they are what the installer chart renders
# (`helm template ... --show-only templates/gated-actions.yaml`) at the one pinned version below,
# with gatedActions.enabled=true and the identity-lifecycle entry, so a later installer change is
# tested for real. Only the VALUES (the entry that names AccessRequest and its condition) are this
# script's; the installer's own test fixture (chart/tests/gated_actions_test.yaml) carries the
# same entry.
#
# identity-lifecycle runs as in hack/e2e-accessrequest.sh (chart from this tree, Kyverno for the
# decided-by stamp, authn's mapping CRD), without Keycloak, authn or a mail relay: a Pending and a
# Rejected request reach their end state with no external call, which is all the proof needs.
#
# Proves (PASS/FAIL lines):
#   1. a caller WITHOUT krateo:loa:2 that RBAC lets patch accessrequests is refused when it changes
#      spec.decision (merge patch, as the portal sends it; and a PUT); the denial carries
#      `krateo:step-up-required acr=<acr> capability=<id>;` (acr and id read from the rendered
#      ConfigMap) and names the policy;
#   2. the same caller WITH krateo:loa:2 is allowed, and the decision persists (stamped);
#   3. a loa:2 caller without RBAC is refused by RBAC, not by the policy;
#   4. the controller's own writes go through with the policy active: finalizer, status, a
#      non-decision change to the main resource, and a request decided by a gold decider reaches its
#      end state;
#   5. a non-decision change (label, annotation) by a silver caller is allowed;
#   6. a create by a silver caller is unaffected;
#   6b. the prior-trial choice is part of the decision: changing ONLY spec.priorTrialChoice of an
#      approved request needs the same step-up (silver refused with the same denial, gold allowed and
#      stamped), and, once set, it cannot be changed again (the CRD's rule);
#   7. positive control: the binding exists and check 1's denial names the policy; negative control:
#      with gatedActions.enabled=false the same patch is allowed;
#   8. creating and deleting an AccountInvitation needs krateo:loa:2 too, by the same installer
#      template with the entry in this script (INVITE_ACTION; no installer ships it yet), while
#      service accounts are exempt, so a namespace with an invitation in it can still be deleted.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"

# ---- the pins: every version is set HERE and nowhere else ----
INSTALLER_VERSION="${INSTALLER_VERSION:-0.3.766}"   # krateo-platformops/installer chart whose gated-actions template is tested
IL_IMAGE_TAG="${IL_IMAGE_TAG:-0.7.4}"               # identity-lifecycle controller image (the chart is this tree's)
AUTHN_VERSION="${AUTHN_VERSION:-0.61.0}"            # authn-crds: the mapping CRD the chart's ServiceAccount mapping needs
KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}"  # Kyverno v1.19.2 (policies.kyverno.io/v1)
# The installer chart requires kubeVersion >= 1.36; this only lets `helm template` render it on any runner.
RENDER_KUBE_VERSION=1.36.0
# Installer source: the released chart above, OR a git commit of krateo-platformops/installer (a full sha),
# rendered from a checkout of its chart/ directory. The ref wins when both are set.
INSTALLER_REF="${INSTALLER_REF:-}"
# Where the identity-lifecycle action (capability, acr, CONDITION) comes from:
#   fixture  the entry in this script (step 0), for installer versions that ship no default entry (<= 0.3.766)
#   chart    the installer's OWN default values (componentValues.gatedActions.actions): only `enabled` and
#            `readerGroup` are set here, so the condition under test is the one the installer ships
INSTALLER_ACTIONS="${INSTALLER_ACTIONS:-fixture}"
# Whether a change of ONLY spec.priorTrialChoice by a loa:1 caller must be refused by the policy:
#   1 (default) refused with the step-up denial;  0 ADMITTED (the positive control: an installer whose condition
#   predates the choice leaves the hole open, which this test must be able to see)
EXPECT_CHOICE_GATED="${EXPECT_CHOICE_GATED:-1}"

ROOT=$(cd "$(dirname "$0")/.." && pwd)
NS=krateo-access-requests
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
trap 'rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
has() { if grep -qF -- "$2" <<<"$1"; then pass "$3"; else fail "$3 (missing '$2' in: $1)"; fi; }
hasnt() { if grep -qF -- "$2" <<<"$1"; then fail "$3 (found '$2' in: $1)"; else pass "$3"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }

diagnose() {
  echo "--- diagnostics"
  for n in krateo-system "$NS" kyverno; do
    kubectl -n "$n" get pods -o wide 2>&1 | head -12
    kubectl -n "$n" get events --sort-by=.lastTimestamp 2>&1 | tail -8
  done
  kubectl -n krateo-system logs deploy/identity-lifecycle-controller --tail=60 2>&1 | tail -60
  kubectl -n "$NS" get accessrequests -o wide 2>&1
}

# ---- callers (impersonation: the apiserver's admission sees these userInfo fields) ----
SILVER=(--as=e2e-silver --as-group=admins --as-group=krateo:loa:1)
GOLD=(--as=e2e-gold --as-group=admins --as-group=krateo:loa:1 --as-group=krateo:loa:2)
GOLD_NORBAC=(--as=e2e-gold-norbac --as-group=krateo:loa:1 --as-group=krateo:loa:2)
CTRL=(--as=system:serviceaccount:krateo-system:identity-lifecycle-controller)

ar() { kubectl -n "$NS" get accessrequest "$1" -o jsonpath="$2" 2>/dev/null; }
mkar() { # mkar <name> <username>: a well-formed Pending request, created by the cluster admin (retried: Kyverno's webhook may still be settling)
  local out i
  for i in $(seq 1 30); do
    out=$(kubectl -n "$NS" create -f - 2>&1 <<MKEOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: $1, namespace: $NS}
spec: {firstName: "Ex", lastName: "Why", email: "$1@e2e.example.invalid", company: "C", country: "IT", username: "$2",
       useCase: "u", consentProcessing: true, source: "portal", decision: "Pending"}
MKEOF
) && return 0
    sleep 2
  done
  fail "could not create AccessRequest $1: $out"; return 1
}
DECIDE='{"spec":{"decision":"Approved"}}'

# =====================================================================================
step "0. what the installer renders (nothing is hand-copied)"
# ---- THE identity-lifecycle ENTRY: one block. It is the entry of the installer's own test fixture
# (chart/tests/gated_actions_test.yaml); it switches to the chart's default values once an installer
# version that ships the identity-lifecycle entry is published. ----
cat > "$W/installer-on.yaml" <<'INSTEOF'
bootstrap:
  coreProvider:
    enabled: false
componentValues:
  gatedActions:
    enabled: true
    readerGroup: krateo:signed-in
    actions:
      - capability: identity-lifecycle.access-request.decide
        acr: gold
        label: Approve or reject an access request
        match:
          group: identity.krateo.io
          resource: accessrequests
          verbs:
            - update
            - patch
          apiVersions:
            - v1alpha1
          namespaces:
            - krateo-access-requests
        # The decision is the approval AND its prior-trial choice (spec.priorTrialChoice): a change of either is gated.
        condition: "request.operation == 'UPDATE' && ((has(object.spec.decision) ? string(object.spec.decision) : 'Pending') != (has(oldObject.spec.decision) ? string(oldObject.spec.decision) : 'Pending') || (has(object.spec.priorTrialChoice) ? string(object.spec.priorTrialChoice) : '') != (has(oldObject.spec.priorTrialChoice) ? string(oldObject.spec.priorTrialChoice) : ''))"
INSTEOF
if [ "$INSTALLER_ACTIONS" = chart ]; then
  cat > "$W/installer-on.yaml" <<'INSTEOF'
bootstrap:
  coreProvider:
    enabled: false
componentValues:
  gatedActions:
    enabled: true
    readerGroup: krateo:signed-in
INSTEOF
fi
sed 's/enabled: true/enabled: false/' "$W/installer-on.yaml" > "$W/installer-off.yaml"
# ---- THE AccountInvitation ENTRY, for the installer's list. A DELETE has no `object`, so the condition reads
# only the caller. Service accounts are exempt: the namespace controller and the garbage collector delete
# invitations when their namespace or a foreground deletion goes, and can never step up (identity-lifecycle's
# own admission refuses a service account's create). Where the controller manager runs without
# per-controller service accounts, it deletes as system:kube-controller-manager. ----
cat > "$W/installer-invite.yaml" <<'INSTEOF'
bootstrap:
  coreProvider:
    enabled: false
componentValues:
  gatedActions:
    enabled: true
    readerGroup: krateo:signed-in
    actions:
      - capability: identity-lifecycle.account-invitation.write
        acr: gold
        label: Inviting a person or withdrawing an invitation
        match:
          group: identity.krateo.io
          resource: accountinvitations
          verbs:
            - create
            - delete
          apiVersions:
            - v1alpha1
        condition: "!request.userInfo.username.startsWith('system:serviceaccount:') && request.userInfo.username != 'system:kube-controller-manager'"
INSTEOF
if [ -n "$INSTALLER_REF" ]; then
  git init -q "$W/installer" && git -C "$W/installer" remote add origin https://github.com/krateo-platformops/installer \
    && git -C "$W/installer" fetch -q --depth 1 origin "$INSTALLER_REF" && git -C "$W/installer" checkout -q --detach FETCH_HEAD \
    && [ "$(git -C "$W/installer" rev-parse HEAD)" = "$INSTALLER_REF" ] \
    && pass "installer chart checked out at $INSTALLER_REF" || { fail "cannot check out installer $INSTALLER_REF (a full sha is required)"; exit 1; }
  # the repo's Chart.yaml carries a release-time placeholder version, which helm refuses; render-only stamp
  sed -i.bak 's/CHART_VERSION/0.0.0-ref/g' "$W/installer/chart/Chart.yaml"
  # and its subchart dependencies (core-provider, ...) are not in a checkout; the gated-actions template uses none
  python3 -I -c 'import re,sys; p=sys.argv[1]; t=open(p).read(); open(p,"w").write(re.sub(r"(?m)^dependencies:.*?(?=^[A-Za-z_][A-Za-z0-9_]*:|\Z)", "", t, flags=re.S))' "$W/installer/chart/Chart.yaml"
  INSTALLER_SRC="$W/installer/chart"; INSTALLER_WHAT="git $INSTALLER_REF"
else
  INSTALLER_SRC="oci://ghcr.io/krateo-platformops/charts/installer --version $INSTALLER_VERSION"; INSTALLER_WHAT="release $INSTALLER_VERSION"
fi
render() { helm template installer $INSTALLER_SRC \
  --kube-version "$RENDER_KUBE_VERSION" -f "$1" --show-only templates/gated-actions.yaml; }
render "$W/installer-on.yaml" > "$W/gated-on.yaml" 2> "$W/render-on.err" \
  && pass "installer ($INSTALLER_WHAT) renders the gated-actions template (enabled=true)" \
  || { fail "render enabled=true"; cat "$W/render-on.err"; exit 1; }
render "$W/installer-invite.yaml" > "$W/gated-invite.yaml" 2> "$W/render-invite.err" \
  && pass "the installer renders the AccountInvitation entry" || { fail "render the AccountInvitation entry"; cat "$W/render-invite.err"; exit 1; }
grep -q 'reason: Forbidden' "$W/gated-on.yaml" && pass "rendered policy carries reason: Forbidden" || fail "rendered policy has no reason: Forbidden"
for k in ValidatingAdmissionPolicy ValidatingAdmissionPolicyBinding ConfigMap; do
  grep -q "^kind: $k\$" "$W/gated-on.yaml" && pass "rendered: $k" || fail "rendered: no $k"
done
off=$(render "$W/installer-off.yaml" 2>&1); offrc=$?
if [ "$offrc" -ne 0 ] && ! grep -q 'could not find template' <<<"$off"; then fail "render enabled=false failed for another reason: $off"
elif grep -q 'ValidatingAdmissionPolicy' <<<"$off"; then fail "enabled=false still renders a policy"
else pass "installer ($INSTALLER_WHAT) renders no policy with enabled=false"; fi
echo "  rendered policy:"; sed -n '/^kind: ValidatingAdmissionPolicy$/,/^---$/p' "$W/gated-on.yaml" | sed 's/^/    /'

# =====================================================================================
step "1. Kyverno $KYVERNO_CHART_VERSION, authn-crds $AUTHN_VERSION, identity-lifecycle (chart from this tree, image $IL_IMAGE_TAG)"
kubectl create ns krateo-system >/dev/null 2>&1
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" \
  -n kyverno --create-namespace --wait --timeout 10m > "$W/kyverno.log" 2>&1 \
  && pass "kyverno installed" || { fail "kyverno install"; tail -20 "$W/kyverno.log"; diagnose; exit 1; }
helm install authn-crds oci://ghcr.io/krateo-platformops/charts/authn-crds --version "$AUTHN_VERSION" -n krateo-system --wait > "$W/authn-crds.log" 2>&1 \
  && pass "authn-crds installed" || { fail "authn-crds"; cat "$W/authn-crds.log"; exit 1; }
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
helm install il-crds "$W/identity-lifecycle-crds" -n krateo-system --wait > "$W/crds.log" 2>&1 \
  && pass "identity-lifecycle-crds installed" || { fail "CRD chart"; cat "$W/crds.log"; exit 1; }
# The identity provider is never reached (nothing here is Approved against it); the Secret only has to exist.
openssl rand -hex 16 | tr -d '\n' | kubectl -n krateo-system create secret generic ilc-secret --from-file=secret=/dev/stdin >/dev/null
cat > "$W/il-values.yaml" <<VALEOF
# This run does not join anyone: an AccessRequest approved against the identity provider joins its group through a
# GroupMembership, which needs the KOG configurationRef to render. keycloak-config-kog is not installed here (the
# GroupMembership controller waits for its kind), and nothing here is approved against a membership.
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
image:
  tag: "$IL_IMAGE_TAG"
controller:
  pollInterval: 15s
accountInvitation:
  enabled: true
accessRequest:
  enabled: true
  namespace: $NS
  # No stored-requests quota (0 renders none), ONLY because the gate under test is orthogonal to it: with the
  # quota, every create is refused ("status unknown for quota") for about 5 minutes after install. That is a
  # product bug, tracked in https://github.com/krateo-platformops/identity-lifecycle/issues/80 ; drop this
  # line when it is fixed.
  maxStoredRequests: 0
  keycloak:
    url: http://keycloak.invalid:8080
    realm: krateo
    issuer: http://keycloak.invalid:8080/realms/krateo
    clientId: identity-lifecycle
    clientSecretRef:
      name: ilc-secret
      key: secret
  authn:
    url: http://authn-internal.krateo-system.svc.cluster.local:8090
    namespace: krateo-system
  confirmation:
    linkBaseUrl: https://portal.invalid/request-access/confirm
  smtp:
    mode: plain
    host: smtp.invalid
    port: 1025
    mailbox: noreply@e2e.example.invalid
VALEOF
helm install il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 \
  && pass "identity-lifecycle installed" || { fail "chart install"; cat "$W/il.log"; diagnose; exit 1; }
for k in namespacedmutatingpolicy namespacedvalidatingpolicy; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
    && pass "$k ready" || fail "$k not ready"
done
# Fixture RBAC for check 6 only: the intake's create right, given to the silver caller.
kubectl -n "$NS" apply -f - >/dev/null <<RBACEOF
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: e2e-creator, namespace: $NS}
rules:
  - apiGroups: [identity.krateo.io]
    resources: [accessrequests]
    verbs: [create]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: e2e-creator, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: e2e-creator}
subjects:
  - {apiGroup: rbac.authorization.k8s.io, kind: User, name: e2e-silver}
RBACEOF
# Kyverno's stamp is live when a dry-run decision comes back carrying it.
mkar probe e2eprobe
stamp_live() { [ "$(kubectl -n "$NS" "${GOLD[@]}" patch accessrequest probe --type merge -p "$DECIDE" --dry-run=server \
  -o jsonpath='{.metadata.annotations.access\.krateo\.io/decided-by}' 2>/dev/null)" = e2e-gold ]; }
waitFor 60 stamp_live && pass "Kyverno stamps a decision (the decided-by chain is live)" || { fail "Kyverno stamp not live"; diagnose; }
kubectl -n "$NS" delete accessrequest probe --wait=false >/dev/null 2>&1

# =====================================================================================
step "2. apply what the installer rendered; read the capability and acr from its ConfigMap"
kubectl apply -f "$W/gated-on.yaml" >/dev/null && pass "rendered objects applied verbatim" || { fail "apply rendered"; exit 1; }
ACTIONS=$(kubectl -n krateo-system get configmap krateo-gated-actions -o jsonpath='{.data.actions\.json}')
CAP=$(jq -r '[.[] | select(.match.group=="identity.krateo.io" and .match.resource=="accessrequests")][0].capability' <<<"$ACTIONS")
ACR=$(jq -r '[.[] | select(.match.group=="identity.krateo.io" and .match.resource=="accessrequests")][0].acr' <<<"$ACTIONS")
expect "$ACR" gold "ConfigMap krateo-gated-actions: the AccessRequest action's acr"
[ -n "$CAP" ] && [ "$CAP" != null ] && pass "ConfigMap krateo-gated-actions: capability $CAP" || { fail "no capability for accessrequests in the ConfigMap"; exit 1; }
POLICY="krateo-gated-$CAP"
VAPEXPR=$(kubectl get validatingadmissionpolicy "$POLICY" -o jsonpath='{.spec.validations[0].expression}')
expect "$(grep -o "krateo:loa:[0-9]*" <<<"$VAPEXPR")" krateo:loa:2 "the policy requires group krateo:loa:2"
PREFIX="krateo:step-up-required acr=$ACR capability=$CAP;"
# the condition the cluster's policy object carries (the installer's, read back, not this script's)
VAPCOND=$(kubectl get validatingadmissionpolicy "$POLICY" -o json | jq -r '[.spec.matchConditions[]? | "matchCondition " + .name + ": " + .expression] | join("\n")')
echo "  installer source: $INSTALLER_WHAT; actions from: $INSTALLER_ACTIONS; expected choice gated: $EXPECT_CHOICE_GATED"
echo "  VAP read back from the cluster: $POLICY"; echo "$VAPCOND" | sed 's/^/    /'
echo "    validation: $VAPEXPR"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "### gated-actions e2e arm"; echo "- installer source: \`$INSTALLER_WHAT\` (actions from: $INSTALLER_ACTIONS)";
    echo "- expected: a choice-only update by a loa:1 caller is $([ "$EXPECT_CHOICE_GATED" = 1 ] && echo REFUSED || echo ADMITTED)";
    echo "- policy \`$POLICY\` read back from the cluster:"; echo '```'; echo "$VAPCOND"; echo "validation: $VAPEXPR"; echo '```'; } >> "$GITHUB_STEP_SUMMARY"
fi
echo "  policy $POLICY; denial prefix: $PREFIX"
# The policy is in force when a silver decision is refused (the apiserver picks a new policy up asynchronously).
mkar warm e2ewarm
refused() { ! kubectl -n "$NS" "${SILVER[@]}" patch accessrequest warm --type merge -p "$DECIDE" --dry-run=server >/dev/null 2>&1; }
waitFor 60 refused || echo "  (policy not yet refusing after 120s; the checks below decide)"
kubectl -n "$NS" delete accessrequest warm --wait=false >/dev/null 2>&1

# =====================================================================================
step "3. the controller under the policy: finalizer and status on a Pending request (check 4)"
mkar gated-a e2egateda
waitFor 60 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest gated-a -o jsonpath='{.metadata.finalizers[0]}')\" ]" \
  && pass "controller added its finalizer (an UPDATE of the main resource, policy active)" || { fail "no finalizer"; diagnose; }
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest gated-a -o jsonpath='{.status.phase}')\" = Pending ]" \
  && pass "controller wrote status.phase=Pending (status update, policy active)" || { fail "no status: $(ar gated-a '{.status}')"; diagnose; }
expect "$(ar gated-a '{.status.conditions[?(@.type=="Ready")].reason}')" AwaitingDecision "request reconciled to its end state (Ready=AwaitingDecision)"
out=$(kubectl -n "$NS" "${CTRL[@]}" get accessrequest gated-a -o json | jq '.metadata.annotations["e2e.krateo.io/controller-touch"]="1"' | kubectl -n "$NS" "${CTRL[@]}" replace -f - 2>&1)
expect "$(ar gated-a '{.metadata.annotations.e2e\.krateo\.io/controller-touch}')" 1 "controller SA: a non-decision UPDATE of the main resource is allowed ($out)"

step "4. check 1: silver, with RBAC, cannot change spec.decision"
out=$(kubectl -n "$NS" "${SILVER[@]}" patch accessrequest gated-a --type merge -p "$DECIDE" -v=6 2>&1); rc=$?
[ "$rc" -ne 0 ] && pass "merge patch of spec.decision by silver is refused" || fail "silver decision patch was ALLOWED"
has "$out" "$PREFIX" "the denial CONTAINS '$PREFIX'"
has "$out" "ValidatingAdmissionPolicy '$POLICY'" "the denial names the policy $POLICY (positive control)"
CODE=$(grep -o 'status="[0-9]*' <<<"$out" | tail -1 | tr -dc '0-9')
echo "  INFO  apiserver answer: status=$CODE; message: $(grep -v '^I[0-9]' <<<"$out" | head -1 | cut -c1-300)"
# THE CONTRACT with the portal: the refusal is HTTP 403 Forbidden (the policy carries `reason: Forbidden`).
expect "$CODE" 403 "the refusal is HTTP 403 Forbidden (the contract the portal reads)"
has "$out" "Error from server (Forbidden)" "the Status reason is Forbidden"
expect "$(ar gated-a '{.spec.decision}')" Pending "decision unchanged after the refusal"
expect "$(ar gated-a '{.metadata.annotations.access\.krateo\.io/decided-by}')" "" "no decided-by stamp written by the refused patch"
out=$(kubectl -n "$NS" "${SILVER[@]}" get accessrequest gated-a -o json | jq '.spec.decision="Approved"' | kubectl -n "$NS" "${SILVER[@]}" replace -f - 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then has "$out" "$PREFIX" "a PUT (replace) of spec.decision by silver is refused the same way"; else fail "silver PUT was ALLOWED"; fi
expect "$(ar gated-a '{.spec.decision}')" Pending "decision still Pending"

step "4b. server dry-run: the policy runs on it (the safe check for a live cluster)"
out=$(kubectl -n "$NS" "${SILVER[@]}" patch accessrequest gated-a --type merge -p "$DECIDE" --dry-run=server 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then has "$out" "$PREFIX" "dry-run by a loa:1 decider is refused by the policy"; else fail "dry-run by a loa:1 decider was ALLOWED"; fi
out=$(kubectl -n "$NS" "${GOLD[@]}" patch accessrequest gated-a --type merge -p "$DECIDE" --dry-run=server 2>&1) \
  && pass "dry-run by a loa:2 decider is allowed" || fail "dry-run by a loa:2 decider refused: $out"
expect "$(ar gated-a '{.spec.decision}')" Pending "dry-runs wrote nothing"

step "5. check 5: a non-decision change by silver is allowed"
out=$(kubectl -n "$NS" "${SILVER[@]}" label accessrequest gated-a e2e-proof=1 --overwrite 2>&1) \
  && pass "silver: label change allowed" || fail "silver label refused: $out"
out=$(kubectl -n "$NS" "${SILVER[@]}" annotate accessrequest gated-a e2e.krateo.io/note=x --overwrite 2>&1) \
  && pass "silver: annotation change allowed" || fail "silver annotation refused: $out"
expect "$(ar gated-a '{.metadata.labels.e2e-proof}')" 1 "the label persisted"

step "6. check 3: a loa:2 caller without RBAC is refused by RBAC, not by the policy"
out=$(kubectl -n "$NS" "${GOLD_NORBAC[@]}" patch accessrequest gated-a --type merge -p "$DECIDE" 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then pass "loa:2 without RBAC: refused"; else fail "loa:2 without RBAC was ALLOWED"; fi
has "$out" 'User "e2e-gold-norbac" cannot' "  Forbidden by RBAC (the apiserver's own RBAC answer)"
expect "$(kubectl -n "$NS" "${GOLD_NORBAC[@]}" auth can-i patch accessrequests.identity.krateo.io 2>&1)" no "  RBAC: that caller cannot patch accessrequests"
hasnt "$out" ValidatingAdmissionPolicy "  and not by the policy"
expect "$(ar gated-a '{.spec.decision}')" Pending "decision unchanged"

step "7. check 2: the same silver caller WITH krateo:loa:2 is allowed, and the decision persists"
out=$(kubectl -n "$NS" "${GOLD[@]}" patch accessrequest gated-a --type merge -p "$DECIDE" 2>&1) \
  && pass "gold: merge patch of spec.decision allowed" || fail "gold decision refused: $out"
expect "$(ar gated-a '{.spec.decision}')" Approved "the decision persisted"
expect "$(ar gated-a '{.metadata.annotations.access\.krateo\.io/decided-by}/{.metadata.annotations.access\.krateo\.io/decided-value}')" e2e-gold/Approved "Kyverno stamped the gold caller and the decision"

step "7b. the prior-trial choice is gated like the decision (EXPECT_CHOICE_GATED=$EXPECT_CHOICE_GATED)"
CHOOSE='{"spec":{"priorTrialChoice":"newTrial"}}'
# the request is Approved (7) and has no choice yet, so IL's own CEL admits a first choice from anyone RBAC lets patch:
# the only possible refuser of the silver patch below is the installer's policy.
out=$(kubectl -n "$NS" "${SILVER[@]}" patch accessrequest gated-a --type merge -p "$CHOOSE" -v=6 2>&1); rc=$?
CODE=$(grep -o 'status="[0-9]*' <<<"$out" | tail -1 | tr -dc '0-9')
echo "  INFO  silver choice-only patch: rc=$rc http=$CODE; $(grep -v '^I[0-9]' <<<"$out" | head -1 | cut -c1-400)"
if [ "$EXPECT_CHOICE_GATED" = 1 ]; then
  [ "$rc" -ne 0 ] && pass "silver: a change of ONLY spec.priorTrialChoice is refused" || fail "silver choice patch was ALLOWED"
  has "$out" "$PREFIX" "the choice denial carries the step-up marker"
  has "$out" "ValidatingAdmissionPolicy '$POLICY'" "the choice denial names the policy (so only the VAP refused it)"
  expect "$CODE" 403 "the choice refusal is HTTP 403"
  has "$out" "Error from server (Forbidden)" "the choice refusal's Status reason is Forbidden"
  expect "$(ar gated-a '{.spec.priorTrialChoice}')" "" "choice unchanged after the refusal"
  out=$(kubectl -n "$NS" "${GOLD[@]}" patch accessrequest gated-a --type merge -p "$CHOOSE" -v=6 2>&1); rc=$?
  echo "  INFO  gold choice-only patch: rc=$rc http=$(grep -o 'status="[0-9]*' <<<"$out" | tail -1 | tr -dc '0-9'); $(grep -v '^I[0-9]' <<<"$out" | head -1 | cut -c1-300)"
  [ "$rc" -eq 0 ] && pass "gold: setting spec.priorTrialChoice allowed" || fail "gold choice refused: $out"
  expect "$(ar gated-a '{.spec.priorTrialChoice}')" newTrial "the choice persisted"
  expect "$(ar gated-a '{.metadata.annotations.access\.krateo\.io/decided-by}/{.metadata.annotations.access\.krateo\.io/decided-value}')" e2e-gold/Approved "the choice is stamped like the decision"
else
  [ "$rc" -eq 0 ] && pass "POSITIVE CONTROL: silver's choice-only patch is ADMITTED by this installer's policy (the hole is visible to this test)" \
    || fail "positive control: the choice-only patch was refused (a different refuser?): $out"
  hasnt "$out" "krateo:step-up-required" "positive control: no step-up denial"
  expect "$(ar gated-a '{.spec.priorTrialChoice}')" newTrial "positive control: the unprivileged choice persisted"
  echo "  INFO  stamp after the ungated choice: $(ar gated-a '{.metadata.annotations.access\.krateo\.io/decided-by}')"
fi
out=$(kubectl -n "$NS" "${GOLD[@]}" patch accessrequest gated-a --type merge -p '{"spec":{"priorTrialChoice":"standard"}}' 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then has "$out" "cannot be changed or removed" "once set, the choice cannot be changed, even by gold"; else fail "a set choice was changed"; fi
expect "$(ar gated-a '{.spec.priorTrialChoice}')" newTrial "choice still newTrial"

step "8. check 4: a request decided by a gold decider reaches its end state through the controller"
mkar gated-r e2egatedr
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest gated-r -o jsonpath='{.status.phase}')\" = Pending ]" || fail "gated-r never reached Pending"
kubectl -n "$NS" "${GOLD[@]}" patch accessrequest gated-r --type merge -p '{"spec":{"decision":"Rejected"}}' >/dev/null 2>&1 \
  && pass "gold rejects gated-r" || fail "gold reject refused"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest gated-r -o jsonpath='{.status.phase}')\" = Rejected ]" \
  && pass "controller reconciled gated-r to Rejected (status written under the policy)" || { fail "gated-r phase: $(ar gated-r '{.status}')"; diagnose; }
expect "$(ar gated-r '{.status.decidedBy}')" e2e-gold "status.decidedBy is the gold caller"
expect "$(ar gated-r '{.status.conditions[?(@.type=="Ready")].status}')" True "Ready=True (rejected; nothing written to the identity provider)"
logs=$(kubectl -n krateo-system logs deploy/identity-lifecycle-controller 2>&1)
hasnt "$logs" "krateo:step-up-required" "the controller's log has no step-up denial"
hasnt "$logs" "denied request" "the controller's log has no admission denial"

step "9. check 6: a create by silver is unaffected"
out=$(kubectl -n "$NS" "${SILVER[@]}" create -f - 2>&1 <<CREOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: gated-c, namespace: $NS}
spec: {firstName: "Ex", lastName: "Why", email: "gated-c@e2e.example.invalid", company: "C", country: "IT", username: "e2egatedc",
       useCase: "u", consentProcessing: true, source: "portal", decision: "Pending"}
CREOF
) && pass "silver: create of a new AccessRequest allowed" || fail "silver create refused: $out"

step "10. check 7: positive control (the binding) and negative control (gatedActions.enabled=false)"
expect "$(kubectl get validatingadmissionpolicybinding "$POLICY" -o jsonpath='{.spec.policyName}/{.spec.validationActions[0]}')" "$POLICY/Deny" "the binding exists: policy $POLICY, action Deny"
mkar gated-n e2egatedn
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest gated-n -o jsonpath='{.status.phase}')\" = Pending ]" || fail "gated-n never reached Pending"
# gatedActions.enabled=false renders nothing (step 0), so the release's objects are gone: what a helm upgrade to it does.
kubectl delete -f "$W/gated-on.yaml" >/dev/null && pass "the rendered objects removed (enabled=false)" || fail "delete rendered"
allowed() { kubectl -n "$NS" "${SILVER[@]}" patch accessrequest gated-n --type merge -p "$DECIDE" >/dev/null 2>&1; }
waitFor 60 allowed && pass "negative control: check 1's same patch is ALLOWED without the policy" || { fail "negative control: still refused"; diagnose; }
expect "$(ar gated-n '{.spec.decision}')" Approved "negative control: the decision persisted"

step "11. check 8: inviting a person and withdrawing need the second factor"
invite() { # invite <username> <caller flags...>
  local u=$1; shift
  kubectl -n "$NS" "$@" create -f - 2>&1 <<INVEOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccountInvitation
metadata: {name: $u, namespace: $NS}
spec: {username: $u, email: "$u@e2e.example.invalid", firstName: "Ex", lastName: "Why"}
INVEOF
}
withdraw() { local u=$1; shift; kubectl -n "$NS" "$@" delete accountinvitation "$u" --timeout=60s 2>&1; }
GOLD_USER=(--as=e2e-gold-user --as-group=users --as-group=krateo:loa:1 --as-group=krateo:loa:2)
IPREFIX="krateo:step-up-required acr=gold capability=identity-lifecycle.account-invitation.write;"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get namespacedvalidatingpolicy identity-lifecycle-account-invitation -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
  && pass "the invitation policy is ready" || fail "the invitation policy is not ready"
ungated() { invite before "${SILVER[@]}" | grep -q created; }
waitFor 60 ungated && pass "positive control: without the gate, silver invites" || { fail "silver cannot invite without the gate"; invite before "${SILVER[@]}"; }
kubectl apply -f "$W/gated-invite.yaml" >/dev/null && pass "the gate applied as the installer renders it" || fail "apply the invitation gate"
igated() { invite warm "${SILVER[@]}" --dry-run=server | grep -qF "$IPREFIX"; }
waitFor 60 igated || echo "  (not yet refusing after 120s; the checks below decide)"
has "$(invite inv-a "${SILVER[@]}")" "$IPREFIX" "silver: inviting is refused with the step-up marker"
has "$(invite inv-a "${GOLD[@]}")" "created" "gold: the same invitation is created"
has "$(withdraw inv-a "${SILVER[@]}")" "$IPREFIX" "silver: withdrawing is refused with the step-up marker"
has "$(withdraw inv-a "${GOLD[@]}")" "deleted" "gold: withdrawing works"
has "$(kubectl -n "$NS" "${SILVER[@]}" annotate accountinvitation before access.krateo.io/resend=1 2>&1)" "annotated" "silver: asking for the mail again needs no second factor"
has "$(invite inv-b "${GOLD_USER[@]}")" 'User "e2e-gold-user" cannot create' "somebody who is no administrator is refused by RBAC, second factor or not"
out=$(invite inv-b --as=e2e-user --as-group=users --as-group=krateo:loa:1)
has "$out" 'User "e2e-user" cannot create' "and without the second factor as well"
invite inv-c "${GOLD[@]}" >/dev/null; invite inv-d "${GOLD[@]}" >/dev/null
n=$(kubectl -n "$NS" get accountinvitations --no-headers 2>/dev/null | wc -l | tr -d ' '); expect "$n" 3 "three invitations are in the namespace"
# The AccessRequests of the checks above are not what is tested here, and the old controller image cannot take its
# finalizer off a request with a priorTrialChoice (it drops the field it does not know), so they are cleared by hand.
kubectl -n "$NS" delete accessrequests --all --wait=false >/dev/null 2>&1
for a in $(kubectl -n "$NS" get accessrequests -o name); do kubectl -n "$NS" patch "$a" --type merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1; done
expect "$(kubectl -n "$NS" get accessrequests --no-headers 2>/dev/null | wc -l | tr -d ' ')" 0 "no AccessRequest is left to hold the namespace"
kubectl delete ns "$NS" --timeout=120s >/dev/null 2>&1 && pass "with the gate on, the namespace and its invitations are deleted" \
  || { fail "the namespace hangs"; kubectl get ns "$NS" -o jsonpath='{.status.conditions}'; echo; }

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED"; diagnose; exit 1; fi
