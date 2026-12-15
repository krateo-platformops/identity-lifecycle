# The UPGRADE arm of hack/e2e-accessrequest.sh. Sourced by it, never run alone: it needs the setup the script
# has built by then (Keycloak, the SMTP sink, Kyverno, authn, the realm, the released release already installed
# from the published charts when UPGRADE_FROM is set) and its helpers (pass/fail, expect, sar, decide, file,
# file_unconfirmed, await_link, ask, post, body, mails, kcmails, confmails, kcuser, kcusers, arname, subname).
#
# Proves that `helm upgrade` from the released charts (UPGRADE_FROM, e.g. 0.8.1) to this tree's charts and the
# image built from it works on a cluster that already holds access requests:
#   1. fixtures made through the real intake API on the released release: a Pending request, an Approved one
#      (decided by a decider through the gate, so it carries decided-by / decided-value, with its Keycloak user),
#      a Rejected one, and a confirmation submission that is emailed but not confirmed;
#   2. the CRDs chart is upgraded FIRST, then the app chart, with the full values file again (never
#      --reuse-values) and accessRequest.repeatNotice.enabled: false set explicitly;
#   3. nothing is recreated or changed; the CRDs' served schemas are identical across the upgrade; this tree's
#      behaviour holds on the old objects (the decided-by policy's DELETE rule, the deciders' grants);
#      repeatNotice is honoured as disabled, with a positive control (the same step with it enabled sends a
#      mail); the pre-upgrade confirmation link still confirms.
# Output: UPGRADE PASS / UPGRADE FAIL lines and one SUMMARY FAILS=N; exit 1 on N > 0.
UFAILS=0; UPASSES=0
upass() { echo "UPGRADE PASS  $*"; UPASSES=$((UPASSES+1)); }
ufail() { echo "UPGRADE FAIL  $*"; UFAILS=$((UFAILS+1)); }
uexpect() { if [ "$1" = "$2" ]; then upass "$3"; else ufail "$3 (got '$1', want '$2')"; fi; }
# A summary and an exit that no later line can skip.
usummary() {
  echo; echo "UPGRADE: $UPASSES passed, $UFAILS failed in the arm, $FAILS failed in the shared setup"
  echo "SUMMARY FAILS=$((UFAILS + FAILS))"
  if [ $((UFAILS + FAILS)) -gt 0 ]; then diagnose; return 1; fi
  echo "all upgrade checks passed"
}
ufatal() { ufail "$*"; usummary; exit 1; }

KS=krateo-system
OLD_IMAGE="ghcr.io/krateo-platformops/identity-lifecycle:$UPGRADE_FROM@$UPGRADE_FROM_IMAGE_DIGEST"
OLD_HEX=${UPGRADE_FROM_IMAGE_DIGEST#sha256:}
DEC=(--as e2e-decider --as-group admins)
MSG='a decider deletes only a Rejected AccessRequest'
dep_ready() { kubectl -n $KS get deploy "$1" -o json | jq -r '(.status.readyReplicas // 0) as $r | if $r >= 1 and $r == .spec.replicas then "ready" else "not-ready" end'; }
dep_image() { kubectl -n $KS get deploy "$1" -o jsonpath='{.spec.template.spec.containers[0].image}'; }
# The running pods of a deployment (not the terminating ones): one "image imageID" line each.
pod_images() {
  local sel; sel=$(kubectl -n $KS get deploy "$1" -o json | jq -r '.spec.selector.matchLabels | to_entries | map("\(.key)=\(.value)") | join(",")')
  kubectl -n $KS get pods -l "$sel" -o json | jq -r '.items[] | select(.metadata.deletionTimestamp == null) | .status.containerStatuses[0] | (.image + " " + .imageID)'
}
snap() { # snap <kind> <name> <file>: what an upgrade must not change (the resourceVersion is kept, for the record)
  kubectl -n $NS get "$1" "$2" -o json 2>/dev/null | jq -S '{uid: .metadata.uid, resourceVersion: .metadata.resourceVersion,
    decision: (.spec.decision // ""), decidedBy: (.metadata.annotations["access.krateo.io/decided-by"] // ""),
    decidedValue: (.metadata.annotations["access.krateo.io/decided-value"] // ""), phase: (.status.phase // ""),
    statusDecidedBy: (.status.decidedBy // ""), keycloakUserId: (.status.keycloakUserId // ""),
    ready: ((.status.conditions // []) | map(select(.type == "Ready")) | (.[0].reason // "")),
    tokenHash: (.status.tokenHash // "")}' > "$3"
}
field() { jq -r ".$2" "$W/snap-$1-before.json"; }
# The served shape of every CRD of the group: scope, names, and per version the served/storage flags, the schema,
# the subresources and the printer columns.
crd_shapes() {
  local n
  for n in $(kubectl get crd -o name | grep '\.identity\.krateo\.io$' | sort); do
    kubectl get "$n" -o json | jq -S '{name: .metadata.name, group: .spec.group, scope: .spec.scope, names: .spec.names, conversion: .spec.conversion,
      versions: [.spec.versions[] | {name, served, storage, deprecated, schema, subresources, additionalPrinterColumns}]}'
  done
}
intake_up() { waitFor 60 curl -sf -o /dev/null http://localhost:18090/healthz; }

step "U1. control: the released identity-lifecycle $UPGRADE_FROM is what runs"
uexpect "$(helm -n $KS list -o json | jq -r '[.[] | select(.name == "il" or .name == "il-crds") | .name + "=" + .chart] | sort | join(",")')" \
  "il-crds=identity-lifecycle-crds-$UPGRADE_FROM,il=identity-lifecycle-$UPGRADE_FROM" "helm holds the published charts at $UPGRADE_FROM"
for d in identity-lifecycle-controller identity-lifecycle-intake; do
  uexpect "$(dep_image $d)" "$OLD_IMAGE" "$d: the image is $UPGRADE_FROM, pinned by its digest"
  uexpect "$(dep_ready $d)" ready "$d: Ready"
  imgs=$(pod_images $d)
  if [ -n "$imgs" ] && ! grep -v -- "$OLD_HEX" <<<"$imgs" | grep -q .; then upass "$d: every running pod runs the $UPGRADE_FROM image digest"; else ufail "$d: pods not on the $UPGRADE_FROM digest: $imgs"; fi
done
for k in namespacedmutatingpolicy namespacedvalidatingpolicy; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
    && upass "$k ready before the upgrade" || ufail "$k not ready before the upgrade"
done
intake_up && upass "the intake answers on $UPGRADE_FROM" || ufatal "the intake does not answer"

step "U2. fixtures through the real intake API, on $UPGRADE_FROM"
E_PEND=up-pend@e2e.example.invalid; E_APPR=up-appr@e2e.example.invalid; E_REJ=up-rej@e2e.example.invalid; E_CONF=up-conf@e2e.example.invalid
R_PEND=$(arname $E_PEND); R_APPR=$(arname $E_APPR); R_REJ=$(arname $E_REJ); S_CONF=$(subname $E_CONF)
file $E_PEND upgpend
file $E_APPR upgappr
file $E_REJ upgrej
file_unconfirmed $E_CONF upgconf
await_link $E_CONF
CONF_SUB=$LSUB; CONF_TOK=$LTOK
uexpect "$CONF_SUB" "$S_CONF" "the unconfirmed fixture's link names its submission"
decide "$R_APPR" Approved >/dev/null && upass "the Approved fixture is decided by a decider through the gate" || ufail "approving the Approved fixture"
decide "$R_REJ" Rejected >/dev/null && upass "the Rejected fixture is decided by a decider through the gate" || ufail "rejecting the Rejected fixture"
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_APPR -o jsonpath='{.status.phase}')\" = EmailQueued ]" \
  && upass "the Approved fixture reached EmailQueued" || ufail "the Approved fixture phase: $(ar "$R_APPR" '{.status.phase}')"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_REJ -o jsonpath='{.status.phase}')\" = Rejected ]" \
  && upass "the Rejected fixture reached Rejected" || ufail "the Rejected fixture phase: $(ar "$R_REJ" '{.status.phase}')"
UID_KC=$(kcuser upgappr)
snap accessrequest "$R_PEND" "$W/snap-pend-before.json"
snap accessrequest "$R_APPR" "$W/snap-appr-before.json"
snap accessrequest "$R_REJ" "$W/snap-rej-before.json"
snap accessrequestsubmission "$S_CONF" "$W/snap-conf-before.json"
for f in pend appr rej conf; do echo "      before, $f: $(jq -c . "$W/snap-$f-before.json")"; done
# Never a pass on nothing: every fixture must exist, with what makes it that fixture.
miss=0
for f in pend appr rej conf; do [ -n "$(field $f uid)" ] || { ufail "fixture $f is missing (no uid)"; miss=1; }; done
[ "$(field pend decision)" = Pending ] || { ufail "the Pending fixture is not Pending"; miss=1; }
[ "$(field appr decision)/$(field appr decidedBy)/$(field appr decidedValue)" = "Approved/e2e-admin/Approved" ] || { ufail "the Approved fixture lacks its decision or decided-by/decided-value"; miss=1; }
[ -n "$(field appr keycloakUserId)" ] && [ "$(field appr keycloakUserId)" = "$UID_KC" ] || { ufail "the Approved fixture has no Keycloak user"; miss=1; }
[ "$(field rej decision)/$(field rej decidedBy)" = "Rejected/e2e-admin" ] || { ufail "the Rejected fixture is not Rejected by the decider"; miss=1; }
[ -n "$(field conf tokenHash)" ] && [ -n "$CONF_TOK" ] || { ufail "the unconfirmed submission has no token (no email)"; miss=1; }
[ "$miss" = 0 ] || ufatal "fixtures missing before the upgrade: nothing to check"
upass "four fixtures exist before the upgrade: Pending, Approved (decided-by e2e-admin, Keycloak user $(field appr keycloakUserId)), Rejected, unconfirmed submission"
# Controls for the post-upgrade checks: on the released chart a decider cannot yet read the redesigned page's widgets.
for r in descriptions alerts segmenteds; do
  uexpect "$(sar get widgets.templates.krateo.io $r e2e-decider admins)" no "control: on $UPGRADE_FROM a decider cannot read $r"
done
CRD_BEFORE="$W/crds-before.json"; crd_shapes > "$CRD_BEFORE"
uexpect "$(jq -s 'length' "$CRD_BEFORE")" 7 "the CRD shapes are recorded: seven identity.krateo.io CRDs before the upgrade"
M_CONF_PEND=$(confmails $E_PEND); M_ALL_PEND=$(mails $E_PEND)
echo "      mail to the Pending fixture's address before the upgrade: $M_CONF_PEND confirmation, $M_ALL_PEND in all"
[ "$M_CONF_PEND" = 1 ] || ufatal "the Pending fixture's address has no confirmation mail ($M_CONF_PEND)"

step "U3. helm upgrade: the CRDs chart first, then the app chart, full values again, repeatNotice off"
cat > "$W/repeat-notice-false.yaml" <<EOF
accessRequest:
  repeatNotice:
    enabled: false
EOF
cat > "$W/repeat-notice-true.yaml" <<EOF
accessRequest:
  repeatNotice:
    enabled: true
EOF
helm upgrade il-crds "$W/identity-lifecycle-crds" -n $KS --wait --timeout 5m > "$W/up-crds.log" 2>&1 \
  && upass "helm upgrade il-crds ($UPGRADE_FROM -> this tree)" || { ufail "helm upgrade il-crds"; cat "$W/up-crds.log"; ufatal "the CRDs chart did not upgrade"; }
helm upgrade il "$W/identity-lifecycle" -n $KS -f "$W/values.yaml" -f "$W/repeat-notice-false.yaml" --wait --timeout 5m > "$W/up-il.log" 2>&1 \
  && upass "helm upgrade il ($UPGRADE_FROM -> this tree, the full values file, repeatNotice.enabled false)" || { ufail "helm upgrade il"; cat "$W/up-il.log"; ufatal "the app chart did not upgrade"; }
uexpect "$(helm -n $KS list -o json | jq -r '[.[] | select(.name == "il" or .name == "il-crds") | .name + "=" + .status] | sort | join(",")')" "il-crds=deployed,il=deployed" "both releases are deployed"
uexpect "$(helm -n $KS get values il -o json | jq -r '.accessRequest.repeatNotice.enabled')" false "the release holds accessRequest.repeatNotice.enabled=false (set explicitly)"
for d in identity-lifecycle-controller identity-lifecycle-intake; do
  uexpect "$(dep_image $d)" "$IMAGE" "$d runs the image built from this tree"
  uexpect "$(dep_ready $d)" ready "$d: Ready after the upgrade"
  imgs=$(pod_images $d)
  if [ -n "$imgs" ] && ! grep -q -- "$OLD_HEX" <<<"$imgs"; then upass "$d: no running pod is on the $UPGRADE_FROM digest"; else ufail "$d: a pod still on the old image: $imgs"; fi
done
uexpect "$(kubectl -n $KS get deploy identity-lifecycle-controller -o json | jq -r '.spec.template.spec.containers[0].env[] | select(.name == "IDENTITY_LIFECYCLE_AR_REPEAT_NOTICE_ENABLED") | .value')" false "the controller's environment carries repeatNotice disabled"
intake_up && upass "the intake answers after the upgrade" || ufail "the intake does not answer after the upgrade"
for k in namespacedmutatingpolicy namespacedvalidatingpolicy; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
    && upass "$k ready after the upgrade" || ufail "$k not ready after the upgrade"
done

step "U4. nothing recreated or changed; the CRDs are the same"
sleep 20 # a pass or two of the new controller over the old objects (pollInterval 15s)
snap accessrequest "$R_PEND" "$W/snap-pend-after.json"
snap accessrequest "$R_APPR" "$W/snap-appr-after.json"
snap accessrequest "$R_REJ" "$W/snap-rej-after.json"
snap accessrequestsubmission "$S_CONF" "$W/snap-conf-after.json"
for f in pend appr rej conf; do
  b=$(jq -r .uid "$W/snap-$f-before.json"); a=$(jq -r '.uid // ""' "$W/snap-$f-after.json")
  uexpect "$a" "$b" "$f: the same UID (nothing recreated)"
  jd=$(diff <(jq -S 'del(.resourceVersion)' "$W/snap-$f-before.json") <(jq -S 'del(.resourceVersion)' "$W/snap-$f-after.json"))
  [ -z "$jd" ] && upass "$f: decision, decided-by/decided-value and the key status fields are unchanged" || { ufail "$f changed across the upgrade"; echo "$jd" | sed 's/^/      /'; }
  echo "      INFO $f resourceVersion before/after: $(jq -r .resourceVersion "$W/snap-$f-before.json") / $(jq -r '.resourceVersion // ""' "$W/snap-$f-after.json") (a new controller's pass may bump it; not asserted)"
done
uexpect "$(kcusers upgappr)/$(kcuser upgappr)" "1/$UID_KC" "the Approved request's Keycloak user still exists, the same one"
CRD_AFTER="$W/crds-after.json"; crd_shapes > "$CRD_AFTER"
# Optional status fields added to a CRD since $UPGRADE_FROM (with the AccessRequest additions below, the only changes allowed): each is checked present in the
# served schema (positive control), then removed from the after-shape, so any other change, and a removal, still
# fails the diff below. Drop an entry once a release that has it is the one under upgrade.
#   userlifecycles .status.pendingDependentDeletions (foreground deletion of a user's bindings)
#   userlifecycles .status.skippedForeignMatches (the collision guard on the hashed label form)
for f in pendingDependentDeletions skippedForeignMatches; do
  uexpect "$(jq -r --arg f "$f" 'select(.name == "userlifecycles.identity.krateo.io") | .versions[0].schema.openAPIV3Schema.properties.status.properties[$f].type' "$CRD_AFTER")" integer \
    "the new optional status.$f is served by the UserLifecycle CRD"
done
jq -S 'if .name == "userlifecycles.identity.krateo.io" then del(.versions[].schema.openAPIV3Schema.properties.status.properties.pendingDependentDeletions, .versions[].schema.openAPIV3Schema.properties.status.properties.skippedForeignMatches) else . end' "$CRD_AFTER" > "$CRD_AFTER.cmp" && mv "$CRD_AFTER.cmp" "$CRD_AFTER"
uexpect "$(jq -s 'length' "$CRD_AFTER")" 7 "seven identity.krateo.io CRDs after the upgrade"
# The intended changes of this tree's CRDs are additive, and each is NAMED here: asserted present with its exact served
# value (positive control), then stripped from the after-shape; the rest must be IDENTICAL to before (empty diff), so any
# other change, a tightening, and a removal all fail. Only string-valued `description` keys are ignored (doc text), on both
# sides; a property that is itself named `description` is still compared.
#   accessrequests .spec.rejectReason, .status.rejectReason, .status.conflict
#   accessrequestconfirmations .spec.resend (boolean); .spec.required == ["submission"] exactly (tokenHash and username are optional
#     now: a resend carries neither); the CEL rule below added to .spec x-kubernetes-validations ("a confirmation is immutable" stays)
#   accessrequestsubmissions .status.{lastResendAt,nextExpiresAt (date-time), nextTokenHash, supersededHash (string), resends (int32)}
echo "      INTENDED CHANGES (asserted, then stripped from the after-shape):"
ADDED='.versions[].schema.openAPIV3Schema.properties as $p | [($p.spec.properties.rejectReason != null), ($p.status.properties.rejectReason != null), ($p.status.properties.conflict != null)] | all'
uexpect "$(jq -r "select(.name == \"accessrequests.identity.krateo.io\") | $ADDED" "$CRD_AFTER")" true "the AccessRequest CRD gained spec.rejectReason, status.rejectReason and status.conflict"
echo "      STRIPPED accessrequests: spec.rejectReason, status.rejectReason, status.conflict"
CONF_NAME=accessrequestconfirmations.identity.krateo.io
SUBM_NAME=accessrequestsubmissions.identity.krateo.io
RESEND_RULE='has(self.resend) && self.resend ? (!has(self.tokenHash) && !has(self.username) && !has(self.final)) : (has(self.tokenHash) && has(self.username))'
RESEND_MSG='a resend carries only the submission; a check or submit needs tokenHash and username'
CSPEC='select(.name == $n) | .versions[0].schema.openAPIV3Schema.properties.spec'
uexpect "$(jq -r --arg n $CONF_NAME "$CSPEC | .properties.resend.type" "$CRD_AFTER")" boolean "the Confirmation CRD gained spec.resend (boolean)"
uexpect "$(jq -c --arg n $CONF_NAME "$CSPEC | .required" "$CRD_AFTER")" '["submission"]' "the Confirmation spec requires exactly [submission]"
uexpect "$(jq -r --arg n $CONF_NAME --arg r "$RESEND_RULE" --arg m "$RESEND_MSG" "$CSPEC | [.[\"x-kubernetes-validations\"][] | select(.rule == \$r and .message == \$m)] | length" "$CRD_AFTER")" 1 "the Confirmation spec carries the resend rule, with its exact rule and message"
uexpect "$(jq -r --arg n $CONF_NAME "$CSPEC | [.[\"x-kubernetes-validations\"][] | select(.rule == \"self == oldSelf\" and .message == \"a confirmation is immutable\")] | length" "$CRD_AFTER")" 1 "the Confirmation spec is still immutable (the rule stays)"
echo "      STRIPPED accessrequestconfirmations: spec.resend; spec.required restored to before's; the resend rule"
for f in lastResendAt:string:date-time nextExpiresAt:string:date-time nextTokenHash:string: supersededHash:string: resends:integer:int32; do
  IFS=: read -r name typ fmt <<<"$f"
  uexpect "$(jq -r --arg n $SUBM_NAME --arg f $name 'select(.name == $n) | .versions[0].schema.openAPIV3Schema.properties.status.properties[$f] | "\(.type)/\(.format // "")"' "$CRD_AFTER")" "$typ/$fmt" "the Submission CRD gained status.$name ($typ${fmt:+, $fmt})"
done
echo "      STRIPPED accessrequestsubmissions: status.lastResendAt, nextExpiresAt, nextTokenHash, supersededHash, resends"
REQ_BEFORE=$(jq -c --arg n $CONF_NAME "$CSPEC | .required" "$CRD_BEFORE")
jq -S --arg c $CONF_NAME --arg s $SUBM_NAME --arg r "$RESEND_RULE" --argjson req "$REQ_BEFORE" '
  if .name == "accessrequests.identity.krateo.io" then del(.versions[].schema.openAPIV3Schema.properties.spec.properties.rejectReason, .versions[].schema.openAPIV3Schema.properties.status.properties.rejectReason, .versions[].schema.openAPIV3Schema.properties.status.properties.conflict)
  elif .name == $c then .versions[].schema.openAPIV3Schema.properties.spec |= (del(.properties.resend) | .required = $req | ."x-kubernetes-validations" |= map(select(.rule != $r)))
  elif .name == $s then del(.versions[].schema.openAPIV3Schema.properties.status.properties.lastResendAt, .versions[].schema.openAPIV3Schema.properties.status.properties.nextExpiresAt, .versions[].schema.openAPIV3Schema.properties.status.properties.nextTokenHash, .versions[].schema.openAPIV3Schema.properties.status.properties.supersededHash, .versions[].schema.openAPIV3Schema.properties.status.properties.resends)
  else . end' "$CRD_AFTER" > "$W/crds-after-stripped.json"
# Description text may change (doc comments); only string-valued `description` keys are dropped, on both sides.
NODESC='walk(if type == "object" and (.description | type) == "string" then del(.description) else . end)'
jq -S "$NODESC" "$CRD_BEFORE" > "$W/crds-before-nodesc.json"; jq -S "$NODESC" "$W/crds-after-stripped.json" > "$W/crds-after-nodesc.json"
if diff -u "$W/crds-before-nodesc.json" "$W/crds-after-nodesc.json" > "$W/crds.diff"; then upass "the CRDs' served schemas are identical across the upgrade, bar the named additions (diff empty)"; echo "      CRD DIFF: (empty)"
else ufail "the CRDs changed across the upgrade"; echo "      CRD DIFF:"; sed 's/^/      /' "$W/crds.diff"; fi

step "U5. this tree's behaviour on the pre-upgrade objects"
# The deciders' grants of this tree (the chart's Role), as a SubjectAccessReview.
for r in descriptions alerts inputs segmenteds; do
  for v in get list watch; do
    uexpect "$(sar $v widgets.templates.krateo.io $r e2e-decider admins)" yes "a decider may $v $r"
  done
  uexpect "$(sar get widgets.templates.krateo.io $r e2e-stranger)" no "a non-decider may NOT get $r"
done
uexpect "$(sar delete identity.krateo.io accessrequests e2e-decider admins)" yes "a decider may delete accessrequests (RBAC)"
uexpect "$(sar delete identity.krateo.io accessrequests e2e-stranger)" no "a non-decider may NOT delete accessrequests"
# The refusal is Kyverno's (RBAC allows the delete). The server-side dry run asks the same admission, deleting
# nothing, so waiting for the new policy to be live can never destroy a fixture.
refused_dry() { local out; out=$(kubectl -n $NS "${DEC[@]}" delete accessrequest "$1" --dry-run=server 2>&1) && return 1; grep -q "$MSG" <<<"$out"; }
waitFor 60 refused_dry "$R_PEND" && upass "the new decided-by policy is live (a dry-run delete of the Pending request is refused)" || ufail "the DELETE rule never became live: $(kubectl -n $NS "${DEC[@]}" delete accessrequest "$R_PEND" --dry-run=server 2>&1 | head -3)"
for pair in "pend:$R_PEND:Pending" "appr:$R_APPR:Approved"; do
  f=${pair%%:*}; rest=${pair#*:}; r=${rest%%:*}; d=${rest##*:}
  out=$(kubectl -n $NS "${DEC[@]}" delete accessrequest "$r" --wait=false 2>&1) \
    && ufail "a decider deleted the pre-upgrade $d request" || { grep -q "$MSG" <<<"$out" && upass "Kyverno refuses a decider's delete of the pre-upgrade $d request, with the policy message" || ufail "$d delete refused, but not by the policy: $out"; }
  uexpect "$(ar "$r" '{.metadata.uid}/{.spec.decision}')" "$(field $f uid)/$d" "the pre-upgrade $d request is still there, unchanged"
done
kubectl -n $NS "${DEC[@]}" delete accessrequest "$R_REJ" --wait=false >/dev/null 2>&1 \
  && upass "a decider may delete the pre-upgrade Rejected request" || ufail "a decider's delete of the pre-upgrade Rejected request was refused"
waitFor 60 sh -c "! kubectl -n $NS get accessrequest $R_REJ >/dev/null 2>&1" && upass "the pre-upgrade Rejected request is gone" || ufail "the Rejected request is still present: $(ar "$R_REJ" '{.metadata.finalizers}')"
uexpect "$(kcusers upgrej)" 0 "a rejection and its deletion wrote nothing to Keycloak"

step "U6. repeatNotice is disabled: a repeat submission from the Pending request's address sends no mail"
# The controller drops a repeat submission (it files nothing and is deleted) and, with the notice on, writes
# one mail. The submission's deletion is the proof the controller handled it.
repeat_submit() { # repeat_submit <email>: a second submission through the intake; waits until the controller has handled it
  local code; code=$(post "$(body "$1")")
  [ "$code" = 202 ] || { echo "http_$code"; return; }
  waitFor 60 sh -c "! kubectl -n $NS get accessrequestsubmission $(subname "$1") >/dev/null 2>&1" && echo handled || echo not-handled
}
uexpect "$(repeat_submit $E_PEND)" handled "a repeat submission from the Pending request's address: 202, handled and deleted by the controller"
sleep 15 # a mail would be sent within the controller's pass
uexpect "$(confmails $E_PEND)/$(mails $E_PEND)/$(repnmails $E_PEND)" "$M_CONF_PEND/$M_ALL_PEND/0" "repeatNotice disabled: NO mail was sent to that address (the confirmation it already had is the only one)"
uexpect "$(ar "$R_PEND" '{.metadata.annotations.access\.krateo\.io/repeat-notice-at}')" "" "and no repeat-notice-at annotation was written"
uexpect "$(kubectl -n $NS get accessrequests -o name | wc -l | tr -d ' ')" 2 "the repeat filed no request (the Pending and the Approved ones remain)"

step "U7. the pre-upgrade confirmation link still confirms"
uexpect "$(kubectl -n $NS get accessrequestsubmission $CONF_SUB -o jsonpath='{.metadata.uid}')" "$(field conf uid)" "the unconfirmed submission survived the upgrade (same UID)"
uexpect "$(ask username-checks "$CONF_SUB" "$CONF_TOK" upgconf)" available "the old link's token checks a name on the new intake"
uexpect "$(ask confirmations "$CONF_SUB" "$CONF_TOK" upgconf)/$(jq -c . "$W/presp")" 'filed/{"status":"filed","username":"upgconf"}' "the old link's submit files the request"
R_CONF=$(arname $E_CONF)
waitFor 30 kubectl -n $NS get accessrequest "$R_CONF" && upass "the confirmed submission became an AccessRequest" || ufail "no request after the old link's submit"
uexpect "$(ar "$R_CONF" '{.spec.decision}/{.spec.username}')" "Pending/upgconf" "it is Pending, with the chosen name"
waitFor 30 sh -c "! kubectl -n $NS get accessrequestsubmission $CONF_SUB >/dev/null 2>&1" && upass "the submission is consumed" || ufail "the submission is still there"

step "U8. positive control: the same repeat submission with repeatNotice enabled sends one mail"
# Upgrade the release again, only repeatNotice flipped (the full values file again). The window is per address
# and nothing was sent to it while the notice was off, so the first repeat sends.
helm upgrade il "$W/identity-lifecycle" -n $KS -f "$W/values.yaml" -f "$W/repeat-notice-true.yaml" --wait --timeout 5m > "$W/up-il2.log" 2>&1 \
  && upass "helm upgrade il with repeatNotice.enabled true" || { ufail "helm upgrade il (enabled)"; cat "$W/up-il2.log"; }
intake_up && upass "the intake answers" || ufail "the intake does not answer"
uexpect "$(repeat_submit $E_PEND)" handled "the same repeat submission, handled by the controller"
for i in $(seq 1 30); do [ "$(repnmails $E_PEND)" -ge 1 ] && break; sleep 2; done
uexpect "$(repnmails $E_PEND)" 1 "repeatNotice enabled: ONE notice mail arrived at the sink (so the sink and this check can see a notice)"
uexpect "$(confmails $E_PEND)" "$M_CONF_PEND" "and it is not another confirmation mail"
[ -n "$(ar "$R_PEND" '{.metadata.annotations.access\.krateo\.io/repeat-notice-at}')" ] && upass "the rate-limit annotation repeat-notice-at was written" || ufail "no repeat-notice-at annotation"

step "U9. summary"
usummary
exit $?
