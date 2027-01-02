# The UPGRADE arm of hack/e2e-accessrequest.sh. Sourced by it, never run alone: it needs the setup the script
# has built by then (Keycloak, the SMTP sink, Kyverno, authn, the realm, the released release already installed
# from the published charts when UPGRADE_FROM is set) and its helpers (pass/fail, expect, sar, decide, file,
# file_unconfirmed, await_link, ask, post, body, mails, kcmails, confmails, kcuser, kcusers, arname, subname).
#
# Proves that `helm upgrade` from the released charts (UPGRADE_FROM: any released version, e.g. 0.8.1 or 0.10.0) to this tree's charts and the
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
#   4. U2b/U4b: members of tenants (written here by the admin API) are
#      adopted by the controller: a GroupMembership each, Member already, unowned, labelled for the leaver, with NO
#      membership.join record (a membership.join record for a user who joins through a GroupMembership is the positive
#      control), and the leaver removes them per Keycloak, one of them deactivated BEFORE it was adopted.
#      Whether the RELEASE UNDER UPGRADE already adopts is decided by what it does (a GroupMembership for a fixture member within
#      two of its polls, read from its Deployment), never by a list of versions: a release that does not adopt must show none
#      before the upgrade; one that does must have adopted the members before it, and the upgrade must KEEP those objects
#      (same UIDs, still Member, no duplicate).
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
# from_ge X (the start version as a number, defined in hack/e2e-accessrequest.sh) is used below for every expectation that depends on UPGRADE_FROM.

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
    generation: (.metadata.generation // 0),
    statusHubspot: (.status.hubspot // null), statusCrm: (.status.crm // null),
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
# Confirmation mails to that address, counted per wording: a release before 0.21.0 says "access request", a later one and this tree "account request".
conf_counts() { echo "$(CONFIRM_SUBJECT=$CONFIRM_SUBJECT_OLD confmails $1)/$(CONFIRM_SUBJECT=$CONFIRM_SUBJECT_NEW confmails $1)"; }
uexpect "$(conf_counts $E_CONF)" "$CONF_ONE" "before the upgrade the unconfirmed fixture has one confirmation mail, in the wording of $UPGRADE_FROM (old/new: $CONF_ONE)"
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
# Controls for the post-upgrade checks (U5 asserts every grant after the upgrade): what the release under upgrade
# grants a decider on the redesigned page's widgets is recorded, so U5's "yes" is a change the upgrade made (no before)
# or a grant that was already there (yes before), and which one is printed.
for r in descriptions alerts segmenteds; do
  g=$(sar get widgets.templates.krateo.io $r e2e-decider admins)
  case "$g" in
    no) upass "control: on $UPGRADE_FROM a decider cannot read $r (case ABSENT before: U5 shows the upgrade grants it)" ;;
    yes) upass "control: on $UPGRADE_FROM a decider already reads $r (case ALREADY GRANTED: U5 shows it still holds)" ;;
    *) ufail "control: the access review for $r on $UPGRADE_FROM answered '$g'" ;;
  esac
done
CRD_BEFORE="$W/crds-before.json"; crd_shapes > "$CRD_BEFORE"
# The CRDs of this tree and the FIRST release that has each (one line each; a new CRD is one more line, nothing else changes). What a start version
# must hold before the upgrade, and what the upgrade must add, follow from it: no per-version count or name below. 0.0.0: there since before the
# oldest start version. The last control of U4 requires this table to name exactly the CRDs the upgraded cluster serves.
CRD_FIRST_VERSION='
accessrequestconfirmations 0.0.0
accessrequests 0.0.0
accessrequestsubmissions 0.0.0
agentclientrequests 0.0.0
agentregistrationcleanups 0.0.0
groupmemberships 0.0.0
userlifecycles 0.0.0
accountinvitations 0.21.0
crmsubscribers 0.30.0
'
crds_since() { while read -r n v; do [ -n "$n" ] && if [ "$1" = has ]; then vge "$UPGRADE_FROM" "$v" && echo "$n.identity.krateo.io"; else vge "$UPGRADE_FROM" "$v" || echo "$n.identity.krateo.io"; fi; done <<<"$CRD_FIRST_VERSION"; return 0; }
CRDS_BEFORE=$(crds_since has | wc -l | tr -d ' ')
uexpect "$(jq -s 'length' "$CRD_BEFORE")" $CRDS_BEFORE "the CRD shapes are recorded: $CRDS_BEFORE identity.krateo.io CRDs before the upgrade"
M_CONF_PEND=$(confmails $E_PEND); M_ALL_PEND=$(mails $E_PEND)
echo "      mail to the Pending fixture's address before the upgrade: $M_CONF_PEND confirmation, $M_ALL_PEND in all"
[ "$M_CONF_PEND" = 1 ] || ufatal "the Pending fixture's address has no confirmation mail ($M_CONF_PEND)"

step "U2b. the previous release's memberships: members of tenants written by the admin API"
# A release before the join went through a GroupMembership wrote the membership itself and left no object for the
# leaver; an administrator may have added a member by hand. Those are made here through the admin API (this script's
# fixture write: identity-lifecycle makes none), whatever release is under upgrade, so the case is the same for any
# start version. upgadopt is deactivated after the upgrade, upgstay never is, upgdeact is deactivated BEFORE it (a
# lifecycle with no identity-provider hook, so it is Deprovisioned with nothing to remove), upgout is in no group.
TENANTS_GID=$(A "$KC/admin/realms/krateo/groups?search=tenants&exact=true" | jq -r '[.[] | select(.path == "/tenants")][0].id // ""')
[ -n "$TENANTS_GID" ] && upass "the group /tenants exists in the realm ($TENANTS_GID)" || ufatal "no group /tenants"
kc_in_tenants() { A "$KC/admin/realms/krateo/users/$(kcuser "$1")/groups" | jq -e '[.[] | select(.path == "/tenants")] | length == 1' >/dev/null; }
for u in upgadopt upgstay upgdeact upgout; do
  A -X POST "$KC/admin/realms/krateo/users" -d "{\"username\":\"$u\",\"enabled\":true,\"email\":\"$u@e2e.example.invalid\",\"firstName\":\"A\",\"lastName\":\"D\"}" -o /dev/null \
    || ufail "fixture user $u"
done
for u in upgadopt upgstay upgdeact; do
  A -X PUT "$KC/admin/realms/krateo/users/$(kcuser $u)/groups/$TENANTS_GID" -d '{}' -o /dev/null || ufail "fixture membership of $u"
  kc_in_tenants $u && upass "fixture: $u is a member of /tenants (an admin-API write)" || ufail "fixture: $u is not in /tenants"
done
kc_in_tenants upgout && ufail "fixture: upgout is in /tenants" || upass "fixture (control): upgout is in no group"
gms_of() { kubectl -n $NS get groupmembership -l "identity.krateo.io/user=$1" -o name 2>/dev/null | wc -l | tr -d ' '; }
gm_uid() { kubectl -n $NS get groupmembership -l "identity.krateo.io/user=$1" -o json 2>/dev/null | jq -r '[.items[].metadata.uid] | join(",")'; }
gm_member() { [ "$(kubectl -n $NS get groupmembership -l "identity.krateo.io/user=$1" -o json 2>/dev/null | jq -r '[.items[] | select(.status.phase == "Member")] | length')" = 1 ]; }
# Does the release under upgrade ADOPT the members of the group by itself? Decided by what it DOES, never by a list of
# versions: its adoption runs on its own poll interval (read from its Deployment), so a release that adopts shows a
# GroupMembership for a fixture member within two polls; one that does not shows none in that time (and the later steps
# would fail if it adopted after all: U2b's assertions are read once the window is over).
OLD_POLL=$(kubectl -n $KS get deploy identity-lifecycle-controller -o json | jq -r '[.spec.template.spec.containers[0].env[]? | select(.name == "IDENTITY_LIFECYCLE_POLL_INTERVAL") | .value][0] // "3m"')
case "$OLD_POLL" in *m) OLD_POLL_S=$(( ${OLD_POLL%m} * 60 ));; *s) OLD_POLL_S=${OLD_POLL%s};; *) OLD_POLL_S=180;; esac
ADOPT_WINDOW=$(( 2 * OLD_POLL_S + 20 ))
echo "      $UPGRADE_FROM polls every $OLD_POLL: watching $ADOPT_WINDOW s for it to adopt the fixture members"
OLD_ADOPTS=0
for _ in $(seq 1 $(( ADOPT_WINDOW / 2 ))); do
  [ "$(gms_of upgadopt)" -ge 1 ] && { OLD_ADOPTS=1; break; }; sleep 2
done
if [ "$OLD_ADOPTS" = 1 ]; then
  upass "$UPGRADE_FROM adopts the members of the group by itself (observed): the arm proves the upgrade KEEPS its adoptions"
  both_member() { gm_member upgadopt && gm_member upgstay; }
  waitFor 60 both_member \
    && upass "$UPGRADE_FROM: upgadopt and upgstay each have one GroupMembership, Member" || ufail "$UPGRADE_FROM: upgadopt $(gms_of upgadopt), upgstay $(gms_of upgstay) GroupMemberships not all Member"
  PRE_UID_ADOPT=$(gm_uid upgadopt); PRE_UID_STAY=$(gm_uid upgstay)
  uexpect "$(gms_of upgout)" 0 "control: upgout, in no group, was not adopted on $UPGRADE_FROM"
else
  uexpect "$(gms_of upgadopt)/$(gms_of upgstay)/$(gms_of upgdeact)/$(gms_of upgout)" "0/0/0/0" "$UPGRADE_FROM does not adopt (none seen in $ADOPT_WINDOW s): none of the four fixtures has a GroupMembership"
fi
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: upgdeact
spec:
  username: upgdeact
  state: Deactivated
  identityResources:
    - group: identity.krateo.io
      version: v1alpha1
      resource: groupmemberships
YAML
waitFor 60 sh -c "[ \"\$(kubectl get userlifecycle upgdeact -o jsonpath='{.status.phase}')\" = Deprovisioned ]" \
  && upass "upgdeact is Deactivated and Deprovisioned on $UPGRADE_FROM" || ufail "upgdeact phase on $UPGRADE_FROM: $(kubectl get userlifecycle upgdeact -o jsonpath='{.status.phase}')"
if [ "$OLD_ADOPTS" = 1 ]; then
  # A release that adopts also removes: it adopts upgdeact, then its leaver removes the deactivated user. Wait for that, so the
  # state before the upgrade is known and not raced: out of /tenants and no GroupMembership left. The audit sink does not exist
  # yet (the old release has no OTEL settings), so no leave record can exist for it, and none is expected below.
  deact_removed() { ! kc_in_tenants upgdeact && [ "$(gms_of upgdeact)" = 0 ]; }
  waitFor 180 deact_removed \
    && upass "$UPGRADE_FROM (adopts) removed the deactivated upgdeact by itself: out of /tenants, no GroupMembership" || ufail "$UPGRADE_FROM adopts but upgdeact is still in /tenants or has a GroupMembership after 180 s"
else
  kc_in_tenants upgdeact && upass "upgdeact is still in /tenants (the gap the adoption closes)" || ufail "upgdeact left /tenants on $UPGRADE_FROM"
fi

step "U2c. the audit sink, and the values the adoption steps need (the audit plane, the identity-provider Secret of the leaver)"
OTEL_IMAGE=${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}
kubectl create ns otel-sink >/dev/null 2>&1
kubectl -n otel-sink apply -f - >/dev/null <<YAML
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
    service:
      pipelines:
        logs:
          receivers: [otlp]
          exporters: [file/logs]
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
YAML
kubectl -n otel-sink rollout status deploy/otel --timeout=300s >/dev/null && upass "the OTLP collector is up" || ufatal "the OTLP collector"
cat > "$W/adopt-values.yaml" <<YAML
identityProvider:
  secretRefs:
    - namespace: krateo-system
      name: $ILC_SECRET_NAME
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.otel-sink.svc:4318
YAML
. "$ROOT/hack/audit-lines.sh"
audit_records() { # every audit record received, as {a: attributes, body}
  kubectl -n otel-sink exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
    | {a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}), body: (.body.stringValue // "")}]'
}
records_for() { # records_for ACTION USERNAME -> count
  audit_records | jq --arg a "$1" --arg u "$2" '[.[] | select(.a["krateo.action"] == $a and .a["krateo.audit.affected_user.name"] == $u)] | length'
}
# A record is exported by the controller's log batch processor (1s) and written by the collector's file exporter
# (flush 1s): it trails the event it records by a couple of seconds, so a record is awaited, never sampled once, and
# a "no record" is only read after an await of a record that was written later.
rec_ge1() { [ "$(records_for "$1" "$2")" -ge 1 ]; }
await_record() { # await_record ACTION USERNAME
  waitFor 30 rec_ge1 "$1" "$2"
}

step "U3. helm upgrade: the CRDs chart first, then the app chart, full values again, repeatNotice off"
cat > "$W/repeat-notice-false.yaml" <<EOF
accessRequest:
  repeatNotice:
    enabled: false
EOF
# The CRM copy is OFF through this arm, as it is on every deployment upgrading from a release (the copy has never been
# switched on in one): the shared values file switches it on, unreachable, for the fresh arm; the override turns it off.
cat > "$W/crm-off.yaml" <<EOF
accessRequest:
  crm:
    enabled: false
EOF
cat > "$W/repeat-notice-true.yaml" <<EOF
accessRequest:
  repeatNotice:
    enabled: true
EOF
helm upgrade il-crds "$W/identity-lifecycle-crds" -n $KS --wait --timeout 5m > "$W/up-crds.log" 2>&1 \
  && upass "helm upgrade il-crds ($UPGRADE_FROM -> this tree)" || { ufail "helm upgrade il-crds"; cat "$W/up-crds.log"; ufatal "the CRDs chart did not upgrade"; }
# A release up to 0.12.0 stored the bare name "tenants" in accessRequest.group (the old default, materialized by the
# CRD defaulting of the composition). Upgrading with that stored value must be refused, and the refusal must say what
# to do; the render fails before anything is applied, so the release is left as it was. Then the group's full path goes.
cat > "$W/group-bare.yaml" <<EOF
accessRequest:
  group: tenants
EOF
cat > "$W/group-path.yaml" <<EOF
accessRequest:
  group: /tenants
EOF
if o=$(helm upgrade il "$W/identity-lifecycle" -n $KS -f "$W/values.yaml" -f "$W/adopt-values.yaml" -f "$W/group-bare.yaml" --wait --timeout 5m 2>&1); then
  ufail "helm upgrade il with a stored accessRequest.group: tenants was accepted"
elif grep -qF "accessRequest.group must be the group's full path in the realm" <<<"$o" && grep -qF 'releases up to 0.12.0 defaulted to the bare name "tenants"' <<<"$o"; then
  upass "helm upgrade il with a stored accessRequest.group: tenants is refused, with the explanation"
else
  ufail "refused, but not with the explanation: $o"
fi
helm upgrade il "$W/identity-lifecycle" -n $KS -f "$W/values.yaml" -f "$W/adopt-values.yaml" -f "$W/group-path.yaml" -f "$W/crm-off.yaml" -f "$W/repeat-notice-false.yaml" --wait --timeout 5m > "$W/up-il.log" 2>&1 \
  && upass "helm upgrade il ($UPGRADE_FROM -> this tree, the full values file, accessRequest.group /tenants, crm.enabled false, repeatNotice.enabled false)" || { ufail "helm upgrade il"; cat "$W/up-il.log"; ufatal "the app chart did not upgrade"; }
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

# Every access request gets status.resendEffect at the new controller's first look, finished ones included.
T0=$(date +%s)
waitFor 600 sh -c "[ \"\$(kubectl -n $NS get accessrequest -o json | jq '[.items[] | select(.status.resendEffect == null)] | length')\" = 0 ]" \
  && upass "every access request ($(kubectl -n $NS get accessrequest -o name | wc -l | tr -d ' ')) has status.resendEffect, $(( $(date +%s) - T0 ))s after helm upgrade returned" \
  || ufail "an access request still has no status.resendEffect"

CONFIRM_SUBJECT="$CONFIRM_SUBJECT_NEW" # this tree is installed: its mails say "account request"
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
# The copy is off in this arm: no request carries a CRM status before or after, and the CRD serves status.crm, not status.hubspot.
for f in pend appr rej; do
  uexpect "$(jq -c '[.statusHubspot, .statusCrm]' "$W/snap-$f-before.json")" "[null,null]" "$f: no status.hubspot and no status.crm on $UPGRADE_FROM, before the upgrade"
  uexpect "$(jq -c '[.statusHubspot, .statusCrm]' "$W/snap-$f-after.json")" "[null,null]" "$f: no status.hubspot and no status.crm after the upgrade (the copy is off)"
  uexpect "$(jq -r .generation "$W/snap-$f-after.json")" "$(jq -r .generation "$W/snap-$f-before.json")" "$f: the same generation (the upgrade wrote no spec)"
  uexpect "$(jq -r .phase "$W/snap-$f-after.json")" "$(jq -r .phase "$W/snap-$f-before.json")" "$f: the same phase ($(jq -r .phase "$W/snap-$f-before.json"))"
done
uexpect "$(kubectl get crd accessrequests.identity.krateo.io -o json | jq -c '[.spec.versions[].schema.openAPIV3Schema.properties.status.properties | (has("crm")), (has("hubspot"))]' | sort -u | tr -d '\n')" "[true,false]" "the CRD serves status.crm and no status.hubspot"
# A pass that started from an older copy of the object has its status write refused (409) and is repeated: that line is shown, not
# counted. That the requests are as they should be is what the checks above say.
kubectl -n $KS logs deploy/identity-lifecycle-controller 2>/dev/null | grep -E "$R_PEND|$R_APPR|$R_REJ" | grep -i -E '"level":"error"|level=error|"severity":"error"' > "$W/all-error-lines.log"
STALE='cannot update managed resource status: update-status AccessRequest [^ ]+ failed: 409 Conflict: the object changed since'
grep -v -E "$STALE" "$W/all-error-lines.log" > "$W/error-lines.log"
echo "      INFO status writes refused as out of date, and repeated: $(grep -c -E "$STALE" "$W/all-error-lines.log")"
uexpect "$(wc -l < "$W/error-lines.log" | tr -d ' ')" 0 "the new controller logged no error line for the three requests, status writes that were out of date aside"
cut -c1-1500 "$W/error-lines.log" | sed 's/^/      /'
uexpect "$(kcusers upgappr)/$(kcuser upgappr)" "1/$UID_KC" "the Approved request's Keycloak user still exists, the same one"
CRD_AFTER="$W/crds-after.json"; crd_shapes > "$CRD_AFTER"
# A kind this tree adds is NAMED here, the same way as the additions to a kind below: it must be the only new one, and no
# CRD may be gone. Those of before are then compared one by one.
NEW_CRDS=$(crds_since new | jq -R . | jq -sc 'sort')   # the CRDs of the table whose first release is after the start version
uexpect "$({ crds_since has; crds_since new; } | sort)" "$(jq -r '.name' "$CRD_AFTER" | sort)" "control: the table of CRDs names exactly the CRDs the upgraded cluster serves (a CRD without a line turns this red)"
uexpect "$(jq -nc --slurpfile b "$CRD_BEFORE" --slurpfile a "$CRD_AFTER" '[$a[].name] - [$b[].name]')" "$NEW_CRDS" "the upgrade adds exactly the named CRDs"
uexpect "$(jq -nc --slurpfile b "$CRD_BEFORE" --slurpfile a "$CRD_AFTER" '[$b[].name] - [$a[].name]')" "[]" "no CRD is gone after the upgrade"
# The intended changes of this tree's CRDs since the release under upgrade are additive, and each is NAMED below with its
# path (from the schema root) and its exact served value. For each, on both sides: the value after the upgrade must be
# exactly the named one; before the upgrade it must be ABSENT (the release under upgrade predates the addition, the upgrade
# adds it) or ALREADY the identical value (the release already serves it, nothing to add). Anything else fails. Then
# the named path is stripped from both shapes and the rest must be IDENTICAL (empty diff), so any other change, a
# tightening and a removal all fail. Which case each item hit is printed, so the same list is right for any start version.
# Only string-valued `description` keys are ignored (doc text), on both sides; a property that is itself named
# `description` is still compared. Drop an entry once no release that lacks it can be the one under upgrade.
NODESC='walk(if type == "object" and (.description | type) == "string" then del(.description) else . end)'
NAMED_STRIP='.'
named() { # named <label> <crd> <path-json> <expected-json> [<absent-json>, default null]
  local label=$1 crd=$2 p=$3 want absent b a
  want=$(jq -cS . <<<"$4"); absent=$(jq -cS . <<<"${5:-null}")
  b=$(jq -cS --arg n "$crd" --argjson p "$p" "$NODESC | select(.name == \$n) | [.versions[].schema.openAPIV3Schema | getpath(\$p)]" "$CRD_BEFORE")
  a=$(jq -cS --arg n "$crd" --argjson p "$p" "$NODESC | select(.name == \$n) | [.versions[].schema.openAPIV3Schema | getpath(\$p)]" "$CRD_AFTER")
  uexpect "$a" "[$want]" "$label: served after the upgrade with exactly its named value"
  if [ "$b" = "[$absent]" ] && [ "$absent" != null ]; then upass "$label: before the upgrade it was the prior value $absent (changed by it)"; echo "      NAMED $label: case CHANGED (before $absent, after $want)"
  elif [ "$b" = "[$absent]" ]; then upass "$label: absent before the upgrade (added by it)"; echo "      NAMED $label: case ADDED (absent before, present after)"
  elif [ "$b" = "[$want]" ]; then upass "$label: already served before the upgrade, identically"; echo "      NAMED $label: case ALREADY SERVED (identical before and after)"
  else ufail "$label: before the upgrade it was $b, neither absent nor identical"; fi
  NAMED_STRIP="$NAMED_STRIP | (select(.name == \"$crd\") | .versions[].schema.openAPIV3Schema) |= delpaths([$p])"
}
AR_CRD=accessrequests.identity.krateo.io
UL_CRD=userlifecycles.identity.krateo.io
CONF_CRD=accessrequestconfirmations.identity.krateo.io
SUBM_CRD=accessrequestsubmissions.identity.krateo.io
echo "      INTENDED CHANGES (asserted, then stripped from both shapes):"
named "accessrequests spec.rejectReason" $AR_CRD '["properties","spec","properties","rejectReason"]' '{"maxLength":500,"type":"string"}'
named "accessrequests status.rejectReason" $AR_CRD '["properties","status","properties","rejectReason"]' '{"type":"string"}'
named "accessrequests status.conflict" $AR_CRD '["properties","status","properties","conflict"]' \
  '{"properties":{"attempts":{"format":"int64","type":"integer"},"exhaustedAt":{"format":"date-time","type":"string"},"maxAttempts":{"format":"int64","type":"integer"},"nextAttemptAt":{"format":"date-time","type":"string"}},"type":"object"}'
# the retention of decided requests: where the audit trail confirmed the decision (written only with accessRequest.retention.afterDecision)
# This release adds the request id a decision's record is written with, and the decision it belongs to (decisionRequestId, decisionRequestDecidedAt).
AUDIT_OLD='{"properties":{"decisionRecordedAt":{"format":"date-time","type":"string"},"recordedDecidedAt":{"format":"date-time","type":"string"}},"type":"object"}'
AUDIT_NEW='{"properties":{"decisionRecordedAt":{"format":"date-time","type":"string"},"decisionRequestDecidedAt":{"format":"date-time","type":"string"},"decisionRequestId":{"type":"string"},"recordedDecidedAt":{"format":"date-time","type":"string"}},"type":"object"}'
AUDIT_PRIOR=null
if from_ge 0.16.0 && ! from_ge 0.31.0; then AUDIT_PRIOR="$AUDIT_OLD"; fi
named "accessrequests status.audit" $AR_CRD '["properties","status","properties","audit"]' "$AUDIT_NEW" "$AUDIT_PRIOR"
# the expiry of requests nobody decided (written only with accessRequest.retention.undecidedAfter): the date, when it was first shown, the
# expiry (locked first, then its record), and the rule on the root that refuses a decision once the expiry is locked
named "accessrequests status.expiry" $AR_CRD '["properties","status","properties","expiry"]' \
  '{"properties":{"recordedAt":{"format":"date-time","type":"string"},"requestId":{"type":"string"},"startedAt":{"format":"date-time","type":"string"}},"type":"object"}'
named "accessrequests status.undecidedExpiresAt" $AR_CRD '["properties","status","properties","undecidedExpiresAt"]' '{"format":"date-time","type":"string"}'
named "accessrequests status.undecidedShownAt" $AR_CRD '["properties","status","properties","undecidedShownAt"]' '{"format":"date-time","type":"string"}'
named "accessrequests root x-kubernetes-validations (no decision once the expiry is locked)" $AR_CRD '["x-kubernetes-validations"]' \
  '[{"message":"this request has expired undecided and is being deleted: its decision can no longer be changed","rule":"!has(oldSelf.status) || !has(oldSelf.status.expiry) || self.spec.decision == oldSelf.spec.decision"}]'
# accessrequests: the CRM copy's status is status.crm (with its provider and the retention cleanup of the copy), which
# replaces status.hubspot of the releases under upgrade. The copy has never been switched on in a deployment, so the
# stored objects carry none; the removed schema is named with its exact prior value. That value differs by start
# version: the 5-field schema up to 0.17.0, and from 0.18.0 the same plus the retention* fields.
HS_PRIOR='{"properties":{"access":{"type":"string"},"failures":{"format":"int32","type":"integer"},"formSubmittedAt":{"format":"date-time","type":"string"},"nextAttemptAt":{"format":"date-time","type":"string"},"syncedAt":{"format":"date-time","type":"string"}},"type":"object"}'
if from_ge 0.18.0; then HS_PRIOR='{"properties":{"access":{"type":"string"},"failures":{"format":"int32","type":"integer"},"formSubmittedAt":{"format":"date-time","type":"string"},"nextAttemptAt":{"format":"date-time","type":"string"},"retentionDoneAt":{"format":"date-time","type":"string"},"retentionFailures":{"format":"int32","type":"integer"},"retentionNextAttemptAt":{"format":"date-time","type":"string"},"retentionRecordedAt":{"format":"date-time","type":"string"},"retentionResult":{"enum":["archived","cleared","notfound"],"type":"string"},"syncedAt":{"format":"date-time","type":"string"}},"type":"object"}'; fi
named "accessrequests status.hubspot (renamed status.crm)" $AR_CRD '["properties","status","properties","hubspot"]' null "$HS_PRIOR"
# status.crm is served from 0.19.0 on (the earlier releases have status.hubspot, above). 0.19.0 and 0.20.0 do not have retentionRequestId yet.
CRM_PRIOR=null
if from_ge 0.19.0 && ! from_ge 0.21.0; then CRM_PRIOR='{"properties":{"access":{"type":"string"},"copiedAt":{"format":"date-time","type":"string"},"failures":{"format":"int32","type":"integer"},"nextAttemptAt":{"format":"date-time","type":"string"},"provider":{"maxLength":64,"type":"string"},"retentionDoneAt":{"format":"date-time","type":"string"},"retentionFailures":{"format":"int32","type":"integer"},"retentionNextAttemptAt":{"format":"date-time","type":"string"},"retentionRecordedAt":{"format":"date-time","type":"string"},"retentionResult":{"enum":["archived","cleared","notfound"],"type":"string"},"syncedAt":{"format":"date-time","type":"string"}},"type":"object"}'; fi
if from_ge 0.21.0 && ! from_ge 0.22.0; then CRM_PRIOR='{"properties":{"access":{"type":"string"},"copiedAt":{"format":"date-time","type":"string"},"failures":{"format":"int32","type":"integer"},"nextAttemptAt":{"format":"date-time","type":"string"},"provider":{"maxLength":64,"type":"string"},"retentionDoneAt":{"format":"date-time","type":"string"},"retentionFailures":{"format":"int32","type":"integer"},"retentionNextAttemptAt":{"format":"date-time","type":"string"},"retentionRecordedAt":{"format":"date-time","type":"string"},"retentionRequestId":{"type":"string"},"retentionResult":{"enum":["archived","cleared","notfound"],"type":"string"},"syncedAt":{"format":"date-time","type":"string"}},"type":"object"}'; fi
# 0.22.0 and 0.23.0 serve the same schema (retentionIntentAt, and the result removedearlier), read from the CRDs of their tags
if from_ge 0.22.0 && ! from_ge 0.24.0; then CRM_PRIOR='{"properties":{"access":{"type":"string"},"copiedAt":{"format":"date-time","type":"string"},"failures":{"format":"int32","type":"integer"},"nextAttemptAt":{"format":"date-time","type":"string"},"provider":{"maxLength":64,"type":"string"},"retentionDoneAt":{"format":"date-time","type":"string"},"retentionFailures":{"format":"int32","type":"integer"},"retentionIntentAt":{"format":"date-time","type":"string"},"retentionNextAttemptAt":{"format":"date-time","type":"string"},"retentionRecordedAt":{"format":"date-time","type":"string"},"retentionRequestId":{"type":"string"},"retentionResult":{"enum":["archived","cleared","notfound","removedearlier"],"type":"string"},"syncedAt":{"format":"date-time","type":"string"}},"type":"object"}'; fi
# From 0.25.0 (0.26.0 to 0.28.0 included: the same schema) the release serves the schema with the newsletter step's fields and the contact looks, named below as the prior. Read from the CRD files of the 0.25.0 tag: the only change since 0.24.0 is in
# status.crm (six fields added).
# 0.24.0 declares the fields of the later releases ahead (status.crm without the newsletter step's fields): the schema it serves, as measured
if from_ge 0.24.0 && ! from_ge 0.25.0; then CRM_PRIOR='{"properties":{"access":{"type":"string"},"cleanupStartedBy":{"enum":["retention","deletion"],"type":"string"},"contactBeforeCopy":{"enum":["absent","present"],"type":"string"},"copiedAt":{"format":"date-time","type":"string"},"copyAttemptedAt":{"format":"date-time","type":"string"},"failures":{"format":"int32","type":"integer"},"nextAttemptAt":{"format":"date-time","type":"string"},"provider":{"maxLength":64,"type":"string"},"retentionContactId":{"maxLength":64,"type":"string"},"retentionDoneAt":{"format":"date-time","type":"string"},"retentionFailures":{"format":"int32","type":"integer"},"retentionIntentAt":{"format":"date-time","type":"string"},"retentionNextAttemptAt":{"format":"date-time","type":"string"},"retentionRecordedAt":{"format":"date-time","type":"string"},"retentionRequestId":{"type":"string"},"retentionResult":{"enum":["archived","erased","cleared","notfound","notfoundrecoverable","removedearlier"],"type":"string"},"syncedAt":{"format":"date-time","type":"string"}},"type":"object"}'; fi
# This release adds three fields (recreatePhase, recreateOldContactId, recreateNewContactId) and the result "recreated" to status.crm: from 0.25.0 on
# (0.26.0 to 0.28.0 included: the same schema) the value before the upgrade is the one that release served.
CRM_NOW_BEFORE_0_29='{"properties":{"access":{"type":"string"},"cleanupStartedBy":{"enum":["retention","deletion"],"type":"string"},"contactBeforeCopy":{"enum":["absent","present"],"type":"string"},"contactCheckedAt":{"format":"date-time","type":"string"},"contactSeenAt":{"format":"date-time","type":"string"},"copiedAt":{"format":"date-time","type":"string"},"copyAttemptedAt":{"format":"date-time","type":"string"},"failures":{"format":"int32","type":"integer"},"newsletterAt":{"format":"date-time","type":"string"},"newsletterFailures":{"format":"int32","type":"integer"},"newsletterNextAttemptAt":{"format":"date-time","type":"string"},"newsletterResult":{"enum":["already","set","leftalone"],"type":"string"},"nextAttemptAt":{"format":"date-time","type":"string"},"provider":{"maxLength":64,"type":"string"},"retentionContactId":{"maxLength":64,"type":"string"},"retentionDoneAt":{"format":"date-time","type":"string"},"retentionFailures":{"format":"int32","type":"integer"},"retentionIntentAt":{"format":"date-time","type":"string"},"retentionNextAttemptAt":{"format":"date-time","type":"string"},"retentionRecordedAt":{"format":"date-time","type":"string"},"retentionRequestId":{"type":"string"},"retentionResult":{"enum":["archived","erased","cleared","notfound","notfoundrecoverable","removedearlier"],"type":"string"},"syncedAt":{"format":"date-time","type":"string"}},"type":"object"}'
if from_ge 0.25.0; then CRM_PRIOR="$CRM_NOW_BEFORE_0_29"; fi
# This release adds the result "keptsubscriber" and the start "expiry" to status.crm: 0.29.0 serves the same schema without them (it declares
# the recreate fields).
CRM_NEW='{"properties":{"access":{"type":"string"},"cleanupStartedBy":{"enum":["retention","deletion","expiry"],"type":"string"},"contactBeforeCopy":{"enum":["absent","present"],"type":"string"},"contactCheckedAt":{"format":"date-time","type":"string"},"contactSeenAt":{"format":"date-time","type":"string"},"copiedAt":{"format":"date-time","type":"string"},"copyAttemptedAt":{"format":"date-time","type":"string"},"failures":{"format":"int32","type":"integer"},"newsletterAt":{"format":"date-time","type":"string"},"newsletterFailures":{"format":"int32","type":"integer"},"newsletterNextAttemptAt":{"format":"date-time","type":"string"},"newsletterResult":{"enum":["already","set","leftalone"],"type":"string"},"nextAttemptAt":{"format":"date-time","type":"string"},"provider":{"maxLength":64,"type":"string"},"recreateNewContactId":{"maxLength":64,"type":"string"},"recreateOldContactId":{"maxLength":64,"type":"string"},"recreatePhase":{"enum":["Intended","Erased","Created","Subscribed","Taken"],"type":"string"},"retentionContactId":{"maxLength":64,"type":"string"},"retentionDoneAt":{"format":"date-time","type":"string"},"retentionFailures":{"format":"int32","type":"integer"},"retentionIntentAt":{"format":"date-time","type":"string"},"retentionNextAttemptAt":{"format":"date-time","type":"string"},"retentionRecordedAt":{"format":"date-time","type":"string"},"retentionRequestId":{"type":"string"},"retentionResult":{"enum":["archived","erased","cleared","notfound","notfoundrecoverable","removedearlier","recreated","keptsubscriber"],"type":"string"},"syncedAt":{"format":"date-time","type":"string"}},"type":"object"}'
if from_ge 0.29.0; then CRM_PRIOR=$(jq -cS '.properties.retentionResult.enum -= ["keptsubscriber"] | .properties.cleanupStartedBy.enum -= ["expiry"]' <<<"$CRM_NEW"); fi
# 0.30.0 is the first release that serves them: from it on nothing is taken out.
if from_ge 0.30.0; then CRM_PRIOR="$CRM_NEW"; fi
named "accessrequests status.crm" $AR_CRD '["properties","status","properties","crm"]' "$CRM_NEW" "$CRM_PRIOR"
# consent versions: the proof of each tick (the version id, the fingerprint of that text, the time, and for the first tick what it meant).
# The same value in both kinds; the intake writes it, the request copies it, and nothing but a deletion changes it.
CONSENT_SCHEMA='{"properties":{"newsletter":{"properties":{"at":{"format":"date-time","type":"string"},"sha256":{"pattern":"^[0-9a-f]{64}$","type":"string"},"version":{"maxLength":96,"pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$","type":"string"}},"required":["at","sha256","version"],"type":"object"},"processing":{"properties":{"at":{"format":"date-time","type":"string"},"kind":{"enum":["notice","consent"],"type":"string"},"noticeUrl":{"maxLength":2048,"type":"string"},"sha256":{"pattern":"^[0-9a-f]{64}$","type":"string"},"version":{"maxLength":96,"pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$","type":"string"}},"required":["at","kind","sha256","version"],"type":"object"}},"required":["processing"],"type":"object"}'
# This release adds the text of the record (text, at most 4096 characters) to both records; a release that serves spec.consent (0.24.0 declares it
# ahead, 0.25.0 and later) has the schema without it as its prior value.
CONSENT_SCHEMA_NEW=$(jq -cS '.properties.newsletter.properties.text = {"maxLength":4096,"type":"string"} | .properties.processing.properties.text = {"maxLength":4096,"type":"string"}' <<<"$CONSENT_SCHEMA")
CONSENT_PRIOR=null
from_ge 0.24.0 && CONSENT_PRIOR="$CONSENT_SCHEMA"
named "accessrequests spec.consent" $AR_CRD '["properties","spec","properties","consent"]' "$CONSENT_SCHEMA_NEW" "$CONSENT_PRIOR"
named "accessrequestsubmissions spec.consent" $SUBM_CRD '["properties","spec","properties","consent"]' "$CONSENT_SCHEMA_NEW" "$CONSENT_PRIOR"
# and their rules on spec: the request's "only spec.decision may change" rule gains the consent clause, and each kind gains the rule that
# the newsletter record is there exactly when consentNewsletter is true. Both are computed from the rules of the release under upgrade
# (so the same lines are right for every start version): the rule text gains exactly the named clause, the new rule is inserted
# right after it (request) or appended (submission), and nothing else may differ.
CONSENT_CLAUSE=' && has(self.consent) == has(oldSelf.consent) && (!has(self.consent) || self.consent == oldSelf.consent)'
NEWS_RULE='{"message":"consent.newsletter is present exactly when consentNewsletter is true","rule":"!has(self.consent) || has(self.consent.newsletter) == (has(self.consentNewsletter) && self.consentNewsletter)"}'
spec_rules_before() { jq -cS --arg n "$1" "$NODESC | select(.name == \$n) | [.versions[].schema.openAPIV3Schema.properties.spec[\"x-kubernetes-validations\"]] | .[0]" "$CRD_BEFORE"; }
AR_RULES_BEFORE=$(spec_rules_before $AR_CRD)
SUBM_RULES_BEFORE=$(spec_rules_before $SUBM_CRD)
# Added only where it is not there yet: a start version that already serves the clause and the rule (0.24.0 declares them ahead) must not get
# them twice. Each is computed from the rules of the release under upgrade, and applying the computation to its own result changes nothing (control below).
rules_after_ar() { jq -cS --arg c "$CONSENT_CLAUSE" --argjson nr "$NEWS_RULE" '(map(.message) | index($nr.message) != null) as $has | reduce .[] as $r ([]; . + [if $r.message == "only spec.decision may change" and (($r.rule | endswith($c)) | not) then ($r | .rule += $c) else $r end] + (if $r.message == "only spec.decision may change" and ($has | not) then [$nr] else [] end))' <<<"$1"; }
rules_after_subm() { jq -cS --argjson nr "$NEWS_RULE" 'if any(.[]; .message == $nr.message) then . else . + [$nr] end' <<<"$1"; }
AR_RULES_AFTER=$(rules_after_ar "$AR_RULES_BEFORE")
SUBM_RULES_AFTER=$(rules_after_subm "$SUBM_RULES_BEFORE")
uexpect "$(rules_after_ar "$AR_RULES_AFTER")|$(rules_after_subm "$SUBM_RULES_AFTER")" "$AR_RULES_AFTER|$SUBM_RULES_AFTER" "control: the computed rules gain nothing when the computation is applied to its own result (no clause or rule twice)"
named "accessrequests spec x-kubernetes-validations (the consent clause and the newsletter rule)" $AR_CRD '["properties","spec","x-kubernetes-validations"]' "$AR_RULES_AFTER" "$AR_RULES_BEFORE"
named "accessrequestsubmissions spec x-kubernetes-validations (the newsletter rule)" $SUBM_CRD '["properties","spec","x-kubernetes-validations"]' "$SUBM_RULES_AFTER" "$SUBM_RULES_BEFORE"
# userlifecycles: the deletion of the account after access ended (written only with userLifecycle.accountDeletion.afterAccessEnded)
named "userlifecycles spec.accountDeletionPaused" $UL_CRD '["properties","spec","properties","accountDeletionPaused"]' '{"type":"boolean"}'
named "userlifecycles spec.accountDeletionRequested" $UL_CRD '["properties","spec","properties","accountDeletionRequested"]' '{"type":"boolean"}'
named "userlifecycles spec.deletedAccountID" $UL_CRD '["properties","spec","properties","deletedAccountID"]' '{"maxLength":255,"minLength":1,"type":"string"}'
# This release adds two rules for the id of an account that is gone; 0.36.0 serves the first one alone, a release before it none.
UL_RULE_REQUEST=$(jq -nc --arg m "withdraw the deletion first; accountDeletionRequested can be true only while state is Deactivated" --arg r "self.state == 'Deactivated' || !has(self.accountDeletionRequested) || !self.accountDeletionRequested" '{"message":$m,"rule":$r}')
UL_RULE_GONE=$(jq -nc --arg m "deletedAccountID can be set only while state is Deactivated" --arg r "self.state == 'Deactivated' || !has(self.deletedAccountID)" '{"message":$m,"rule":$r}')
UL_RULE_KEPT=$(jq -nc --arg m "deletedAccountID cannot be changed or taken out once it is set; delete the UserLifecycle and make another one" --arg r "!has(oldSelf.deletedAccountID) || (has(self.deletedAccountID) && self.deletedAccountID == oldSelf.deletedAccountID)" '{"message":$m,"rule":$r}')
UL_RULES_PRIOR=null
from_ge 0.36.0 && UL_RULES_PRIOR="[$UL_RULE_REQUEST]"
named "userlifecycles spec x-kubernetes-validations (a request for the deletion, and the id of a gone account, only while Deactivated)" $UL_CRD '["properties","spec","x-kubernetes-validations"]' \
  "$(jq -nc --argjson a "$UL_RULE_REQUEST" --argjson b "$UL_RULE_GONE" --argjson c "$UL_RULE_KEPT" '[$a,$b,$c]')" "$UL_RULES_PRIOR"
# 0.36.0 adds where the period counts from and when the deletion was requested (countsFrom, requestedAt); 0.30.0 to 0.35.0 serve the rest.
ACCOUNT_DELETION_NEW='{"properties":{"countsFrom":{"enum":["AccessEnded","Requested"],"type":"string"},"deletedAt":{"format":"date-time","type":"string"},"dueAt":{"format":"date-time","type":"string"},"intentRecordedAt":{"format":"date-time","type":"string"},"message":{"type":"string"},"reason":{"type":"string"},"requestId":{"type":"string"},"requestedAt":{"format":"date-time","type":"string"},"shownAt":{"format":"date-time","type":"string"},"state":{"enum":["Waiting","Blocked","Paused","Deleting","Deleted"],"type":"string"}},"required":["state"],"type":"object"}'
ACCOUNT_DELETION_PRIOR=null
if from_ge 0.30.0 && ! from_ge 0.36.0; then ACCOUNT_DELETION_PRIOR=$(jq -cS 'del(.properties.countsFrom, .properties.requestedAt)' <<<"$ACCOUNT_DELETION_NEW"); fi
named "userlifecycles status.accountDeletion" $UL_CRD '["properties","status","properties","accountDeletion"]' "$ACCOUNT_DELETION_NEW" "$ACCOUNT_DELETION_PRIOR"
# userlifecycles: the entries of the account list (written only with userLifecycle.accountList)
AL_ENTRY='{"properties":{"accountID":{"maxLength":255,"type":"string"},"at":{"format":"date-time","type":"string"},"kind":{"enum":["blocked","unblocked","deletion-begun","deleted"],"type":"string"},"notedAt":{"format":"date-time","type":"string"},"realm":{"maxLength":255,"type":"string"},"writtenAt":{"format":"date-time","type":"string"}},"required":["accountID","at","kind","notedAt","realm"],"type":"object"}'
named "userlifecycles status.accountList" $UL_CRD '["properties","status","properties","accountList"]' \
  "$(jq -nc --argjson e "$AL_ENTRY" '{"properties":{"last":$e,"message":{"maxLength":1024,"type":"string"},"pending":{"items":$e,"maxItems":32,"type":"array","x-kubernetes-list-type":"atomic"},"reason":{"maxLength":128,"type":"string"}},"type":"object"}')"
# userlifecycles: the usernames at authn (written only with userLifecycle.platformUsername)
USERNAME_BLOCK_NEW='{"properties":{"accountID":{"maxLength":255,"type":"string"},"completedAt":{"format":"date-time","type":"string"},"issuer":{"maxLength":2048,"type":"string"},"message":{"maxLength":4096,"type":"string"},"names":{"items":{"properties":{"accountID":{"maxLength":255,"type":"string"},"blockedBefore":{"type":"boolean"},"issuer":{"maxLength":2048,"type":"string"},"state":{"enum":["Blocking","Blocked","Unblocking","Retired"],"type":"string"},"username":{"maxLength":253,"minLength":1,"type":"string"}},"required":["state","username"],"type":"object"},"maxItems":64,"type":"array","x-kubernetes-list-map-keys":["username"],"x-kubernetes-list-type":"map"},"reason":{"maxLength":128,"type":"string"}},"required":["accountID","issuer"],"type":"object"}'
USERNAME_BLOCK_PRIOR=null
if from_ge 0.36.0 && ! from_ge 0.39.0; then USERNAME_BLOCK_PRIOR=$(jq -cS 'del(.properties.names.items.properties.accountID, .properties.names.items.properties.issuer)' <<<"$USERNAME_BLOCK_NEW"); fi
named "userlifecycles status.usernameBlock" $UL_CRD '["properties","status","properties","usernameBlock"]' "$USERNAME_BLOCK_NEW" "$USERNAME_BLOCK_PRIOR"
named "userlifecycles status.usernameRetirement" $UL_CRD '["properties","status","properties","usernameRetirement"]' \
  '{"properties":{"message":{"maxLength":4096,"type":"string"},"notBefore":{"format":"date-time","type":"string"},"reason":{"maxLength":128,"type":"string"},"retiredAt":{"format":"date-time","type":"string"},"state":{"enum":["Waiting","Blocked","Retired"],"type":"string"}},"required":["state"],"type":"object"}'
# userlifecycles: foreground deletion of a user's bindings; the collision guard on the hashed label form
named "userlifecycles status.pendingDependentDeletions" $UL_CRD '["properties","status","properties","pendingDependentDeletions"]' '{"type":"integer"}'
named "userlifecycles status.skippedForeignMatches" $UL_CRD '["properties","status","properties","skippedForeignMatches"]' '{"type":"integer"}'
# userlifecycles: the disable this UserLifecycle sent, so that a return to Active enables exactly that account
named "userlifecycles status.accountDisabledAt" $UL_CRD '["properties","status","properties","accountDisabledAt"]' '{"format":"date-time","type":"string"}'
# userlifecycles: the account a deactivation is about, and the usernames that person has on the platform
named "userlifecycles status.accountID" $UL_CRD '["properties","status","properties","accountID"]' '{"type":"string"}'
# userlifecycles: the username that account had when it was last read, and the accounts a deactivation was about before
named "userlifecycles status.accountUsername" $UL_CRD '["properties","status","properties","accountUsername"]' '{"maxLength":255,"type":"string"}'
named "userlifecycles status.earlierAccounts" $UL_CRD '["properties","status","properties","earlierAccounts"]' \
  '{"items":{"properties":{"accountID":{"maxLength":255,"minLength":1,"type":"string"},"replacedAt":{"format":"date-time","type":"string"}},"required":["accountID","replacedAt"],"type":"object"},"maxItems":20,"type":"array","x-kubernetes-list-type":"atomic"}'
# userlifecycles: the note that the identity provider had no account of the username when the access was ended
named "userlifecycles status.accountNotFound" $UL_CRD '["properties","status","properties","accountNotFound"]' \
  '{"properties":{"at":{"format":"date-time","type":"string"},"realm":{"type":"string"},"username":{"type":"string"}},"required":["at","realm","username"],"type":"object"}'
# the earliest time at which the removal of the grants can be confirmed
named "userlifecycles status.grantsRemovedNotBefore" $UL_CRD '["properties","status","properties","grantsRemovedNotBefore"]' '{"format":"date-time","type":"string"}'
named "userlifecycles status.platformUsernames" $UL_CRD '["properties","status","properties","platformUsernames"]' '{"items":{"type":"string"},"type":"array"}'
named "userlifecycles status.notedUsernames" $UL_CRD '["properties","status","properties","notedUsernames"]' '{"items":{"maxLength":253,"type":"string"},"maxItems":64,"type":"array","x-kubernetes-list-type":"atomic"}'
named "userlifecycles status.platformUsernamesDeterminedAt" $UL_CRD '["properties","status","properties","platformUsernamesDeterminedAt"]' '{"format":"date-time","type":"string"}'
named "userlifecycles status.identityResourceUsernames" $UL_CRD '["properties","status","properties","identityResourceUsernames"]' '{"items":{"type":"string"},"type":"array"}'
named "userlifecycles status.platformUsernamesComplete" $UL_CRD '["properties","status","properties","platformUsernamesComplete"]' '{"type":"boolean"}'
# userlifecycles: ending a person's access for good (the end-of-access settings): when it was noticed and ended, the last deletion, what is left
named "userlifecycles status.deactivatedAt" $UL_CRD '["properties","status","properties","deactivatedAt"]' '{"format":"date-time","type":"string"}'
named "userlifecycles status.accountDisabledSeenAt" $UL_CRD '["properties","status","properties","accountDisabledSeenAt"]' '{"format":"date-time","type":"string"}'
named "userlifecycles status.accessEndsBy" $UL_CRD '["properties","status","properties","accessEndsBy"]' '{"format":"date-time","type":"string"}'
named "userlifecycles status.lastGrantDeletedAt" $UL_CRD '["properties","status","properties","lastGrantDeletedAt"]' '{"format":"date-time","type":"string"}'
named "userlifecycles status.lastMarkSetAt" $UL_CRD '["properties","status","properties","lastMarkSetAt"]' '{"format":"date-time","type":"string"}'
named "userlifecycles status.grantsRemovedObservedGeneration" $UL_CRD '["properties","status","properties","grantsRemovedObservedGeneration"]' '{"format":"int64","type":"integer"}'
named "userlifecycles status.leftTotal" $UL_CRD '["properties","status","properties","leftTotal"]' '{"type":"integer"}'
named "userlifecycles status.left" $UL_CRD '["properties","status","properties","left"]' '{"items":{"properties":{"apiVersion":{"type":"string"},"kind":{"type":"string"},"name":{"type":"string"},"namespace":{"type":"string"},"reason":{"enum":["Shared","NotDeleted"],"type":"string"}},"required":["apiVersion","kind","name","reason"],"type":"object"},"maxItems":20,"type":"array","x-kubernetes-list-type":"atomic"}'
# the groups noted at the identity provider before the end of access removes them (userLifecycle.providerGroups)
named "userlifecycles status.groupRemovalBegun" $UL_CRD '["properties","status","properties","groupRemovalBegun"]' '{"type":"boolean"}'
named "userlifecycles status.remainingProviderGroups" $UL_CRD '["properties","status","properties","remainingProviderGroups"]' '{"type":"integer"}'
named "userlifecycles status.removedGroups" $UL_CRD '["properties","status","properties","removedGroups"]' \
  '{"properties":{"accountID":{"maxLength":255,"type":"string"},"deactivatedAt":{"format":"date-time","type":"string"},"items":{"items":{"properties":{"declaredBy":{"maxLength":300,"type":"string"},"id":{"maxLength":255,"type":"string"},"notedAt":{"format":"date-time","type":"string"},"path":{"maxLength":1024,"type":"string"},"removedAt":{"format":"date-time","type":"string"}},"required":["id","notedAt","path"],"type":"object"},"maxItems":100,"type":"array","x-kubernetes-list-type":"atomic"},"omitted":{"minimum":0,"type":"integer"},"reason":{"enum":["ReadFailed","StoreFailed","AlreadyDeactivated"],"type":"string"},"state":{"enum":["Kept","NotKept","Expired"],"type":"string"}},"required":["state"],"type":"object"}'
# confirmations: a resend carries neither tokenHash nor username, so spec.required is exactly [submission] now, and the CEL
# rule below is added to spec's x-kubernetes-validations ("a confirmation is immutable" stays: it is part of the value).
named "accessrequestconfirmations spec.resend" $CONF_CRD '["properties","spec","properties","resend"]' '{"type":"boolean"}'
named "accessrequestconfirmations spec.required" $CONF_CRD '["properties","spec","required"]' '["submission"]' '["submission","tokenHash","username"]'
RESEND_RULE='has(self.resend) && self.resend ? (!has(self.tokenHash) && !has(self.username) && !has(self.final)) : (has(self.tokenHash) && has(self.username))'
RESEND_MSG='a resend carries only the submission; a check or submit needs tokenHash and username'
IMMUTABLE='{"message":"a confirmation is immutable","rule":"self == oldSelf"}'
named "accessrequestconfirmations spec x-kubernetes-validations (the resend rule)" $CONF_CRD '["properties","spec","x-kubernetes-validations"]' \
  "$(jq -cn --argjson i "$IMMUTABLE" --arg r "$RESEND_RULE" --arg m "$RESEND_MSG" '[$i, {message: $m, rule: $r}]')" "[$IMMUTABLE]"
# submissions: the resend's state
named "accessrequestsubmissions status.lastResendAt" $SUBM_CRD '["properties","status","properties","lastResendAt"]' '{"format":"date-time","type":"string"}'
named "accessrequestsubmissions status.nextExpiresAt" $SUBM_CRD '["properties","status","properties","nextExpiresAt"]' '{"format":"date-time","type":"string"}'
named "accessrequestsubmissions status.nextTokenHash" $SUBM_CRD '["properties","status","properties","nextTokenHash"]' '{"type":"string"}'
named "accessrequestsubmissions status.supersededHash" $SUBM_CRD '["properties","status","properties","supersededHash"]' '{"type":"string"}'
named "accessrequestsubmissions status.resends" $SUBM_CRD '["properties","status","properties","resends"]' '{"format":"int32","type":"integer"}'
# submissions: a refused first confirmation email is retried at a stored time
named "accessrequestsubmissions status.emailAttempts" $SUBM_CRD '["properties","status","properties","emailAttempts"]' '{"format":"int32","type":"integer"}'
named "accessrequestsubmissions status.nextEmailAttemptAt" $SUBM_CRD '["properties","status","properties","nextEmailAttemptAt"]' '{"format":"date-time","type":"string"}'
# groupmemberships: the group is a PATH now and the keycloak KOG writes the membership. The admin-API connection of
# spec.identityProvider is needed only for a legacy bare-name group (the CEL rule below keeps that requirement for exactly
# those objects, so no object valid before the upgrade becomes invalid), realm is a non-empty immutable value (it is the
# realm of the KOG object), and status carries the path. The CRD is identical in 0.8.1, 0.10.0 and 0.11.0, so one list fits.
GM_CRD=groupmemberships.identity.krateo.io
named "groupmemberships spec.identityProvider.realm" $GM_CRD '["properties","spec","properties","identityProvider","properties","realm"]' \
  '{"minLength":1,"type":"string","x-kubernetes-validations":[{"message":"realm is immutable","rule":"self == oldSelf"}]}' '{"type":"string"}'
named "groupmemberships spec.identityProvider.required" $GM_CRD '["properties","spec","properties","identityProvider","required"]' \
  '["realm"]' '["baseURL","clientID","clientSecretRef","realm"]'
GM_RULE="self.group.startsWith('/') || (has(self.identityProvider.baseURL) && has(self.identityProvider.clientID) && has(self.identityProvider.clientSecretRef))"
GM_MSG='a group given by bare name needs identityProvider.baseURL, clientID and clientSecretRef to be resolved to its path; give the group as a path (/parent/child) to omit them'
GM_RULE2="has(self.expectedUserId) == has(oldSelf.expectedUserId)"
GM_MSG2='expectedUserId can neither be added to nor removed from an existing membership'
# before the upgrade: no rule at all up to 0.11.0, the bare-name rule alone from 0.12.0 on
GM_PRIOR="$(jq -cn --arg r "$GM_RULE" --arg m "$GM_MSG" '[{message: $m, rule: $r}]')"
! from_ge 0.12.0 && GM_PRIOR=null
# 0.21.0 serves the bare-name rule and the rule that fixes expectedUserId once set (checked against the tags' CRDs of every
# version of the matrix: 0.8.1, 0.10.0 and 0.11.0 none; 0.18.0 to 0.20.0 the bare-name rule alone; 0.21.0 both)
if from_ge 0.21.0 && ! from_ge 0.24.0; then GM_PRIOR="$(jq -cn --arg r "$GM_RULE" --arg m "$GM_MSG" --arg r2 "$GM_RULE2" --arg m2 "$GM_MSG2" '[{message: $m, rule: $r}, {message: $m2, rule: $r2}]')"; fi
# From 0.24.0 the release serves six rules: the five named below and the rule on accountId (rule 6), which this release no longer has: the
# same check is now one rule on the whole object (named below). The prior for those starts is the six rules, set after the rules are defined.
from_ge 0.24.0 && GM_PRIOR=null
GM_RULE3='has(self.username) != has(self.accountId)'
GM_MSG3='give exactly one of username and accountId'
GM_RULE4='!has(self.expectedUserId) || has(self.username)'
GM_MSG4='expectedUserId is allowed only together with username: an accountId already names the account'
GM_RULE5='has(self.username) == has(oldSelf.username)'
GM_MSG5='username can neither be added to nor removed from an existing membership'
GM_RULE6='has(self.accountId) == has(oldSelf.accountId)'
GM_MSG6='accountId can neither be added to nor removed from an existing membership'
if from_ge 0.24.0; then GM_PRIOR="$(jq -cn --arg r "$GM_RULE" --arg m "$GM_MSG" --arg r3 "$GM_RULE3" --arg m3 "$GM_MSG3" --arg r4 "$GM_RULE4" --arg m4 "$GM_MSG4" --arg r2 "$GM_RULE2" --arg m2 "$GM_MSG2" --arg r5 "$GM_RULE5" --arg m5 "$GM_MSG5" --arg r6 "$GM_RULE6" --arg m6 "$GM_MSG6" \
  '[{message: $m, rule: $r}, {message: $m3, rule: $r3}, {message: $m4, rule: $r4}, {message: $m2, rule: $r2}, {message: $m5, rule: $r5}, {message: $m6, rule: $r6}]')"; fi
named "groupmemberships spec x-kubernetes-validations (the bare-name rule; one of username and accountId; expectedUserId only with a username, and fixed once set; username fixed once set; the rule on accountId moved to the whole object)" $GM_CRD '["properties","spec","x-kubernetes-validations"]' \
  "$(jq -cn --arg r "$GM_RULE" --arg m "$GM_MSG" --arg r3 "$GM_RULE3" --arg m3 "$GM_MSG3" --arg r4 "$GM_RULE4" --arg m4 "$GM_MSG4" --arg r2 "$GM_RULE2" --arg m2 "$GM_MSG2" --arg r5 "$GM_RULE5" --arg m5 "$GM_MSG5" \
    '[{message: $m, rule: $r}, {message: $m3, rule: $r3}, {message: $m4, rule: $r4}, {message: $m2, rule: $r2}, {message: $m5, rule: $r5}]')" "$GM_PRIOR"
named "groupmemberships spec.accountId" $GM_CRD '["properties","spec","properties","accountId"]' \
  '{"maxLength":255,"minLength":1,"type":"string","x-kubernetes-validations":[{"message":"accountId is immutable","rule":"self == oldSelf"}]}'
named "groupmemberships spec.required (username is no longer required: a membership names a username or an accountId)" $GM_CRD '["properties","spec","required"]' \
  '["group","identityProvider"]' '["group","identityProvider","username"]'
named "groupmemberships status.username" $GM_CRD '["properties","status","properties","username"]' '{"type":"string"}'
named "groupmemberships status.userIdObservedAt" $GM_CRD '["properties","status","properties","userIdObservedAt"]' '{"format":"date-time","type":"string"}'
named "groupmemberships spec.expectedUserId" $GM_CRD '["properties","spec","properties","expectedUserId"]' \
  '{"maxLength":255,"minLength":1,"type":"string","x-kubernetes-validations":[{"message":"expectedUserId is immutable","rule":"self == oldSelf"}]}'
# the path has a maximum length now; 0.12.0 and later served it without one, earlier releases not at all
GM_PATH_PRIOR=null; from_ge 0.12.0 && GM_PATH_PRIOR='{"type":"string"}'
named "groupmemberships status.groupPath" $GM_CRD '["properties","status","properties","groupPath"]' '{"maxLength":1024,"type":"string"}' "$GM_PATH_PRIOR"
# the group's form can change (bare name to path and back): the rule is on the whole object below, the field keeps only its lengths
named "groupmemberships spec.group" $GM_CRD '["properties","spec","properties","group"]' '{"maxLength":1024,"minLength":1,"type":"string"}' \
  '{"minLength":1,"type":"string","x-kubernetes-validations":[{"message":"group is immutable","rule":"self == oldSelf"}]}'
# the accountId rule is one rule on the whole object now (a membership that has neither username nor accountId takes back the id in its status.userId and no other),
# absent before; and status.userId has a maximum length
GM_ROOT_ID=$(cat <<'JSON'
{"message":"accountId can neither be added to nor removed from an existing membership; the one exception is a membership that has neither username nor accountId, which takes back the id in its status.userId","rule":"has(self.spec.accountId) == has(oldSelf.spec.accountId) || (has(self.spec.accountId) && !has(oldSelf.spec.accountId) && !has(oldSelf.spec.username) && has(oldSelf.status) && has(oldSelf.status.userId) && self.spec.accountId == oldSelf.status.userId)"}
JSON
)
GM_ROOT_GROUP=$(cat <<'JSON'
{"message":"group is immutable; only its form can change: from the bare name to the path in status.groupPath of this membership, or from that path back to its last part","rule":"self.spec.group == oldSelf.spec.group || (has(oldSelf.status) && has(oldSelf.status.groupPath) && ((!oldSelf.spec.group.startsWith('/') && self.spec.group.startsWith('/') && self.spec.group == oldSelf.status.groupPath) || (oldSelf.spec.group.startsWith('/') && !self.spec.group.contains('/') && oldSelf.spec.group == oldSelf.status.groupPath && oldSelf.spec.group.endsWith('/' + self.spec.group))))"}
JSON
)
# 0.29.0 serves the accountId rule alone; from 0.30.0 both rules are served already.
GM_ROOT_PRIOR=null
if from_ge 0.29.0 && ! from_ge 0.30.0; then GM_ROOT_PRIOR="[$GM_ROOT_ID]"; fi
named "groupmemberships x-kubernetes-validations (on the whole object: the accountId rule and the rule on the group's form)" $GM_CRD '["x-kubernetes-validations"]' "[$GM_ROOT_ID,$GM_ROOT_GROUP]" "$GM_ROOT_PRIOR"
named "groupmemberships status.userId" $GM_CRD '["properties","status","properties","userId"]' '{"maxLength":255,"type":"string"}' '{"type":"string"}'
# one account, one mail: the records of a mail and of a replacement, and the fields a user interface reads. Both kinds, the same.
ONE_MAIL_CRDS="$AR_CRD"
from_ge 0.21.0 && ONE_MAIL_CRDS="$ONE_MAIL_CRDS accountinvitations.identity.krateo.io"
for c in $ONE_MAIL_CRDS; do
  while read -r f schema; do
    named "${c%%.*} status.$f" "$c" "[\"properties\",\"status\",\"properties\",\"$f\"]" "$schema"
  done <<'SCHEMAS'
mailAttempt {"properties":{"accountId":{"maxLength":255,"type":"string"},"at":{"format":"date-time","type":"string"},"outcome":{"enum":["NotSent","ServerError"],"maxLength":16,"type":"string"},"retryAt":{"format":"date-time","type":"string"}},"type":"object"}
replacement {"properties":{"accountId":{"maxLength":255,"type":"string"},"disabledAt":{"format":"date-time","type":"string"},"removed":{"type":"boolean"},"startedAt":{"format":"date-time","type":"string"}},"type":"object"}
automaticReplacements {"format":"int32","minimum":0,"type":"integer"}
resendEffect {"enum":["Replace","None"],"maxLength":16,"type":"string"}
notReplacedCause {"enum":["Linked","Renamed","NotMarked","Disabled","Gone","HasLifecycle","NotConfirmed","GroupNotFound","NameUnavailable"],"maxLength":32,"type":"string"}
accountDisabled {"type":"boolean"}
SCHEMAS
done
if from_ge 0.21.0; then
  named "accountinvitations status.retention" accountinvitations.identity.krateo.io '["properties","status","properties","retention"]' '{"properties":{"deletes":{"enum":["Invitation","InvitationAndAccount"],"maxLength":32,"type":"string"},"dueAt":{"format":"date-time","type":"string"},"linkValidUntil":{"format":"date-time","type":"string"},"requestId":{"maxLength":64,"type":"string"},"shownAt":{"format":"date-time","type":"string"},"startedAt":{"format":"date-time","type":"string"}},"type":"object"}'
fi
# groupmemberships printer columns: USERNAME reads status.username (what the account is called now, also for a membership by
# accountId) and a column ACCOUNT-ID (priority 1) is added. Asserted as a whole list on both sides, then stripped from both.
GM_COLS_AFTER='[{"jsonPath":".status.username","name":"USERNAME","type":"string"},{"jsonPath":".spec.accountId","name":"ACCOUNT-ID","priority":1,"type":"string"},{"jsonPath":".spec.group","name":"GROUP","type":"string"},{"jsonPath":".status.phase","name":"PHASE","type":"string"},{"jsonPath":".status.member","name":"MEMBER","type":"boolean"},{"jsonPath":".status.conditions[?(@.type==\u0027Ready\u0027)].status","name":"READY","type":"string"},{"jsonPath":".status.conditions[?(@.type==\u0027Synced\u0027)].status","name":"SYNCED","type":"string"},{"jsonPath":".metadata.creationTimestamp","name":"AGE","type":"date"}]'
GM_COLS_BEFORE=$(jq -cS '[.[] | select(.name != "ACCOUNT-ID")] | map(if .name == "USERNAME" then .jsonPath = ".spec.username" else . end)' <<<"$GM_COLS_AFTER")
# 0.24.0 and later already serve the columns of this tree (USERNAME from status.username, ACCOUNT-ID): nothing to change for them
from_ge 0.24.0 && GM_COLS_BEFORE=$(jq -cS . <<<"$GM_COLS_AFTER")
gm_cols() { jq -cS --arg n "$GM_CRD" 'select(.name == $n) | [.versions[].additionalPrinterColumns]' "$1"; }
uexpect "$(gm_cols "$CRD_AFTER")" "[$(jq -cS . <<<"$GM_COLS_AFTER")]" "groupmemberships printer columns: USERNAME from status.username, ACCOUNT-ID added"
uexpect "$(gm_cols "$CRD_BEFORE")" "[$GM_COLS_BEFORE]" "groupmemberships printer columns before the upgrade: the shape of $UPGRADE_FROM (before 0.24.0: USERNAME from spec.username, no ACCOUNT-ID)"
NAMED_STRIP="$NAMED_STRIP | (select(.name == \"$GM_CRD\") | .versions[]) |= del(.additionalPrinterColumns)"
jq -S "$NAMED_STRIP | $NODESC" "$CRD_BEFORE" > "$W/crds-before-nodesc.json"
jq -S --argjson new "$NEW_CRDS" "select(.name as \$n | \$new | index(\$n) | not) | $NAMED_STRIP | $NODESC" "$CRD_AFTER" > "$W/crds-after-nodesc.json"
if diff -u "$W/crds-before-nodesc.json" "$W/crds-after-nodesc.json" > "$W/crds.diff"; then upass "the CRDs' served schemas are identical across the upgrade, bar the named additions (diff empty)"; echo "      CRD DIFF: (empty)"
else ufail "the CRDs changed across the upgrade"; echo "      CRD DIFF:"; sed 's/^/      /' "$W/crds.diff"; fi
# Negative control: the same comparison must turn red on a change nobody named (one served field of one CRD altered in the "after" side).
jq -S '(select(.name == "'"$AR_CRD"'") | .versions[0].schema.openAPIV3Schema.properties.spec.properties.useCase.maxLength) |= ((. // 0) + 1)' "$W/crds-after-nodesc.json" > "$W/crds-after-mutated.json"
if diff -q "$W/crds-before-nodesc.json" "$W/crds-after-mutated.json" >/dev/null 2>&1; then ufail "control: an unnamed change of one served field did NOT turn the comparison red"; else upass "control: an unnamed change of one served field (accessrequests spec.useCase.maxLength) turns the comparison red"; fi

step "U4b. the members of tenants are adopted: Member already, no join, then the leaver removes them"
# The controller reads the members of accessRequest.group and creates a GroupMembership for each that has none. The
# user is ALREADY a member: the GroupMembership is Member when the GroupMembership controller first sees it, so the
# KOG's first reconcile is the idempotent PUT and no membership.join is recorded.
gm_of() { kubectl -n $NS get groupmembership -l "identity.krateo.io/user=$1" -o json 2>/dev/null | jq -r --arg f "$2" '.items[0] | '"$2"; }
adopted() { [ "$(gms_of $1)" = 1 ] && [ "$(gm_of $1 '.status.phase')" = Member ]; }
if [ "$OLD_ADOPTS" = 1 ]; then
  # Already adopted by the old release: the upgrade must KEEP them (same objects, still Member) and add no duplicate.
  uexpect "$(gm_uid upgadopt)" "$PRE_UID_ADOPT" "upgadopt: the GroupMembership the old release adopted is the same object after the upgrade (same UID, no duplicate)"
  uexpect "$(gm_uid upgstay)" "$PRE_UID_STAY" "upgstay: the GroupMembership the old release adopted is the same object after the upgrade (same UID, no duplicate)"
fi
for u in upgadopt upgstay; do
  waitFor 120 adopted $u && upass "$u: one GroupMembership was adopted for the member, and it is Member" || ufail "$u: GroupMemberships $(gms_of $u), phase $(gm_of $u '.status.phase')"
done
uexpect "$(gm_of upgadopt '[.metadata.name, .spec.username, .spec.group, .spec.identityProvider.realm] | join(" ")')" "$(gm_of upgadopt '.metadata.name') upgadopt /tenants krateo" "upgadopt: the adopted GroupMembership names the user, the group's full path and the realm"
case "$(gm_of upgadopt '.metadata.name')" in adopted-upgadopt-*) upass "upgadopt: the adopted name is deterministic (prefix, the user, a hash)" ;; *) ufail "upgadopt: the adopted name is $(gm_of upgadopt '.metadata.name')" ;; esac
uexpect "$(gm_of upgadopt '.metadata.ownerReferences // [] | length')" 0 "upgadopt: the adopted GroupMembership has no ownerReference"
uexpect "$(gm_of upgadopt '.metadata.labels["identity.krateo.io/user"] + "/" + .metadata.annotations["identity.krateo.io/username"] + "/" + .metadata.annotations["access.krateo.io/adopted-from-group"]')" "upgadopt/upgadopt//tenants" "upgadopt: labelled for the leaver, the exact username annotated, and marked adopted from the group"
uexpect "$(gm_of upgadopt '.metadata.annotations["krateo.io/paused"] // ""')" "" "upgadopt: its reconciliation was resumed (not left paused)"
ADOPT_GM=$(gm_of upgadopt '.metadata.name')
uexpect "$(kubectl -n $NS get keycloakusergroupmemberships.keycloak.ogen.krateo.io "$ADOPT_GM" -o jsonpath='{.spec.group}' 2>/dev/null)" "/tenants" "upgadopt: the KOG object exists for it"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get keycloakusergroupmemberships.keycloak.ogen.krateo.io $ADOPT_GM -o jsonpath='{.status.member}' 2>/dev/null)\" = true ]" \
  && upass "upgadopt: the KOG reads the user a member" || ufail "upgadopt: the KOG object does not report a member"
kc_in_tenants upgadopt && kc_in_tenants upgstay && upass "upgadopt and upgstay are still in /tenants per Keycloak" || ufail "an adopted member left /tenants"
uexpect "$(gms_of upgout)" 0 "control: upgout, in no group, was not adopted"
one_gm() { [ "$(gms_of "$1")" = 1 ]; }
waitFor 120 one_gm upgappr
uexpect "$(gms_of upgappr)" 1 "the request approved on $UPGRADE_FROM has exactly one GroupMembership for /tenants (adopted, or its own join), not two"
# The previous release's memberships are in place and the new GroupMemberships did not touch them.
A "$KC/admin/realms/krateo/admin-events?resourceTypes=GROUP_MEMBERSHIP&operationTypes=DELETE&max=500" > "$W/adopt-events.json"
uexpect "$(jq -r --arg a "$(kcuser upgadopt)" --arg s "$(kcuser upgstay)" '[.[] | select(.resourcePath | contains("users/" + $a + "/") or contains("users/" + $s + "/"))] | length' "$W/adopt-events.json")" 0 "no membership DELETE reached Keycloak for upgadopt or upgstay (the first reconcile is the idempotent PUT)"

# The positive control for the records: a user who is NOT a member joins through a GroupMembership, which is a join.
A -X POST "$KC/admin/realms/krateo/users" -d '{"username":"upgjoin","enabled":true,"email":"upgjoin@e2e.example.invalid","firstName":"A","lastName":"D"}' -o /dev/null || ufail "fixture user upgjoin"
kubectl -n $NS apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: upgjoin
spec:
  username: upgjoin
  group: /tenants
  identityProvider:
    realm: krateo
YAML
waitFor 120 sh -c "[ \"\$(kubectl -n $NS get groupmembership upgjoin -o jsonpath='{.status.phase}')\" = Member ]" \
  && upass "positive control: upgjoin, who was no member, joins through a GroupMembership and is Member" || ufail "upgjoin phase: $(kubectl -n $NS get groupmembership upgjoin -o jsonpath='{.status.phase}')"
kc_in_tenants upgjoin && upass "positive control: upgjoin is in /tenants per Keycloak" || ufail "upgjoin is not in /tenants"
await_record membership.join upgjoin && upass "positive control: a membership.join record exists for upgjoin (the sink and this check can see a join)" || ufail "no membership.join record for upgjoin"
uexpect "$(records_for membership.join upgjoin)" 1 "positive control: exactly one membership.join record for upgjoin"
uexpect "$(records_for membership.join upgadopt)/$(records_for membership.join upgstay)/$(records_for membership.join upgdeact)" "0/0/0" "no membership.join record for an adopted member (they were members already): read after the join record above, written later"

# upgdeact was deactivated before the adoption: its adopted GroupMembership is found by the leaver on its next pass.
# The adoption can come after the first look: the person is first out of the group per Keycloak, and has no GroupMembership and no KOG
# object, only after the adopted object was made and removed. All three are waited for together.
kog_of_upgdeact() { kubectl -n $NS get keycloakusergroupmemberships.keycloak.ogen.krateo.io -o json | jq '[.items[] | select(.spec.username == "upgdeact")] | length'; }
deact_gone() { ! kc_in_tenants upgdeact && [ "$(gms_of upgdeact)" = 0 ] && [ "$(kog_of_upgdeact)" = 0 ]; }
if waitFor 180 deact_gone; then
  upass "upgdeact (deactivated before the adoption): out of /tenants per Keycloak"
  upass "upgdeact (deactivated before the adoption): its adopted GroupMembership and KOG object are gone"
else
  kc_in_tenants upgdeact && ufail "upgdeact is still in /tenants after the leaver" || upass "upgdeact is out of /tenants per Keycloak"
  ufail "upgdeact still has GroupMemberships: $(gms_of upgdeact), KOG objects: $(kog_of_upgdeact), in /tenants: $(kc_in_tenants upgdeact && echo yes || echo no)"
fi
# The lifecycle sees the deletion on its next poll: waited for, not read once.
waitFor 60 sh -c "[ \"\$(kubectl get userlifecycle upgdeact -o jsonpath='{.status.phase}')\" = Deprovisioned ]" \
  && upass "upgdeact: Deprovisioned again once the removal is done" || ufail "upgdeact: phase $(kubectl get userlifecycle upgdeact -o jsonpath='{.status.phase}') after the removal"
if [ "$OLD_ADOPTS" = 1 ]; then
  echo "      INFO upgdeact: $UPGRADE_FROM adopts and removed it before the upgrade (asserted in U2b), before any audit sink existed, so no leave record can exist for it; upgadopt's leave record (made after the upgrade, sink up) is the proof"
else
  await_record membership.leave upgdeact && upass "upgdeact: a membership.leave record, written by the GroupMembership controller" || ufail "no membership.leave record for upgdeact"
fi

# upgadopt is deactivated now: the leaver removes the adopted membership like any other.
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: upgadopt
spec:
  username: upgadopt
  state: Deactivated
  identityResources:
    - group: identity.krateo.io
      version: v1alpha1
      resource: groupmemberships
  identityProvider:
    type: keycloak
    baseURL: http://keycloak.idp.svc.cluster.local:8080
    realm: krateo
    clientID: identity-lifecycle
    clientSecretRef:
      name: $ILC_SECRET_NAME
      namespace: krateo-system
      key: $ILC_SECRET_KEY
YAML
waitFor 120 sh -c "[ \"\$(kubectl get userlifecycle upgadopt -o jsonpath='{.status.phase}')\" = Deprovisioned ]" \
  && upass "upgadopt: Deprovisioned" || ufail "upgadopt phase: $(kubectl get userlifecycle upgadopt -o jsonpath='{.status.phase}')"
if kc_in_tenants upgadopt; then ufail "upgadopt is still in /tenants per Keycloak after its deactivation"; else upass "upgadopt is out of /tenants per Keycloak after its deactivation"; fi
uexpect "$(A "$KC/admin/realms/krateo/users/$(kcuser upgadopt)" | jq -r .enabled)" false "upgadopt: the account is disabled"
await_record membership.leave upgadopt && upass "upgadopt: a membership.leave record" || ufail "no membership.leave record for upgadopt"
kc_in_tenants upgstay && upass "control: upgstay, not deactivated, is still in /tenants, with its GroupMembership ($(gms_of upgstay))" || ufail "upgstay left /tenants"
uexpect "$(records_for membership.join upgadopt)/$(records_for membership.join upgdeact)" "0/0" "still no membership.join record for the adopted members after their removal"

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
uexpect "$(conf_counts $E_PEND)/$(mails $E_PEND)/$(repnmails $E_PEND)" "$CONF_ONE/$M_ALL_PEND/0" "repeatNotice disabled: NO mail was sent to that address (the confirmation it already had is the only one)"
uexpect "$(ar "$R_PEND" '{.metadata.annotations.access\.krateo\.io/repeat-notice-at}')" "" "and no repeat-notice-at annotation was written"
uexpect "$(kubectl -n $NS get accessrequests -o name | wc -l | tr -d ' ')" 2 "the repeat filed no request (the Pending and the Approved ones remain)"

step "U6b. the unconfirmed submission gets no second confirmation mail through the upgrade"
# #131 stores the retry of a refused first mail (status.emailAttempts, nextEmailAttemptAt). The object filed by the released release
# has neither: it must not look like "never sent". The controller's poll is 15 s: 40 s are at least two passes of the new controller.
sleep 40
uexpect "$(conf_counts $E_CONF)" "$CONF_ONE" "after two passes of the new controller: still the one confirmation mail of before, no other in either wording"
step "U7. the pre-upgrade confirmation link still confirms"
uexpect "$(kubectl -n $NS get accessrequestsubmission $CONF_SUB -o jsonpath='{.metadata.uid}')" "$(field conf uid)" "the unconfirmed submission survived the upgrade (same UID)"
# "retry" is the documented answer when the check runs past its deadline (a name search on a cluster that has just been upgraded can be slow): asked
# again, at most 5 times 4 s apart, and the number of extra asks is printed.
ask_retrying() { local r n=0; r=$(ask "$@"); while [ "$r" = retry ] && [ "$n" -lt 5 ]; do n=$((n+1)); sleep 4; r=$(ask "$@"); done; echo "      INFO ask $1: $n extra ask(s) after 'retry' (limit 5)" >&2; echo "$r"; }
uexpect "$(ask_retrying username-checks "$CONF_SUB" "$CONF_TOK" upgconf)" available "the old link's token checks a name on the new intake"

uexpect "$(ask confirmations "$CONF_SUB" "$CONF_TOK" upgconf)/$(jq -c . "$W/presp")" 'filed/{"status":"filed","username":"upgconf"}' "the old link's submit files the request"
R_CONF=$(arname $E_CONF)
waitFor 30 kubectl -n $NS get accessrequest "$R_CONF" && upass "the confirmed submission became an AccessRequest" || ufail "no request after the old link's submit"
uexpect "$(ar "$R_CONF" '{.spec.decision}/{.spec.username}')" "Pending/upgconf" "it is Pending, with the chosen name"
waitFor 30 sh -c "! kubectl -n $NS get accessrequestsubmission $CONF_SUB >/dev/null 2>&1" && upass "the submission is consumed" || ufail "the submission is still there"
uexpect "$(conf_counts $E_CONF)" "$CONF_ONE" "after the old link has confirmed: still the one confirmation mail of before, no other in either wording"

# From 0.30.0 on: the request that release mailed, whose account nobody has signed in to, is sent again by this tree.
if from_ge 0.30.0; then
  step "U7b. the request mailed on $UPGRADE_FROM and never signed in: asked again, its account is replaced and one new email goes to the new one"
  # setpw_subs <email>: the account (the token's sub) that each set-password email's link is for, one per line, sorted. The links are never printed.
  setpw_subs() {
    local id
    for id in $(curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200" | jq -r --arg c "$CONFIRM_SUBJECT" --argjson r "$REPEAT_SUBJECTS" '.messages[] | select((.Subject | test($c) | not) and (.Subject | IN($r[]) | not)) | .ID'); do
      curl -sf "$MP/api/v1/message/$id" | jq -r '.Text' | grep -oE 'https?://[^ )<>"]+action-token\?[^ )<>"]+' | head -1 |
        python3 -I -c 'import sys,json,base64,urllib.parse as u; k=u.parse_qs(u.urlsplit(sys.stdin.read().strip()).query)["key"][0].split(".")[1]; print(json.loads(base64.urlsafe_b64decode(k+"="*(-len(k)%4)))["sub"])'
    done | sort
  }
  OLD_ID=$(field appr keycloakUserId)
  uexpect "$(ar "$R_APPR" '{.status.resendEffect}')" Replace "the request mailed on $UPGRADE_FROM says that sending again replaces the account (status.resendEffect)"
  uexpect "$(kcuser upgappr)/$(kcmails $E_APPR)" "$OLD_ID/1" "control: the account and the one set-password email of $UPGRADE_FROM, untouched by the upgrade"
  uexpect "$(setpw_subs $E_APPR)" "$OLD_ID" "control: that email's link is for that account"
  SV=$(date +%s)
  kubectl -n $NS "${ADMIN[@]}" annotate accessrequest "$R_APPR" --overwrite access.krateo.io/resend="$SV" access.krateo.io/resend-confirmed="$SV" >/dev/null \
    && upass "asked again, with the confirmation" || ufail "the two annotations were refused"
  for _ in $(seq 1 200); do [ "$(kcmails $E_APPR)" -ge 2 ] && break; sleep 2; done
  echo "      INFO the new email arrived $(( $(date +%s) - SV ))s after it was asked for"
  NEW_ID=$(kcuser upgappr)
  [ -n "$NEW_ID" ] && [ "$NEW_ID" != "$OLD_ID" ] && upass "it is a new account" || ufail "the account was not replaced"
  uexpect "$(kcusers upgappr)" 1 "still one account named upgappr"
  uexpect "$(A -o /dev/null -w '%{http_code}' "$KC/admin/realms/krateo/users/$OLD_ID" 2>/dev/null)" 404 "the account made on $UPGRADE_FROM is deleted"
  replaced() { [ "$(ar "$R_APPR" '{.status.keycloakUserId}/{.status.replacement}')" = "$NEW_ID/" ]; }
  waitFor 60 replaced && upass "status names the new account and no replacement is left" || ufail "status: $(ar "$R_APPR" '{.status.keycloakUserId}/{.status.replacement}')"
  waitFor 120 adopted upgappr && kc_in_tenants upgappr && upass "the new account has one GroupMembership, Member, and is in /tenants" || ufail "upgappr: $(gms_of upgappr) GroupMemberships, phase $(gm_of upgappr '.status.phase')"
  sleep 30 # two more passes of the controller
  uexpect "$(kcmails $E_APPR)" 2 "one more email and no other"
  uexpect "$(setpw_subs $E_APPR)" "$(printf '%s\n%s\n' "$OLD_ID" "$NEW_ID" | sort)" "one email for each account: the new one went to the new account, none again to the old"
fi

step "U8. positive control: the same repeat submission with repeatNotice enabled sends one mail"
# Upgrade the release again, only repeatNotice flipped (the full values file again). The window is per address
# and nothing was sent to it while the notice was off, so the first repeat sends.
helm upgrade il "$W/identity-lifecycle" -n $KS -f "$W/values.yaml" -f "$W/adopt-values.yaml" -f "$W/crm-off.yaml" -f "$W/repeat-notice-true.yaml" --wait --timeout 5m > "$W/up-il2.log" 2>&1 \
  && upass "helm upgrade il with repeatNotice.enabled true" || { ufail "helm upgrade il (enabled)"; cat "$W/up-il2.log"; }
intake_up && upass "the intake answers" || ufail "the intake does not answer"
uexpect "$(repeat_submit $E_PEND)" handled "the same repeat submission, handled by the controller"
for i in $(seq 1 30); do [ "$(repnmails $E_PEND)" -ge 1 ] && break; sleep 2; done
uexpect "$(repnmails $E_PEND)" 1 "repeatNotice enabled: ONE notice mail arrived at the sink (so the sink and this check can see a notice)"
uexpect "$(conf_counts $E_PEND)" "$CONF_ONE" "and it is not another confirmation mail (in either wording)"
[ -n "$(ar "$R_PEND" '{.metadata.annotations.access\.krateo\.io/repeat-notice-at}')" ] && upass "the rate-limit annotation repeat-notice-at was written" || ufail "no repeat-notice-at annotation"

# Consent versions on the upgraded cluster, and the way back to $UPGRADE_FROM (hack/e2e-consent.sh).
CONSENT_VALUES=(-f "$W/values.yaml" -f "$W/adopt-values.yaml" -f "$W/crm-off.yaml" -f "$W/repeat-notice-true.yaml")
. "$ROOT/hack/e2e-consent.sh"

step "U9. summary"
usummary
exit $?
