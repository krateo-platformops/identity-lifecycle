# Consent versions (accessRequest.consent) end to end. Sourced by hack/e2e-accessrequest.sh (the fresh arm, at its end)
# and by hack/e2e-upgrade-arm.sh (after the upgrade from the published release, where it also goes back to that
# release). It needs the setup those scripts have built and their helpers, and the caller sets CONSENT_VALUES to the
# array of `-f <file>` arguments that reproduce the values the release was last upgraded with.
#
# The texts here are EXAMPLES for this test, not consent wording.
#
# Proves, on the deployed intake and controller:
#   C1  OFF (the state this run starts in): the config route carries no `consent` key, a form with no versions files as
#       before, and a form that names a version is refused as an unknown key. Fixtures: one request filed and one
#       submission left unconfirmed BEFORE the feature is on.
#   C2  ON (helm upgrade, texts in the values): both pods roll with the same catalog checksum; the config route serves the
#       offered texts of the current version only, and the newsletter only when the CRM can receive it.
#   C3  refusals (409 with a code, nothing filed): a version no longer offered, no version (an older form), a language the
#       version lacks, a newsletter consent that is not offered, a newsletter consent without its version.
#   C4  a valid form is filed with the record the SERVICE made (version, the SHA-256 of that text, the time), and the
#       confirmation copies it unchanged into the request.
#   C5  nobody can change it: a decider's patch, a patch by the cluster administrator, adding it to a request that has none,
#       removing it; a decision still goes through (the control).
#   C6  a request filed before the feature was on stays decidable and deletable; so does a submission confirmed after.
#   C7  OFF again: the config route is as in C1 and a form with no versions files again; a request that holds a record keeps it.
if declare -F uexpect >/dev/null; then
  cexpect() { uexpect "$@"; }; cpass() { upass "$@"; }; cfail() { ufail "$@"; }
else
  cexpect() { expect "$@"; }; cpass() { pass "$@"; }; cfail() { fail "$@"; }
fi
CFG=http://localhost:18090/request-access/api/v1/config
CE=consent-e2e.example.invalid
sha() { python3 -I -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$1"; }
cbody() { # cbody <email> [processing-version] [newsletter-bool] [newsletter-version]: the form with the versions it showed
  body "$1" | jq -c --arg p "${2:-}" --argjson n "${3:-false}" --arg v "${4:-}" \
    '. + {consentNewsletter:$n} + (if $p != "" then {processingConsentVersion:$p} else {} end) + (if $v != "" then {newsletterConsentVersion:$v} else {} end)'
}
code_of() { jq -r '[.code // "", (.fields // [] | join(","))] | join("/")' "$W/resp"; }
nosub() { [ -z "$(kubectl -n $NS get accessrequestsubmission "$(subname "$1")" -o name 2>/dev/null)" ]; }
CRM_ON=$(helm -n krateo-system get values il -o json | jq -r '.accessRequest.crm.enabled // false')

step "C1. consent versions OFF: the form, the config route and the fixtures"
cexpect "$(curl -s "$CFG" | jq -r 'has("consent")')" false "off: the config route carries no consent key"
cexpect "$(curl -s "$CFG" | jq -r '.confirmationTtlSeconds > 0')" true "off: the config route still serves the confirmation lifetime"
cexpect "$(post "$(cbody old@$CE 2026-12/en)")/$(jq -r '.fields|join(",")' "$W/resp")" "400/body" "off: a form that names a version is refused as an unknown key (the 400 does not name the key, by design: the same form without it is filed above and below, and that is the control)"
nosub old@$CE && cpass "off: and nothing was filed"
E_OLD="legacy@$CE"; E_FLIGHT="inflight@$CE"
file "$E_OLD" cleg
R_OLD=$(arname "$E_OLD")
cexpect "$(ar "$R_OLD" '{.spec.consent}')" "" "a request filed with the feature off carries no consent record"
file_unconfirmed "$E_FLIGHT" cflight
cexpect "$(post "$(body nobody@$CE)")" 202 "off: a form with no versions is filed as before"

step "C2. consent versions ON (helm upgrade): the texts in the values, both pods on one catalog"
T_NOW="EXAMPLE processing text (e2e)"; T_IT="ESEMPIO testo trattamento (e2e)"; T_OLD="EXAMPLE old processing text (e2e)"; T_NEWS="EXAMPLE newsletter text (e2e)"
URL_EN="https://example.com/privacy/en"   # on the English text only: the Italian one has none
{
  cat <<YAML
accessRequest:
  consent:
    enabled: true
    defaultLanguage: en
    processing:
      kind: consent
      current: "2026-12"
      versions:
        - name: "2026-06"
          texts:
            - language: en
              text: "$T_OLD"
        - name: "2026-12"
          texts:
            - language: en
              text: "$T_NOW"
              noticeUrl: "$URL_EN"
            - language: it
              text: "$T_IT"
YAML
  if [ "$CRM_ON" = true ]; then cat <<YAML
    newsletter:
      current: "2026-12"
      versions:
        - name: "2026-12"
          texts:
            - language: en
              text: "$T_NEWS"
  crm:
    hubspot:
      newsletterSubscriptionTypeId: 7
YAML
  fi
} > "$W/consent-on.yaml"
helm upgrade il "$W/identity-lifecycle" -n krateo-system "${CONSENT_VALUES[@]}" -f "$W/consent-on.yaml" --wait --timeout 5m > "$W/consent-up.log" 2>&1 \
  && cpass "helm upgrade with accessRequest.consent on" || { cfail "helm upgrade with consent on"; cat "$W/consent-up.log"; }
for d in identity-lifecycle-controller identity-lifecycle-intake; do kubectl -n krateo-system rollout status deploy/$d --timeout=180s >/dev/null 2>&1; done
waitFor 60 curl -sf -o /dev/null http://localhost:18090/healthz && cpass "the intake answers on its new pod" || cfail "the intake does not answer"
SUMS=$(for d in identity-lifecycle-controller identity-lifecycle-intake; do kubectl -n krateo-system get deploy $d -o jsonpath='{.spec.template.metadata.annotations.checksum/consent}'; echo; done | sort -u | grep -c .)
cexpect "$SUMS" 1 "the controller and the intake carry the same catalog checksum (one catalog)"
cexpect "$(kubectl -n krateo-system get cm identity-lifecycle-consent -o jsonpath='{.data.catalog\.json}' | jq -r '.processing.versions|map(.name)|join(",")')" "2026-06,2026-12" "the ConfigMap keeps the old version beside the offered one"
waitFor 30 sh -c "curl -sf $CFG | jq -e '.consent' >/dev/null" || true
CJ=$(curl -s "$CFG")
cexpect "$(jq -r '.consent.processing.current' <<<"$CJ")/$(jq -r '[.consent.processing.texts[].version]|join(",")' <<<"$CJ")" "2026-12/2026-12/en,2026-12/it" "the config route offers the texts of the current version, in both languages"
cexpect "$(jq -r '.consent.defaultLanguage' <<<"$CJ")" en "and the default language"
cexpect "$(jq -r '[.consent.processing.texts[]|select(has("noticeUrl"))|.language]|join(",")' <<<"$CJ")" en "the notice address is served on the text that has one, and on no other"
cexpect "$(jq -r '.consent.processing.texts[]|select(.language=="en")|.noticeUrl' <<<"$CJ")" "$URL_EN" "and it is the address of the values"
cexpect "$(jq -r '[.consent.newsletter.texts[]?|select(has("noticeUrl"))]|length' <<<"$CJ")" 0 "no newsletter text carries one"
cexpect "$(jq -r '[.consent.processing.texts[].text|select(test("old"))]|length' <<<"$CJ")" 0 "no older text is served"
cexpect "$(jq -r '.consent|has("newsletter")' <<<"$CJ")" "$CRM_ON" "the newsletter is offered exactly when the CRM can receive it (CRM on: $CRM_ON)"
cexpect "$(jq -r '[.. | strings | select(test("^[0-9a-f]{64}$"))] | length' <<<"$CJ")" 0 "no fingerprint is served"

step "C3. refusals: 409 with a code, nothing filed"
r() { local code; code=$(curl -s -o "$W/resp" -w '%{http_code}' -H 'Content-Type: application/json' -d "$1" "$IN"); echo "$code/$(code_of)"; }
cexpect "$(r "$(cbody a1@$CE 2026-06/en)")" "409/ConsentTextChanged/processingConsentVersion" "a version no longer offered is refused: ConsentTextChanged"
cexpect "$(jq -r '.error' "$W/resp")" "the text has changed, please read it again" "and the sentence is for people"
cexpect "$(r "$(cbody a2@$CE)")" "409/ConsentTextChanged/processingConsentVersion" "no version (an older form): ConsentTextChanged"
cexpect "$(r "$(cbody a3@$CE 2026-12/de)")" "409/ConsentTextChanged/processingConsentVersion" "a language the version lacks: ConsentTextChanged"
cexpect "$(r "$(cbody a4@$CE 2030-01/en)")" "409/ConsentTextChanged/processingConsentVersion" "an unknown version: ConsentTextChanged"
if [ "$CRM_ON" = true ]; then
  cexpect "$(r "$(cbody a5@$CE 2026-12/en true)")" "409/ConsentTextChanged/newsletterConsentVersion" "a newsletter consent without its version: ConsentTextChanged"
  cexpect "$(r "$(cbody a6@$CE 2026-12/en true 2026-06/en)")" "409/ConsentTextChanged/newsletterConsentVersion" "a newsletter consent to a text no longer offered: ConsentTextChanged"
else
  cexpect "$(r "$(cbody a5@$CE 2026-12/en true 2026-12/en)")" "409/ConsentNotOffered/consentNewsletter" "a newsletter consent that is not offered: ConsentNotOffered (nothing receives it)"
fi
# a6 is sent only when the CRM copy is on (the form that names a newsletter text no longer offered)
SENT="a1 a2 a3 a4 a5"; [ "$CRM_ON" = true ] && SENT="$SENT a6"
cexpect "$(for n in $SENT; do nosub "$n@$CE" && echo -n x; done)" "$([ "$CRM_ON" = true ] && echo xxxxxx || echo xxxxx)" "none of the refused forms filed a submission"

step "C4. a valid form: the service records the version, the fingerprint of that text and the time"
E_C="consent@$CE"
T0=$(date -u +%s)
cexpect "$(post "$(cbody $E_C 2026-12/it)")" 202 "a form naming the offered Italian text is accepted"
SUBC=$(subname "$E_C")
waitFor 15 kubectl -n $NS get accessrequestsubmission "$SUBC" || cfail "no submission"
cexpect "$(kubectl -n $NS get accessrequestsubmission "$SUBC" -o jsonpath='{.spec.consent.processing.version}')" 2026-12/it "the submission records the version id"
cexpect "$(kubectl -n $NS get accessrequestsubmission "$SUBC" -o jsonpath='{.spec.consent.processing.sha256}')" "$(sha "$T_IT")" "and the SHA-256 of that very text"
AT=$(kubectl -n $NS get accessrequestsubmission "$SUBC" -o jsonpath='{.spec.consent.processing.at}')
cexpect "$([ $(( $(date -u -d "$AT" +%s) - T0 )) -ge -5 ] && [ $(( $(date -u -d "$AT" +%s) - T0 )) -le 120 ] && echo near)" near "and the time the intake accepted it ($AT)"
cexpect "$(kubectl -n $NS get accessrequestsubmission "$SUBC" -o jsonpath='{.spec.consent.newsletter}')" "" "no newsletter record when none was given"
cexpect "$(kubectl -n $NS get accessrequestsubmission "$SUBC" -o jsonpath='{.spec.consent.processing.noticeUrl}')" "" "the Italian record has no notice address (its text has none)"
E_EN="consenten@$CE"
cexpect "$(post "$(cbody $E_EN 2026-12/en)")" 202 "a form naming the offered English text is accepted"
waitFor 15 kubectl -n $NS get accessrequestsubmission "$(subname $E_EN)" || cfail "no submission"
cexpect "$(kubectl -n $NS get accessrequestsubmission "$(subname $E_EN)" -o jsonpath='{.spec.consent.processing.noticeUrl}')" "$URL_EN" "the English record carries the notice address of that text"
cexpect "$(kubectl -n $NS get accessrequestsubmission "$(subname $E_EN)" -o jsonpath='{.spec.consent.processing.sha256}')" "$(sha "$T_NOW")" "and the fingerprint is the text's alone"
cexpect "$(post "$(cbody noticeform@$CE 2026-12/en | jq -c '. + {noticeUrl: "https://example.invalid/mine"}')")/$(jq -r '.fields|join(",")' "$W/resp")" "400/body" "a form that sends a notice address is refused like any unknown key (the 400 does not name the key, by design: the same form without it is accepted above, and that is the control)"
nosub "noticeform@$CE" && cpass "and nothing was filed"
if [ "$CRM_ON" = true ]; then
  E_N="consentnews@$CE"
  cexpect "$(post "$(cbody $E_N 2026-12/en true 2026-12/en)")" 202 "a newsletter consent to the offered text is accepted"
  waitFor 15 kubectl -n $NS get accessrequestsubmission "$(subname $E_N)" || cfail "no submission"
  cexpect "$(kubectl -n $NS get accessrequestsubmission "$(subname $E_N)" -o jsonpath='{.spec.consent.newsletter.version}/{.spec.consent.newsletter.sha256}')" "2026-12/en/$(sha "$T_NEWS")" "the newsletter record: its version and the fingerprint of its text"
fi
confirm_by_email "$E_C" cconsent
R_C=$(arname "$E_C")
confirm_by_email "$E_EN" cconsenten
R_EN=$(arname "$E_EN")
# A request that holds a record and is left Pending: the repeat-notice path of the way back needs a request in review (C8b).
E_REP="consentrep@$CE"
cexpect "$(post "$(cbody $E_REP 2026-12/en)")" 202 "a form for the request that stays in review is accepted"
waitFor 15 kubectl -n $NS get accessrequestsubmission "$(subname $E_REP)" || cfail "no submission for the request that stays in review"
confirm_by_email "$E_REP" cconsentrep
R_REP=$(arname "$E_REP")
cexpect "$(ar "$R_REP" '{.spec.consent.processing.version}')" 2026-12/en "the request that stays in review holds its record"
cexpect "$(ar "$R_EN" '{.spec.consent.processing.noticeUrl}')" "$URL_EN" "the English request carries the same notice address, unchanged"
cexpect "$(ar "$R_C" '{.spec.consent.processing.version}/{.spec.consent.processing.sha256}/{.spec.consent.processing.at}')" "2026-12/it/$(sha "$T_IT")/$AT" "the request carries the same record, unchanged"

# A request whose record carries its text (put there by hand: the service does not write the text yet) is copied, decided and deleted
# normally, and one whose text does not match its SHA-256 holds the copy.
for k in text badtext; do
  E_T="consent$k@$CE"; SUB_T=$(subname "$E_T")
  TEXT_T="$T_NOW"; [ "$k" = badtext ] && TEXT_T="$T_NOW, changed"
  kubectl apply -f - >/dev/null <<YAML && cpass "a submission whose record carries a text ($k) filed by hand" || cfail "could not file the submission ($k)"
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequestSubmission
metadata:
  name: $SUB_T
  namespace: $NS
spec:
  firstName: E2E
  lastName: Text
  email: $E_T
  company: e2e
  country: IT
  useCase: text in the record
  consentProcessing: true
  source: portal
  consent:
    processing:
      kind: consent
      version: 2026-12/en
      sha256: $(sha "$T_NOW")
      text: "$TEXT_T"
      at: $AT
YAML
  confirm_by_email "$E_T" cthere$k
  R_T=$(arname "$E_T")
  cexpect "$(ar "$R_T" '{.spec.consent.processing.text}')" "$TEXT_T" "the request carries the text of the record unchanged ($k)"
  if [ "$CRM_ON" = true ]; then
    JP_ATT='{.status.crm.copyAttemptedAt}'; JP_MSG='{.status.conditions[?(@.type=="CRMSynced")].message}'
    if [ "$k" = badtext ]; then
      # held: the condition says why, and the copy was never begun (no attempt time is stored before a send)
      waitFor 90 sh -c "kubectl -n $NS get accessrequest $R_T -o jsonpath='$JP_MSG' | grep -q 'recorded with the request'" \
        && cpass "a text that does not match its SHA-256 holds the copy: $(ar "$R_T" "$JP_MSG")" || cfail "no CRMSynced condition says the copy is held: '$(ar "$R_T" "$JP_MSG")'"
      cexpect "$(ar "$R_T" "$JP_ATT")" "" "and the held copy was never begun (no attempt time)"
    else
      # sent: the CRMSynced condition exists and the controller finished one try (failures >= 1: the CRM of this run is unreachable, so the
      # try fails); the reason is not one of the record, and a copy held for the record would say so in this very message
      waitFor 90 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $R_T -o jsonpath='$JP_MSG')\" ] && [ \"\$(kubectl -n $NS get accessrequest $R_T -o jsonpath='{.status.crm.failures}')\" -ge 1 ]" \
        && cpass "the copy of a matching text finished one try: the CRMSynced condition exists" || cfail "no CRMSynced condition and a finished try after the wait"
      TMSG=$(ar "$R_T" "$JP_MSG")
      grep -qE 'not in the catalog|not configured|recorded with the request|fingerprint' <<<"$TMSG" && cfail "the copy of a matching text is held: $TMSG" || cpass "and its message is not about the record (message: ${TMSG:-none}; attempt time: '$(ar "$R_T" "$JP_ATT")')"
      [ -n "$TMSG" ] || cfail "the condition has no message"
    fi
  fi
  decide "$R_T" Rejected >/dev/null 2>&1 && cpass "the request that holds a text is decided ($k)" || cfail "the request that holds a text could not be decided ($k)"
  waitFor 30 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_T -o jsonpath='{.status.phase}')\" = Rejected ]" && cpass "it reaches Rejected ($k)" || cfail "it did not reach Rejected ($k)"
  cexpect "$(ar "$R_T" '{.spec.consent.processing.text}')" "$TEXT_T" "and its text is still the record's own ($k)"
  kubectl -n $NS "${ADMIN[@]}" delete accessrequest "$R_T" --wait=false >/dev/null 2>&1 && cpass "its delete is accepted ($k)" || cfail "its delete was refused ($k)"
  waitFor 90 sh -c "! kubectl -n $NS get accessrequest $R_T >/dev/null 2>&1" && cpass "and it is deleted normally ($k)" || cfail "the request that holds a text did not go ($k)"
done

step "C5. nobody can change the record, administrators included"
for patch in \
  '{"spec":{"consent":{"processing":{"version":"2026-06/en","sha256":"'"$(sha "$T_OLD")"'","at":"'"$AT"'"}}}}' \
  '{"spec":{"consent":{"processing":{"version":"2026-12/it","sha256":"'"$(sha "$T_IT")"'","at":"2020-01-01T00:00:00Z"}}}}' \
  '{"spec":{"consent":null}}'; do
  out=$(kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$R_C" --type merge -p "$patch" 2>&1); rc=$?
  [ $rc -ne 0 ] && grep -q 'only spec.decision may change' <<<"$out" && cpass "a decider's patch of the record is refused: only spec.decision may change" || cfail "a decider's patch was not refused: $out"
  out=$(kubectl -n $NS patch accessrequest "$R_C" --type merge -p "$patch" 2>&1); rc=$?
  [ $rc -ne 0 ] && grep -q 'only spec.decision may change' <<<"$out" && cpass "and the cluster administrator's" || cfail "the cluster administrator's patch was not refused: $out"
done
# Controls: the same records, patched with their own values, are accepted (a rule that refused every patch of the record would
# pass every refusal row below and above). A patch that changes nothing may be answered "no change" without the rule being
# evaluated: this proves "not refused", not that the rule ran (the refusal rows prove that).
out=$(kubectl -n $NS patch accessrequest "$R_C" --type merge -p '{"spec":{"consent":{"processing":{"version":"2026-12/it","sha256":"'"$(sha "$T_IT")"'","at":"'"$AT"'"}}}}' 2>&1) \
  && cpass "control: a patch that repeats the record's own values is accepted (the cluster administrator's)" || cfail "control: the record's own values were refused: $out"
out=$(kubectl -n $NS "${ADMIN[@]}" patch accessrequest "$R_C" --type merge -p '{"spec":{"consent":{"processing":{"version":"2026-12/it","sha256":"'"$(sha "$T_IT")"'","at":"'"$AT"'"}}}}' 2>&1) \
  && cpass "control: and a decider's" || cfail "control: the record's own values were refused to a decider: $out"
out=$(kubectl -n $NS patch accessrequest "$R_EN" --type merge -p '{"spec":{"consent":{"processing":{"noticeUrl":"'"$URL_EN"'"}}}}' 2>&1) \
  && cpass "control: the notice address, patched with its own value, is accepted" || cfail "control: the notice address' own value was refused: $out"
for patch in \
  '{"spec":{"consent":{"processing":{"version":"2026-12/en","sha256":"'"$(sha "$T_NOW")"'","at":"'"$AT"'","noticeUrl":"https://example.invalid/other"}}}}' \
  '{"spec":{"consent":{"processing":{"version":"2026-12/en","sha256":"'"$(sha "$T_NOW")"'","at":"'"$AT"'","noticeUrl":null}}}}'; do
  out=$(kubectl -n $NS patch accessrequest "$R_EN" --type merge -p "$patch" 2>&1); rc=$?
  [ $rc -ne 0 ] && grep -q 'only spec.decision may change' <<<"$out" && cpass "the notice address of a record cannot be changed or removed" || cfail "a change of the notice address was not refused: $out"
done
cexpect "$(ar "$R_EN" '{.spec.consent.processing.noticeUrl}')" "$URL_EN" "the notice address is what it was"
# a complete record (kind included), so that it is the rule that refuses it and not a missing field
out=$(kubectl -n $NS patch accessrequest "$R_OLD" --type merge -p '{"spec":{"consent":{"processing":{"kind":"notice","version":"2026-12/en","sha256":"'"$(sha "$T_NOW")"'","at":"'"$AT"'"}}}}' 2>&1); rc=$?
[ $rc -ne 0 ] && grep -q 'only spec.decision may change' <<<"$out" && cpass "a record cannot be added to a request filed before (no after-the-fact proof)" || cfail "a record was added to an old request: $out"
cexpect "$(ar "$R_C" '{.spec.consent.processing.version}/{.spec.consent.processing.sha256}/{.spec.consent.processing.at}')" "2026-12/it/$(sha "$T_IT")/$AT" "the record is what it was"
decide "$R_C" Approved >/dev/null 2>&1 && cpass "control: a decision still goes through" || cfail "control: the decision was refused"
cexpect "$(ar "$R_C" '{.spec.decision}')" Approved "the decision is Approved"
cexpect "$(ar "$R_C" '{.spec.consent.processing.sha256}')" "$(sha "$T_IT")" "and the record is still the same after the decision"

step "C6. what was filed before the feature was on"
cexpect "$(ar "$R_OLD" '{.spec.decision}')" Pending "the request filed before is still Pending"
decide "$R_OLD" Rejected >/dev/null 2>&1 && cpass "and decidable (Rejected)" || cfail "the old request cannot be decided"
waitFor 30 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_OLD -o jsonpath='{.status.phase}')\" = Rejected ]" && cpass "it reaches Rejected" || cfail "the old request did not reach Rejected"
kubectl -n $NS delete accessrequest "$R_OLD" --wait=true --timeout=60s >/dev/null 2>&1 && cpass "and is deleted normally" || cfail "the old request could not be deleted"
link_parts "$E_FLIGHT"
cexpect "$(ask username-checks "$LSUB" "$LTOK" cflight)" available "the submission left unconfirmed before is checked after"
cexpect "$(ask confirmations "$LSUB" "$LTOK" cflight)" filed "and filed"
waitFor 30 kubectl -n $NS get accessrequest "$(arname $E_FLIGHT)" && cpass "its request exists" || cfail "no request"
cexpect "$(ar "$(arname $E_FLIGHT)" '{.spec.consent}')" "" "and carries no record (it was shown no versioned text)"

step "C7. consent versions OFF again"
helm upgrade il "$W/identity-lifecycle" -n krateo-system "${CONSENT_VALUES[@]}" --wait --timeout 5m > "$W/consent-down.log" 2>&1 \
  && cpass "helm upgrade with the consent values removed" || { cfail "helm upgrade, consent off"; cat "$W/consent-down.log"; }
for d in identity-lifecycle-controller identity-lifecycle-intake; do kubectl -n krateo-system rollout status deploy/$d --timeout=180s >/dev/null 2>&1; done
waitFor 60 curl -sf -o /dev/null http://localhost:18090/healthz
cexpect "$(curl -s "$CFG" | jq -r 'has("consent")')" false "the config route carries no consent key again"
cexpect "$(post "$(body again@$CE)")" 202 "a form with no versions files again"
cexpect "$(kubectl -n krateo-system get cm identity-lifecycle-consent -o name 2>/dev/null)" "" "the catalog ConfigMap is gone"
cexpect "$(ar "$R_C" '{.spec.consent.processing.version}/{.spec.consent.processing.sha256}')" "2026-12/it/$(sha "$T_IT")" "a request that holds a record keeps it"

if [ -n "${UPGRADE_FROM:-}" ]; then
  step "C8. the way back: the published release $UPGRADE_FROM again, the CRDs of this tree kept"
  # A submission with a record, filed by hand (as the cluster administrator: the intake of $UPGRADE_FROM files none), to MEASURE what a
  # controller that does not know the field does with it.
  E_BACK="back@$CE"; SUBB=$(subname "$E_BACK")
  # Does the start version DECLARE spec.consent and the new status fields (0.24.0 and later, compared as numbers)? Then the way back
  # loses nothing and what is REQUIRED is the opposite of what an older release does. Derived from the version, not from the arm's name.
  # Two different facts, each compared as numbers: KNOWS = the release DECLARES the field (0.24.0 and later: nothing is lost on a whole-object
  # write, a deletion finishes); COPIES = its controller also COPIES the record from a submission into the request it files (0.25.0 and later).
  if [ "$(printf '%s\n%s\n' "$UPGRADE_FROM" 0.24.0 | sort -V | head -1)" = 0.24.0 ]; then KNOWS=1; else KNOWS=0; fi
  if [ "$(printf '%s\n%s\n' "$UPGRADE_FROM" 0.25.0 | sort -V | head -1)" = 0.25.0 ]; then COPIES=1; else COPIES=0; fi
  # The request that holds a record and is Rejected, so that a decider may delete it on the old release (C8b below).
  decide "$R_EN" Rejected >/dev/null 2>&1 && cpass "before the way back: the request that holds a record is Rejected" || cfail "the request with a record could not be rejected"
  helm upgrade il oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version "$UPGRADE_FROM" -n krateo-system \
    -f "$W/values-released.yaml" -f "$W/crm-off-released.yaml" --set image.repository=ghcr.io/krateo-platformops/identity-lifecycle \
    --set "image.tag=$UPGRADE_FROM@$UPGRADE_FROM_IMAGE_DIGEST" --wait --timeout 5m > "$W/consent-back.log" 2>&1 \
    && cpass "helm upgrade il to the published $UPGRADE_FROM" || { cfail "the way back"; cat "$W/consent-back.log"; }
  cexpect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "ghcr.io/krateo-platformops/identity-lifecycle:$UPGRADE_FROM@$UPGRADE_FROM_IMAGE_DIGEST" "the controller runs $UPGRADE_FROM"
  cexpect "$(kubectl -n krateo-system get pods -l app.kubernetes.io/name=identity-lifecycle -o jsonpath='{.items[*].status.containerStatuses[0].restartCount}' | tr ' ' '\n' | sort -u | tr -d '\n')" 0 "and does not restart"
  cexpect "$(ar "$R_C" '{.spec.consent.processing.sha256}')" "$(sha "$T_IT")" "the record on an existing request survives the old controller (the CRDs are this tree's)"
  cexpect "$(ar "$R_C" '{.spec.decision}')" Approved "and the request is as it was"
  # the old controller's mail has the old wording up to 0.20.0 (the same rule as the arm's start): look for that subject, and restore it at the end
  CONFIRM_SUBJECT_C8_SAVED="$CONFIRM_SUBJECT"
  if from_ge 0.21.0; then CONFIRM_SUBJECT="$CONFIRM_SUBJECT_NEW"; else CONFIRM_SUBJECT="$CONFIRM_SUBJECT_OLD"; fi
  # the new pod must be up behind the port-forward before the old intake is asked (the forward is bound to a pod that is gone)
  for d in identity-lifecycle-controller identity-lifecycle-intake; do kubectl -n krateo-system rollout status deploy/$d --timeout=180s >/dev/null 2>&1; done
  waitFor 60 curl -sf -o /dev/null http://localhost:18090/healthz && cpass "the old intake answers on its new pod" || cfail "the old intake does not answer"
  cexpect "$(post "$(body backagain@$CE)")" 202 "the old intake files a form with no versions"
  kubectl apply -f - >/dev/null <<YAML && cpass "a submission with a record filed by hand" || cfail "could not file the submission"
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequestSubmission
metadata:
  name: $SUBB
  namespace: $NS
spec:
  firstName: E2E
  lastName: Back
  email: $E_BACK
  company: e2e
  country: IT
  useCase: way back
  consentProcessing: true
  source: portal
  consent:
    processing:
      kind: consent
      version: 2026-12/en
      sha256: $(sha "$T_NOW")
      at: $AT
YAML
  waitFor 60 sh -c "[ -n \"\$(kubectl -n $NS get accessrequestsubmission $SUBB -o jsonpath='{.status.tokenHash}')\" ]" || true
  # the old controller stores the token hash BEFORE it sends the mail: wait (bounded) for the mail, not only for the hash
  for _ in $(seq 1 30); do [ "$(confmails "$E_BACK")" -ge 1 ] && break; sleep 2; done
  link_parts "$E_BACK"
  if [ -n "$LTOK" ]; then
    ask username-checks "$LSUB" "$LTOK" cback >/dev/null; ask confirmations "$LSUB" "$LTOK" cback >/dev/null
    waitFor 30 kubectl -n $NS get accessrequest "$(arname $E_BACK)" || true
    # A start version that does not declare the field drops it (printed); one that declares it keeps it (required).
    GOT_REC=$(ar "$(arname $E_BACK)" '{.spec.consent.processing.version}')
    echo "      measured: the request filed by $UPGRADE_FROM from a submission with a record carries consent version: '$GOT_REC' (empty = the record is lost)"
    if [ "$COPIES" = 1 ]; then
      [ -n "$GOT_REC" ] && cpass "$UPGRADE_FROM copies the record: the request it filed carries it" || cfail "$UPGRADE_FROM should copy the record into the request it files, and did not"
    elif [ "$KNOWS" = 1 ]; then
      # declares the field but does not copy it from a submission (README, "Rollout"): the record must be EMPTY, so that this row stays a real check
      [ -z "$GOT_REC" ] && cpass "$UPGRADE_FROM declares the field but does not copy it: the request it filed carries no record" || cfail "$UPGRADE_FROM does not copy a record from a submission and the request carries '$GOT_REC'"
    fi
  else
    cfail "no confirmation mail for the way-back submission"
  fi
  CONFIRM_SUBJECT="$CONFIRM_SUBJECT_C8_SAVED"

  step "C8b. what $UPGRADE_FROM does with a request that holds a record (this tree's CRDs kept)"
  # A controller whose Go type has no spec.consent writes a request back WITHOUT it: the removal of its finalizer is an update of the
  # whole object, and the rule "only spec.decision may change" refuses that. A start version below 0.24.0 is asserted to hang with that
  # refusal; from 0.24.0 on (it declares the fields) the request must go. KNOWS says which, from the version compared as numbers.
  T_C8B=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  kubectl -n $NS "${ADMIN[@]}" delete accessrequest "$R_EN" --wait=false >/dev/null 2>&1 \
    && cpass "the delete of the Rejected request that holds a record is accepted" || cfail "the delete of the request that holds a record was refused at once"
  HUNG=0
  if waitFor 60 sh -c "! kubectl -n $NS get accessrequest $R_EN >/dev/null 2>&1"; then
    echo "      measured: $UPGRADE_FROM finished the deletion of a request that holds a record"
    [ "$KNOWS" = 1 ] && cpass "$UPGRADE_FROM declares the field: the request that holds a record is deleted normally" \
      || cfail "$UPGRADE_FROM does not declare the field and should hang on the deletion of a request that holds a record: it finished it"
  else
    [ "$KNOWS" = 1 ] && cfail "$UPGRADE_FROM should delete a request that holds a record normally, and it hangs"
    HUNG=1
    cexpect "$([ -n "$(ar "$R_EN" '{.metadata.deletionTimestamp}')" ] && echo deleting)" deleting "the request that holds a record stays in deletion on $UPGRADE_FROM"
    MSGL=$(kubectl -n krateo-system logs deploy/identity-lifecycle-controller --since-time="$T_C8B" 2>&1 | grep -m1 'only spec.decision may change' | cut -c1-500)
    [ -n "$MSGL" ] && cpass "and the API server's reason is the rule: only spec.decision may change" || cfail "the request hangs, but the controller log has no such refusal"
    echo "      measured: $UPGRADE_FROM's log: $MSGL"
  fi
  # Control: a request WITHOUT a record (the one $UPGRADE_FROM filed above) is deleted normally by the same release.
  R_BK=$(arname "$E_BACK")
  if [ -n "$(ar "$R_BK" '{.metadata.name}')" ]; then
    # The silent case: a status field the release does not declare is dropped by its next status write. contactBeforeCopy is set by hand
    # through the status subresource, then a decision makes the release write the status once.
    # The control is the API server's answer to the write itself: a second read could already see the next status write of $UPGRADE_FROM.
    SET_CBC=$(kubectl -n $NS patch accessrequest "$R_BK" --subresource=status --type merge -p '{"status":{"crm":{"contactBeforeCopy":"absent"}}}' -o jsonpath='{.status.crm.contactBeforeCopy}' 2>&1) \
      && cexpect "$SET_CBC" absent "control: contactBeforeCopy is set on the request" || cfail "contactBeforeCopy could not be set through the status subresource: $SET_CBC"
    decide "$R_BK" Rejected >/dev/null 2>&1 || cfail "control: the request without a record could not be rejected"
    waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $R_BK -o jsonpath='{.status.phase}' 2>/dev/null)\" = Rejected ]" || echo "      (the status did not reach Rejected within 60 s)"
    KEPT_CBC=$(ar "$R_BK" '{.status.crm.contactBeforeCopy}')
    echo "      measured: after one status write by $UPGRADE_FROM, status.crm.contactBeforeCopy is '$KEPT_CBC' (empty = lost)"
    if [ "$KNOWS" = 1 ]; then
      cexpect "$KEPT_CBC" absent "$UPGRADE_FROM declares the status field: it stays after the release wrote the status"
    else
      cexpect "$KEPT_CBC" "" "a release that does not declare the status field loses it at its next status write"
    fi
    kubectl -n $NS "${ADMIN[@]}" delete accessrequest "$R_BK" --wait=false >/dev/null 2>&1 || cfail "control: the delete was refused"
    waitFor 90 sh -c "! kubectl -n $NS get accessrequest $R_BK >/dev/null 2>&1" \
      && cpass "control: a request without a record is deleted normally on $UPGRADE_FROM" || cfail "control: a request without a record did not go on $UPGRADE_FROM"
  else
    cfail "control: no request without a record to delete (the way-back mail row above failed)"
  fi
  # A second form from the address of a request that holds a record and is in review. By design NO confirmation mail goes out for it
  # (a submission whose address has a request is dropped at once, in every release); from 0.9.0 on the controller sends ONE repeat
  # notice instead, and to claim its window it updates the whole request. So the outcome is: a release that declares the fields
  # finishes the submission and marks the request; an older one cannot update the request, so the submission stays and is retried.
  # Releases before 0.9.0 have no repeat notice: they drop the submission and touch nothing.
  if [ "$(printf '%s\n%s\n' "$UPGRADE_FROM" 0.9.0 | sort -V | head -1)" = 0.9.0 ]; then HASREP=1; else HASREP=0; fi
  CONFIRM_SUBJECT_C8B_SAVED="$CONFIRM_SUBJECT"
  if from_ge 0.21.0; then CONFIRM_SUBJECT="$CONFIRM_SUBJECT_NEW"; else CONFIRM_SUBJECT="$CONFIRM_SUBJECT_OLD"; fi
  # Control: a form from a fresh address gets its confirmation mail from this release (so that "no mail" below means something).
  E_FRESH="fresh@$CE"
  if [ "$(post "$(body "$E_FRESH")")" = 202 ]; then
    for _ in $(seq 1 30); do [ "$(confmails "$E_FRESH")" -ge 1 ] && break; sleep 2; done
    cexpect "$([ "$(confmails "$E_FRESH")" -ge 1 ] && echo arrived)" arrived "control: a form from a fresh address gets a confirmation mail from $UPGRADE_FROM"
  else
    cfail "control: the old intake did not accept a form from a fresh address"
  fi
  N0=$(confmails "$E_REP")
  T_REP=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  REPEAT_UID=""
  SUBREP=$(subname "$E_REP")
  if [ "$(post "$(body "$E_REP")")" = 202 ]; then
    cpass "the old intake files a second form from the address of a request that holds a record"
    waitFor 15 kubectl -n $NS get accessrequestsubmission "$SUBREP" >/dev/null 2>&1 || true
    REPEAT_UID=$(kubectl -n $NS get accessrequestsubmission "$SUBREP" -o jsonpath='{.metadata.uid}' 2>/dev/null)
    sleep 45
    cexpect "$(confmails "$E_REP")" "$N0" "by design no confirmation mail goes out for an address that has a request"
    STAYS=$([ -n "$REPEAT_UID" ] && [ "$(kubectl -n $NS get accessrequestsubmission "$SUBREP" -o jsonpath='{.metadata.uid}' 2>/dev/null)" = "$REPEAT_UID" ] && echo yes || echo no)
    MARK=$(ar "$R_REP" '{.metadata.annotations.access\.krateo\.io/repeat-notice-at}')
    REFUSED=$(kubectl -n krateo-system logs deploy/identity-lifecycle-controller --since-time="$T_REP" 2>&1 | grep 'cannot record the repeat notice' | grep -c 'only spec.decision may change')
    echo "      measured: 45 s after the second form the submission stays: $STAYS; the request's repeat-notice mark: '${MARK}'; repeat notices refused in the controller log since the form: $REFUSED"
    if [ "$KNOWS" = 1 ] && [ "$HASREP" = 1 ]; then
      cexpect "$STAYS" no "$UPGRADE_FROM declares the fields: the repeated form is finished"
      [ -n "$MARK" ] && cpass "and the request carries the repeat-notice mark" || cfail "the request has no repeat-notice mark"
    elif [ "$HASREP" = 1 ]; then
      cexpect "$STAYS" yes "$UPGRADE_FROM does not declare the fields: the repeated form stays and is retried, as documented"
      [ "$REFUSED" -ge 1 ] && cpass "and the reason is the rule: only spec.decision may change" || cfail "the form stays, but the controller log has no refused repeat notice"
    else
      cexpect "$STAYS" no "$UPGRADE_FROM has no repeat notice: the repeated form is dropped and the request is not touched"
    fi
  else
    cfail "the old intake did not accept the second form (HTTP $(cut -c1-200 "$W/resp" 2>/dev/null))"
  fi
  CONFIRM_SUBJECT="$CONFIRM_SUBJECT_C8B_SAVED"
  # Forward again to this tree (the feature off, as before the way back): everything that hung finishes by itself.
  helm upgrade il "$W/identity-lifecycle" -n krateo-system "${CONSENT_VALUES[@]}" --wait --timeout 5m > "$W/consent-fwd.log" 2>&1 \
    && cpass "helm upgrade il forward again to this tree" || { cfail "the roll forward"; cat "$W/consent-fwd.log"; }
  for d in identity-lifecycle-controller identity-lifecycle-intake; do kubectl -n krateo-system rollout status deploy/$d --timeout=180s >/dev/null 2>&1; done
  waitFor 60 curl -sf -o /dev/null http://localhost:18090/healthz || true
  if [ "$HUNG" = 1 ]; then
    waitFor 150 sh -c "! kubectl -n $NS get accessrequest $R_EN >/dev/null 2>&1" \
      && cpass "after the roll forward the deletion that hung finishes by itself" || cfail "the deletion that hung did not finish after the roll forward"
  fi
  if [ "${STAYS:-no}" = yes ]; then
    waitFor 150 sh -c "[ \"\$(kubectl -n $NS get accessrequestsubmission $SUBREP -o jsonpath='{.metadata.uid}' 2>/dev/null)\" != \"$REPEAT_UID\" ]" \
      && cpass "after the roll forward the second submission that stayed finishes by itself" || cfail "the second submission that stayed was not finished after the roll forward"
  fi
fi
