#!/usr/bin/env bash
# The three cases of the form run, with plain curl requests, against the held installation (see README.md):
# 1 normal (202), 2 a new text version while the form is open (409 ConsentTextChanged), 3 the newsletter taken away
# while the form is open (409 ConsentNotOffered). Uses switch.sh, so it needs CONSENT_FORM_DIR and the cluster's KUBECONFIG.
# Prints PASS / FAIL lines and exits 1 on any FAIL. Every request uses an example address and leaves a submission behind.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
API=http://localhost:18090/request-access/api/v1
FAILS=0
check() { if [ "$1" = "$2" ]; then echo "PASS  $3"; else echo "FAIL  $3 (got '$1', want '$2')"; FAILS=$((FAILS+1)); fi; }
form() { # form <email> <processing-version> [newsletter-version]
  jq -nc --arg e "$1" --arg p "$2" --arg n "${3:-}" '{firstName:"Form",lastName:"Run",email:$e,company:"Example",
    country:"IT",useCase:"form run",consentProcessing:true,consentNewsletter:($n != ""),website:"",processingConsentVersion:$p}
    + (if $n != "" then {newsletterConsentVersion:$n} else {} end)'
}
send() { # send <body>: "<http code> <code> <fields>" of the answer
  local out; out=$(mktemp)
  local c; c=$(curl -s -m 20 -o "$out" -w '%{http_code}' -H 'Content-Type: application/json' -d "$1" "$API/requests")
  echo "$c $(jq -r '[.code // "-", (.fields // [] | join(","))] | join(" ")' "$out" 2>/dev/null)"
  rm -f "$out"
}
offered() { curl -s -m 10 "$API/config" | jq -r "$1"; }

echo "== case 1: normal"
"$HERE/switch.sh" 1 >/dev/null || { echo "FAIL  switch 1"; exit 1; }
check "$(offered '.consent.processing.current')" 2026-12 "the form is offered processing text 2026-12"
check "$(offered '[.consent.processing.texts[].version] | join(",")')" "2026-12/en,2026-12/it" "in English and Italian"
check "$(offered '.consent.newsletter.current')" 2026-12 "and the newsletter 2026-12"
check "$(send "$(form c1-en@example.invalid 2026-12/en 2026-12/en)")" "202 - " "a request with the ids of the English texts, newsletter ticked: accepted"
check "$(send "$(form c1-it@example.invalid 2026-12/it 2026-12/it)")" "202 - " "a request with the ids of the Italian texts: accepted"

echo "== case 2: a new text version while the form is open"
"$HERE/switch.sh" 1 >/dev/null || { echo "FAIL  switch 1"; exit 1; }
OPEN=$(offered '.consent.processing.texts[0].version')
"$HERE/switch.sh" 2 >/dev/null || { echo "FAIL  switch 2"; exit 1; }
check "$(send "$(form c2-old@example.invalid "$OPEN")")" "409 ConsentTextChanged processingConsentVersion" "the form opened under $OPEN submits: ConsentTextChanged on processingConsentVersion"
check "$(offered '.consent.processing.current')" 2026-12.1 "reloaded, the form is offered 2026-12.1"
check "$(send "$(form c2-new@example.invalid 2026-12.1/en)")" "202 - " "the request with the new id: accepted"

echo "== case 3: the newsletter taken away while the form is open"
"$HERE/switch.sh" 1 >/dev/null || { echo "FAIL  switch 1"; exit 1; }
NEWS=$(offered '.consent.newsletter.texts[0].version')
"$HERE/switch.sh" 3 >/dev/null || { echo "FAIL  switch 3"; exit 1; }
check "$(send "$(form c3-news@example.invalid 2026-12/en "$NEWS")")" "409 ConsentNotOffered consentNewsletter" "the form opened with the newsletter submits it ticked: ConsentNotOffered on consentNewsletter"
check "$(offered '.consent | has("newsletter")')" false "reloaded, the newsletter is no longer offered"
check "$(send "$(form c3-plain@example.invalid 2026-12/en)")" "202 - " "the request without it: accepted"

echo "$((FAILS == 0))" >/dev/null
[ "$FAILS" -eq 0 ] && echo "all form cases passed" || echo "$FAILS form checks failed"
exit $((FAILS > 0))
