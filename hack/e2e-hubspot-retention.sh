#!/usr/bin/env bash
# The CRM copy (provider hubspot) of an access request and its cleanup at retention, end to end, on a disposable kind cluster, with no
# credentials: the copy, the optional form username property, and the cleanup of a decided request's contact before it is deleted.
#
#   usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> \
#          hack/e2e-hubspot-retention.sh
#
# The controller is the image built from THIS tree, the chart and CRDs are this tree's, Kyverno stamps the decisions, the audit
# plane is real (OTLP to a collector that writes a file). HubSpot is a STAND-IN (no real HubSpot): the Forms API submit, the CRM
# contact find/update/archive and the communication-preferences 2026-09 statuses (the legacy v3 path answers 404), one pod with the Keycloak and authn stand-ins, logging every
# call. The chart's HubSpot URLs are https-only, so the controller's two HubSpot URLs are pointed at the stand-in after the install.
#
# Proves (PASS/FAIL lines), with retention on and HubSpot on:
#   1. hs-new  a contact OUR form submission created, not subscribed        -> ARCHIVED, after the window
#   2. hs-sub  a contact we created, subscribed to the newsletter           -> KEPT, its krateo_demo_* properties CLEARED
#   3. hs-pre  a contact that existed before, merged into by our form       -> KEPT, CLEARED, never archived
#   4. hs-none a contact gone from HubSpot                                  -> nothing to remove, the request is deleted
#   5. window not reached: HubSpot saw no archive and no clear call, no request was deleted
#   6. hs-down HubSpot answering 503 at the window                          -> the request is KEPT (RetentionBlocked/CRMCleanupPending,
#      a Warning event, a backoff), never deleted first; once HubSpot answers: archived, then deleted
#   7. order: HubSpot's call, then the cleanup audit record, then the deletion record; no personal data in any record
#   8. a pending request is never touched
#   9. formUsernameProperty: the default leg sends NO username field; with accessRequest.crm.hubspot.formUsernameProperty=username the
#      submission carries spec.username, a KEPT (subscribed) contact has username plus the four krateo_demo_* CLEARED in one write, an
#      ARCHIVED one gets no clearing write, and the decision-time update still writes krateo_demo_username only
#  11. contactRemoval afterRejection=erase, afterApproval=keep: before the form is sent HubSpot is asked whether the address is known and
#      the answer is stored (status.crm.contactBeforeCopy); a REJECTED request's new contact is erased permanently (POST gdpr-delete by
#      object id, never by address: the stand-in lists any address that would reach its block list, and the list must stay empty); a
#      subscriber's contact (REJECTED, with the refusal's own marker on it) is erased and made again by a form with the name and the
#      address only and subscribed again (result recreated); a contact that existed before, one that existed before whose createdate looks
#      new (clock ahead), and an APPROVED request's contact under keep are KEPT and CLEARED; the audit record says erased, the status says
#      erased (recreated for the subscriber)
#  12. a REJECTED request deleted by hand: the deletion runs the same cleanup before the finalizer comes off (erased, by object id); the
#      same address applying again is asked "absent" and is erased again by retention
#  13. accessRequest.retention.undecidedAfter (step 6f): the date is in the status and nothing expires before it was shown for 24 hours; then
#      an undecided request is erased and made again (newsletter ticked) or only erased, a decision after the lock is refused by the API
#      server, and a request decided before never expires. The 24 hours are passed by moving the two shown dates, as the cluster's administrator
#  10. the render refuses the old accessRequest.hubspot key (naming accessRequest.crm.hubspot), accessRequest.crm.enabled without retention.afterDecision (naming both keys), renders the token's
#      ExternalSecret when asked, and refuses it without storeRef.name and remoteKey; with the negative controls.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
: "${IL_IMAGE:?the controller image loaded into the cluster (repository:tag)}"

KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}"  # Kyverno v1.19.2 (policies.kyverno.io/v1)
AUTHN_VERSION="${AUTHN_VERSION:-0.61.0}"                 # authn-crds: the mapping CRD the chart's ServiceAccount mapping needs
STUB_IMAGE="${STUB_IMAGE:-python:3.12-alpine}"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
RETENTION=3m; RET_S=180   # the window of the arm: short, so CI can wait it out

ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/hack/audit-lines.sh"
NS=krateo-access-requests
KS=krateo-system
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
MEMBERS_PID=
trap '[ -z "$MEMBERS_PID" ] || kill "$MEMBERS_PID" 2>/dev/null; rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
has() { if grep -qF -- "$2" <<<"$1"; then pass "$3"; else fail "$3 (missing '$2' in: $1)"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
# Helm 4 applies server-side and refuses to take over a field that kubectl set (the controller's two HubSpot addresses, set by hand to the
# stand-in): its upgrade then needs --force-conflicts, which Helm 3 does not have (and does not need: it merges client-side).
HELM_FC=()
helm upgrade --help 2>&1 | grep -q -- '--force-conflicts' && HELM_FC=(--force-conflicts)
echo "helm: $(helm version --short) (upgrade flags added: ${HELM_FC[*]:-none})"
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
diagnose() {
  echo "--- diagnostics"
  for n in "$KS" "$NS" kyverno; do kubectl -n "$n" get pods -o wide 2>&1 | head -12; kubectl -n "$n" get events --sort-by=.lastTimestamp 2>&1 | tail -8; done
  kubectl -n "$KS" logs deploy/identity-lifecycle-controller --tail=80 2>&1 | tail -80
  kubectl -n "$KS" logs deploy/stub --tail=30 2>&1 | tail -30
  kubectl -n "$NS" get accessrequests -o yaml 2>&1 | head -150
}

# keep <tag>: with KEEP_DIR set, the collector's file and the controller's whole log are copied there (the controller is replaced
# by a rollout in step 6b, so its log of the earlier steps must be taken before). Nothing is done without KEEP_DIR.
keep() {
  [ -n "${KEEP_DIR:-}" ] || return 0
  mkdir -p "$KEEP_DIR"
  kubectl -n "$KS" exec deploy/otel -c reader -- cat /data/logs.json > "$KEEP_DIR/collector-$1.json" 2>/dev/null
  kubectl -n "$KS" logs deploy/identity-lifecycle-controller --timestamps > "$KEEP_DIR/controller-$1.log" 2>&1
  kubectl -n "$KS" get pods -o wide > "$KEEP_DIR/pods-$1.txt" 2>&1
  for v in $(compgen -v UID_); do printf '%s=%s\n' "$v" "${!v:-}"; done > "$KEEP_DIR/uids-$1.txt"
}
# dump_cleanup <uid>: every crm_cleanup record of the request, one line each: time, observed time, phase, outcome, request id, body,
# and the resource attributes of the record's batch (the pod that sent it).
dump_cleanup() {
  kubectl -n "$KS" exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines \
  | jq -c --arg n "$1" '.resourceLogs[]? | .resource.attributes as $res | .scopeLogs[]? | .logRecords[]?
      | . as $r | ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}) as $a
      | select($a["krateo.audit.cause_ref.uid"] == $n and $a["krateo.action"] == "accessrequest.crm_cleanup")
      | {t: .timeUnixNano, observed: .observedTimeUnixNano, phase: $a["krateo.audit.record_phase"], outcome: $a["krateo.audit.outcome"],
         id: $a["krateo.audit.request_id"], body: (.body.stringValue // .body), res: $res}' 2>&1 | sort
}

ADMIN=(--as=e2e-admin --as-group=admins)
CTRL=system:serviceaccount:$KS:identity-lifecycle-controller
ar() { kubectl -n "$NS" get accessrequest "$1" -o jsonpath="$2" 2>/dev/null; }
cmkey() { kubectl -n "$KS" get configmap "$1" -o json | jq -r --arg k "$2" '.data[$k] // "<absent>"'; }
cmkeys() { kubectl -n "$KS" get configmap "$1" -o json | jq -r '(.data // {}) | keys | join(",")'; }
stub_users() { kubectl -n "$KS" exec deploy/stub -- wget -qO- http://127.0.0.1:8080/__state | jq -r '.users | join(",")'; }
mkar() { # mkar <name> <username> [consentNewsletter]
  local out i
  for i in $(seq 1 30); do
    out=$(kubectl -n "$NS" create -f - 2>&1 <<MKEOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: $1, namespace: $NS}
spec: {firstName: "Ex", lastName: "Why", email: "$1@e2e.example.invalid", company: "C", country: "IT", username: "$2",
       useCase: "u", consentProcessing: true, consentNewsletter: ${3:-false}, source: "portal", decision: "Pending"}
MKEOF
) && return 0
    sleep 2
  done
  fail "could not create AccessRequest $1: $out"; return 1
}
phase_is() { [ "$(ar "$1" '{.status.phase}')" = "$2" ]; }
ready_reason_is() { [ "$(ar "$1" '{.status.conditions[?(@.type=="Ready")].reason}')" = "$2" ]; }

# =====================================================================================
step "1. Kyverno $KYVERNO_CHART_VERSION, authn-crds $AUTHN_VERSION, CRDs, the stand-in services, the OTLP sink"
kubectl create ns "$KS" >/dev/null 2>&1
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" \
  -n kyverno --create-namespace --wait --timeout 10m > "$W/kyverno.log" 2>&1 \
  && pass "kyverno installed" || { fail "kyverno install"; tail -20 "$W/kyverno.log"; diagnose; exit 1; }
helm install authn-crds oci://ghcr.io/krateo-platformops/charts/authn-crds --version "$AUTHN_VERSION" -n "$KS" --wait > "$W/authn-crds.log" 2>&1 \
  && pass "authn-crds installed" || { fail "authn-crds"; cat "$W/authn-crds.log"; exit 1; }
for c in identity-lifecycle-crds identity-lifecycle; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"
done
helm install il-crds "$W/identity-lifecycle-crds" -n "$KS" --wait > "$W/crds.log" 2>&1 \
  && pass "identity-lifecycle-crds installed" || { fail "CRD chart"; cat "$W/crds.log"; exit 1; }

# The stand-ins: one pod, two APIs. Keycloak admin API (token, users, groups, set-password email) and
# authn's POST /usernames/check (every name available). GET /__state lists the users created.
kubectl -n "$KS" create configmap stub-src --from-file=stub.py=/dev/stdin >/dev/null <<'PYEOF'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# ---- The HubSpot stand-in: the Forms API submit, the CRM contacts API (find, update, archive) and the
# communication-preferences status. Every call is logged ({t: epoch ms, kind, ...}); /__hs/* drives it.
import itertools, threading, time
HS_TOKEN = "hs-e2e-token"
hs_lock = threading.Lock()
hs_contacts = {}   # email -> {"id", "createdate" (ISO), "props", "subscribed" (set of type ids)}
hs_calls = []
hs_fail = set()    # emails whose every call answers 503
hs_staterr = set() # emails whose subscription status answers an error other than "no entry"
hs_unsub = set()   # emails that unsubscribed from the newsletter type (status UNSUBSCRIBED)
hs_forbid = set()  # emails whose subscription write answers 403 (the token lacks communication_preferences.write)
hs_subs = {}       # email -> type ids subscribed by the status API (a subscription needs no contact)
hs_nocontact = set() # emails whose form submission is accepted (200) and makes no contact, as measured for a submission HubSpot accepts and drops
hs_ids = itertools.count(1000)
hs_blocked = []    # addresses a permanent delete by idProperty would have put on HubSpot's block list (must stay empty)

def hs_iso(ms):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ms / 1000)) + ".%03dZ" % (ms % 1000)

def hs_find(key, by_email):
    for email, c in hs_contacts.items():
        if (by_email and email == key) or (not by_email and c["id"] == key):
            return email, c
    return None, None

def hs_handle(h):
    from urllib.parse import unquote
    u = urlparse(h.path); q = parse_qs(u.query); p = u.path
    now = int(time.time() * 1000)
    raw = h.body()
    with hs_lock:
        if p == "/__hs/state":
            return h.send(200, {"contacts": {e: dict(c, subscribed=sorted(c["subscribed"])) for e, c in hs_contacts.items()}, "calls": hs_calls, "subs": {e: sorted(str(t) for t in v) for e, v in hs_subs.items()}, "fail": sorted(hs_fail), "blocked": hs_blocked})
        if p == "/__hs/seed":
            r = json.loads(raw)
            hs_contacts[r["email"]] = {"id": str(next(hs_ids)), "createdate": r["createdate"], "props": {}, "subscribed": set(r.get("subscribed", []))}
            return h.send(200, {})
        if p == "/__hs/remove":
            hs_contacts.pop(json.loads(raw)["email"], None)
            return h.send(200, {})
        if p == "/__hs/statuserr":
            r = json.loads(raw)
            (hs_staterr.add if r.get("on") else hs_staterr.discard)(r["email"])
            return h.send(200, {})
        if p == "/__hs/nocontact":
            r = json.loads(raw)
            (hs_nocontact.add if r.get("on") else hs_nocontact.discard)(r["email"])
            return h.send(200, {})
        if p == "/__hs/unsub":
            r = json.loads(raw)
            (hs_unsub.add if r.get("on") else hs_unsub.discard)(r["email"])
            return h.send(200, {})
        if p == "/__hs/forbid":
            r = json.loads(raw)
            (hs_forbid.add if r.get("on") else hs_forbid.discard)(r["email"])
            return h.send(200, {})
        if p == "/__hs/fail":
            r = json.loads(raw)
            (hs_fail.add if r.get("on") else hs_fail.discard)(r["email"])
            return h.send(200, {})
        if p.startswith("/submissions/v3/integration/submit/") and h.command == "POST":
            body = json.loads(raw or b"{}")
            f = {x["name"]: x["value"] for x in body.get("fields", [])}
            email = f.get("email", "")
            if email in hs_fail:
                return h.send(503)
            # as HubSpot does (MEASURED): a consent part whose consentToProcess is not true is refused
            lc = body.get("legalConsentOptions") or {}
            if "consent" in lc and lc["consent"].get("consentToProcess") is not True:
                return h.send(400, {"status": "error", "message": "The request is not valid; Missing consent to process submission"})
            if email in hs_nocontact:
                hs_calls.append({"t": now, "kind": "form", "email": email, "created": False, "fields": sorted(f), "username": f.get("username")})
                return h.send(200, {"inlineMessage": "ok"})
            c = hs_contacts.get(email)
            created = c is None
            if created:
                c = hs_contacts[email] = {"id": str(next(hs_ids)), "createdate": hs_iso(now), "props": {}, "subscribed": set(), "marketable": "true"}
            c["props"].update({k: v for k, v in f.items() if k != "email"})
            for comm in body.get("legalConsentOptions", {}).get("consent", {}).get("communications", []):
                if comm.get("value"):
                    c["subscribed"].add(comm["subscriptionTypeId"])
            hs_calls.append({"t": now, "kind": "form", "email": email, "created": created, "fields": sorted(f), "username": f.get("username"), "legal": body.get("legalConsentOptions")})
            return h.send(200, {"inlineMessage": "ok"})
        if p.startswith(("/crm/", "/communication-preferences/")):
            if h.headers.get("Authorization") != "Bearer " + HS_TOKEN:
                return h.send(401)
            if p.startswith("/communication-preferences/v3/"):
                # the legacy endpoint: answered 404 and logged, so that nobody falls back to it unnoticed
                hs_calls.append({"t": now, "kind": "oldpath", "email": ""})
                return h.send(404)
            if p.startswith("/communication-preferences/2026-09/statuses/") and h.command == "POST":
                email = unquote(p.rsplit("/", 1)[1])
                sb = json.loads(raw or b"{}")
                call = {"t": now, "kind": "subscribe", "email": email, "state": sb.get("statusState"), "basis": sb.get("legalBasis"),
                        "explanation": sb.get("legalBasisExplanation"), "type": sb.get("subscriptionId"), "channel": sb.get("channel"),
                        "answer": 403 if email in hs_forbid else 200}
                hs_calls.append(call)
                if email in hs_forbid:
                    return h.send(403, {"status": "error", "category": "MISSING_SCOPES", "message": "STUB-SERVER-WORDS-MUST-NOT-REACH-A-CONDITION"})
                hs_subs.setdefault(email, set()).add(sb.get("subscriptionId"))
                hs_unsub.discard(email)
                return h.send(200, {"status": "COMPLETE", "results": []})
            if p.startswith("/communication-preferences/2026-09/statuses/"):
                email = unquote(p.rsplit("/", 1)[1])
                if q.get("channel", [""])[0] != "EMAIL":
                    return h.send(400)
                if email in hs_fail:
                    return h.send(503)
                c = hs_contacts.get(email)
                hs_calls.append({"t": now, "kind": "subscribed", "email": email})
                if email in hs_staterr:
                    # an error that is NOT the "no entry" one: the controller must read it as no clear answer and remove nothing
                    return h.send(200, {"status": "COMPLETE", "numErrors": 1, "results": [], "errors": [{"category": "VALIDATION_ERROR", "subCategory": "INVALID_SUBSCRIBER", "status": "error", "context": {"subscriberIdString": [email]}}]})
                if email in hs_unsub:
                    return h.send(200, {"status": "COMPLETE", "results": [{"subscriberIdString": email, "channel": "EMAIL", "subscriptionId": 7, "status": "UNSUBSCRIBED"}]})
                if c is not None and hs_subs.get(email):
                    c["subscribed"] |= hs_subs[email]
                if c is None and hs_subs.get(email):
                    return h.send(200, {"status": "COMPLETE", "results": [{"subscriberIdString": email, "channel": "EMAIL", "subscriptionId": t, "status": "SUBSCRIBED", "legalBasis": "CONSENT_WITH_NOTICE"} for t in sorted(hs_subs[email])]})
                if c is None or not c["subscribed"]:
                    # as measured on a real account: an address with no entry at all (an unknown address, or a contact nobody subscribed) answers 200,
                    # COMPLETE, one error OBJECT_NOT_FOUND without a subCategory, and no entry
                    return h.send(200, {"status": "COMPLETE", "numErrors": 1, "results": [], "errors": [{"category": "OBJECT_NOT_FOUND", "status": "error", "context": {"subscriberIdString": [email]}}]})
                results = [{"subscriberIdString": email, "channel": "EMAIL", "subscriptionId": t, "status": "SUBSCRIBED", "legalBasis": "CONSENT_WITH_NOTICE"}
                           for t in sorted(c["subscribed"])]
                # a subscriber also has the other types listed: type 7 (the one the e2e configures) and type 8, a type nobody asks about
                for t in (7, 8):
                    if t not in c["subscribed"]:
                        results.append({"subscriberIdString": email, "channel": "EMAIL", "subscriptionId": t, "status": "NOT_SPECIFIED"})
                return h.send(200, {"status": "COMPLETE", "results": results})
            if p == "/crm/v3/objects/contacts/gdpr-delete" and h.command == "POST":
                body = json.loads(raw or b"{}")
                if "idProperty" in body:
                    hs_blocked.append(body.get("objectId", ""))
                    hs_calls.append({"t": now, "kind": "erase-by-property", "email": body.get("objectId", "")})
                    return h.send(204)
                email, c = hs_find(body.get("objectId", ""), False)
                if email in hs_fail:
                    return h.send(503)
                hs_calls.append({"t": now, "kind": "erase", "email": email or body.get("objectId", ""), "keys": sorted(body)})
                if c is None:
                    return h.send(404)
                del hs_contacts[email]
                hs_subs.pop(email, None)   # as measured: an erase takes the address's subscription with it
                return h.send(204)
            key = unquote(p[len("/crm/v3/objects/contacts/"):])
            by_email = q.get("idProperty", [""])[0] == "email"
            email, c = hs_find(key, by_email)
            if email in hs_fail:
                return h.send(503)
            if h.command == "GET":
                hs_calls.append({"t": now, "kind": "find", "email": email or key})
                if c is None:
                    return h.send(404, {"status": "error"})
                # the properties the caller asked for are answered from what the form wrote (lifecycle stage: a new contact is a lead)
                props = {"createdate": c["createdate"]}
                for n in q.get("properties", [""])[0].split(","):
                    if n == "email":
                        props[n] = email   # like HubSpot: the address is a property of the contact
                    elif n == "hs_marketable_status":
                        props[n] = c.get("marketable", "false")   # measured: a contact made by a form is true, one made by the API false
                    elif n and n != "createdate":
                        props[n] = c["props"].get(n, "lead" if n == "lifecyclestage" else "")
                return h.send(200, {"id": c["id"], "properties": props})
            if h.command == "PATCH":
                props = json.loads(raw or b"{}").get("properties", {})
                cleared = bool(props) and all(v == "" for v in props.values())
                hs_calls.append({"t": now, "kind": "clear" if cleared else "patch", "email": email or key, "keys": sorted(props)})
                if c is None:
                    return h.send(404, {"status": "error"})
                c["props"].update(props)
                return h.send(200, {"id": c["id"]})
            if h.command == "DELETE":
                hs_calls.append({"t": now, "kind": "archive", "email": email or key})
                if c is None:
                    return h.send(404)
                del hs_contacts[email]
                return h.send(204)
    h.send(404, {"error": "unexpected " + h.command + " " + p})

def hs_route(h):
    return h.path.startswith(("/crm/", "/communication-preferences/", "/submissions/", "/__hs/"))

REALM = "krateo"
ADMIN = "/admin/realms/" + REALM
GROUP = {"id": "group-1", "name": "tenants", "path": "/tenants"}
users = {}      # username -> {"id", "rep"}
members = set() # (user id, group id)
emails = []

class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (self.command, self.path))
    def send(self, code, body=None, headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        data = b"" if body is None else json.dumps(body).encode()
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""
    def do_PATCH(self):
        hs_handle(self)
    def do_DELETE(self):
        hs_handle(self)
    def do_GET(self):
        if hs_route(self): return hs_handle(self)
        u = urlparse(self.path); q = parse_qs(u.query); p = u.path
        if p == "/__state":
            return self.send(200, {"users": sorted(users), "emails": emails})
        if p == ADMIN + "/users":
            if "q" in q:
                key, _, val = q["q"][0].partition(":")
                out = [dict(id=v["id"], username=n, enabled=True, attributes=v["rep"].get("attributes", {}))
                       for n, v in users.items() if val in v["rep"].get("attributes", {}).get(key, [])]
                return self.send(200, out)
            name = q.get("username", [""])[0]
            return self.send(200, [dict(id=v["id"], username=n, enabled=True, attributes=v["rep"].get("attributes", {}))
                                   for n, v in users.items() if n == name])
        if p == ADMIN + "/groups":
            return self.send(200, [GROUP] if q.get("search", [""])[0] in GROUP["name"] else [])
        parts = p[len(ADMIN + "/users/"):].split("/") if p.startswith(ADMIN + "/users/") else []
        if len(parts) == 2 and parts[1] == "groups":
            return self.send(200, [GROUP] if (parts[0], GROUP["id"]) in members else [])
        self.send(404, {"error": "unexpected " + p})
    def do_POST(self):
        if hs_route(self): return hs_handle(self)
        p = urlparse(self.path).path
        raw = self.body()
        if p == "/usernames/check":
            return self.send(200, {"available": True})
        if p == "/realms/%s/protocol/openid-connect/token" % REALM:
            return self.send(200, {"access_token": "stub-token"})
        if p == ADMIN + "/users":
            rep = json.loads(raw or b"{}")
            name = rep.get("username", "")
            if not name:
                return self.send(400)
            if name in users:
                return self.send(409)
            uid = "user-%04d-0000-4000-8000-000000000000" % (len(users) + 1)
            users[name] = {"id": uid, "rep": rep}
            return self.send(201, None, {"Location": "http://%s%s/users/%s" % (self.headers.get("Host"), ADMIN, uid)})
        self.send(404, {"error": "unexpected " + p})
    def do_PUT(self):
        p = urlparse(self.path).path
        self.body()
        parts = p[len(ADMIN + "/users/"):].split("/") if p.startswith(ADMIN + "/users/") else []
        if len(parts) == 3 and parts[1] == "groups":
            members.add((parts[0], parts[2]))
            return self.send(204)
        if len(parts) == 2 and parts[1] == "execute-actions-email":
            emails.append(parts[0])
            return self.send(204)
        self.send(404, {"error": "unexpected " + p})

ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
PYEOF
kubectl -n "$KS" apply -f - >/dev/null <<STUBEOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: stub, namespace: $KS}
spec:
  replicas: 1
  selector: {matchLabels: {app: stub}}
  template:
    metadata: {labels: {app: stub}}
    spec:
      containers:
        - name: stub
          image: $STUB_IMAGE
          command: [python3, -u, /src/stub.py]
          ports: [{containerPort: 8080}]
          volumeMounts: [{name: src, mountPath: /src}]
          readinessProbe: {tcpSocket: {port: 8080}}
      volumes: [{name: src, configMap: {name: stub-src}}]
---
apiVersion: v1
kind: Service
metadata: {name: stub, namespace: $KS}
spec: {selector: {app: stub}, ports: [{port: 8080}]}
STUBEOF
kubectl -n "$KS" rollout status deploy/stub --timeout=180s >/dev/null && pass "stand-in services up" || { fail "stub"; diagnose; exit 1; }

# The audit sink: an OpenTelemetry Collector (OTLP/HTTP in, file out). The reader container shares the volume
# and only cats the file: the collector image has no shell.
kubectl -n "$KS" apply -f - >/dev/null <<OTELEOF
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
    service:
      pipelines:
        logs:
          receivers: [otlp]
          exporters: [file/logs]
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
OTELEOF
kubectl -n "$KS" rollout status deploy/otel --timeout=300s >/dev/null && pass "OTLP collector up" || { fail "OTLP collector"; diagnose; exit 1; }

# The identity provider's client secret: generated here, kept in the cluster, never printed.
openssl rand -hex 16 | tr -d '\n' | kubectl -n "$KS" create secret generic ilc-secret --from-file=secret=/dev/stdin >/dev/null
REPO=${IL_IMAGE%:*}; TAG=${IL_IMAGE##*:}
il_values() { # il_values <afterDecision or empty>
cat > "$W/il-values.yaml" <<VALEOF
# An approved user joins its group through a GroupMembership, written by keycloak-config-kog, which this run does
# not install: it tests retention, not the join (hack/e2e-accessrequest.sh step 8b and
# hack/e2e-groupmembership.sh prove the join through the real KOG). The membership is played here, below
# ("the KOG's part"), by reporting each created GroupMembership a member.
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
image:
  repository: $REPO
  tag: "$TAG"
  pullPolicy: Never
controller:
  pollInterval: 10s
extraEnv:
  - name: OTEL_ENABLED
    value: "true"
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel.$KS.svc:4318
accessRequest:
  enabled: true
  retention:
    afterDecision: "$1"
  crm:
    enabled: true
    provider: hubspot
    hubspot:
      portalId: "1"
      formGuid: form-e2e
      formsUrl: https://hubspot-forms.invalid
      apiUrl: https://hubspot-api.invalid
      processingConsentText: I agree
      newsletterSubscriptionTypeId: 7
      newsletterConsentText: Newsletter
      tokenSecretRef: {name: hubspot-private-app, key: token}
  namespace: $NS
  # No stored-requests quota: see hack/e2e-gated-actions.sh (a quota refuses creates for minutes after install).
  maxStoredRequests: 0
  keycloak:
    url: http://stub.$KS.svc:8080
    realm: krateo
    issuer: http://stub.$KS.svc:8080/realms/krateo
    clientId: identity-lifecycle
    clientSecretRef: {name: ilc-secret, key: secret}
  authn:
    url: http://stub.$KS.svc:8080
    namespace: $KS
  confirmation:
    linkBaseUrl: https://portal.invalid/request-access/confirm
  smtp: {mode: plain, host: smtp.invalid, port: 1025, mailbox: noreply@e2e.example.invalid}
VALEOF
}
printf 'hs-e2e-token' | kubectl -n "$KS" create secret generic hubspot-private-app --from-file=token=/dev/stdin >/dev/null
il_values "$RETENTION"
helm install il "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 \
  && pass "identity-lifecycle installed: retention $RETENTION and the HubSpot copy on (the image built from this tree)" || { fail "chart install"; cat "$W/il.log"; diagnose; exit 1; }
# The chart accepts https HubSpot URLs only: point the controller at the plain-http stand-in.
kubectl -n "$KS" set env deploy/identity-lifecycle-controller IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL=http://stub.$KS.svc:8080 IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL=http://stub.$KS.svc:8080 >/dev/null
kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null && pass "the controller talks to the HubSpot stand-in" || { fail "controller rollout"; diagnose; exit 1; }
for k in namespacedmutatingpolicy namespacedvalidatingpolicy; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get $k identity-lifecycle-access-request-decided-by -o jsonpath='{.status.conditionStatus.ready}')\" = true ]" \
    && pass "$k ready" || fail "$k not ready"
done
# The KOG's part: reports every GroupMembership of the request namespace a member, as the GroupMembership controller
# does once keycloak-config-kog has read the user in the group. The AccessRequest controller under test reads that status
# and sends no email before it (hack/e2e-accessrequest.sh step 8b proves it against the real KOG).
( while :; do
    for g in $(kubectl -n "$NS" get groupmemberships -o name 2>/dev/null); do
      kubectl -n "$NS" patch "$g" --subresource=status --type merge -p '{"status":{"phase":"Member","member":true}}' >/dev/null 2>&1
    done; sleep 2; done ) & MEMBERS_PID=$!
mkar probe e2eprobe
stamp_live() { [ "$(kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest probe --type merge -p '{"spec":{"decision":"Approved"}}' --dry-run=server \
  -o jsonpath='{.metadata.annotations.access\.krateo\.io/decided-by}' 2>/dev/null)" = e2e-admin ]; }
waitFor 60 stamp_live && pass "Kyverno stamps a decision (the decided-by chain is live)" || { fail "Kyverno stamp not live"; diagnose; }
kubectl -n "$NS" delete accessrequest probe --wait=false >/dev/null 2>&1



# =====================================================================================
# The audit trail the controller kept (every AuditEvent LogRecord the collector received) and the HubSpot stand-in's log.
audit_all() {
  kubectl -n "$KS" exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null \
  | audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
      | {ts: (.timeUnixNano // "0"), raw: tostring, a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})}] | unique_by(.raw)'
}
uid_rec_count() { # uid_rec_count <uid> <action>
  audit_all | jq --arg n "$1" --arg a "$2" '[.[] | select(.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == $a)] | length'
}
uid_rec_phase() { # uid_rec_phase <uid> <action> <phase>: the records of the action in the phase (intent or result)
  audit_all | jq --arg n "$1" --arg a "$2" --arg p "$3" '[.[] | select(.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == $a and .a["krateo.audit.record_phase"] == $p)] | length'
}
uid_rec_ts() { # the earliest timestamp (ms) of the record
  audit_all | jq -r --arg n "$1" --arg a "$2" '[.[] | select(.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == $a) | .ts | tonumber / 1000000 | floor] | min // 0 | tostring'
}
uid_rec_has() { # uid_rec_has <uid> <action> <body text>
  audit_all | jq --arg n "$1" --arg a "$2" --arg b "$3" '[.[] | select(.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == $a and (.raw | contains($b)))] | length'
}
# The CRM cleanup is two records with one request id: an INTENT (record_phase intent, no outcome) written before the CRM is called,
# and a RESULT (record_phase result, outcome success, or failure for an attempt the CRM did not take) after it.
CRM_UID='.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == "accessrequest.crm_cleanup"'
crm_count() { # crm_count <uid> <phase> [outcome]: the crm_cleanup records of the phase (and outcome)
  audit_all | jq --arg n "$1" --arg p "$2" --arg o "${3:-}" "[.[] | select($CRM_UID and .a[\"krateo.audit.record_phase\"] == \$p and (\$o == \"\" or .a[\"krateo.audit.outcome\"] == \$o))] | length"
}
crm_ts() { # crm_ts <uid> <phase> [outcome]: the earliest timestamp (ms) of those records
  audit_all | jq -r --arg n "$1" --arg p "$2" --arg o "${3:-}" "[.[] | select($CRM_UID and .a[\"krateo.audit.record_phase\"] == \$p and (\$o == \"\" or .a[\"krateo.audit.outcome\"] == \$o)) | .ts | tonumber / 1000000 | floor] | min // 0 | tostring"
}
crm_intent_ts() { # crm_intent_ts <uid>: the timestamp (ms) of the intent that the success result closes (same request id)
  audit_all | jq -r --arg n "$1" "([.[] | select($CRM_UID and .a[\"krateo.audit.record_phase\"] == \"result\" and .a[\"krateo.audit.outcome\"] == \"success\")][0].a[\"krateo.audit.request_id\"] // \"\") as \$id | [.[] | select($CRM_UID and .a[\"krateo.audit.record_phase\"] == \"intent\" and .a[\"krateo.audit.request_id\"] == \$id) | .ts | tonumber / 1000000 | floor] | min // 0 | tostring"
}
hs_state() { kubectl -n "$KS" exec deploy/stub -- wget -qO- http://127.0.0.1:8080/__hs/state; }
hs_post() { # hs_post <path> <json>
  kubectl -n "$KS" exec deploy/stub -- wget -qO- --header 'Content-Type: application/json' --post-data "$2" "http://127.0.0.1:8080/__hs/$1" >/dev/null
}
em() { echo "$1@e2e.example.invalid"; }
hs_n() { # hs_n <email> <kind>: how many calls of the kind the stand-in logged for the contact
  hs_state | jq --arg e "$1" --arg k "$2" '[.calls[] | select(.email == $e and .kind == $k)] | length'
}
hs_t() { # the time (ms) of the first call of the kind for the contact
  hs_state | jq -r --arg e "$1" --arg k "$2" '[.calls[] | select(.email == $e and .kind == $k) | .t] | min // 0 | tostring'
}
hs_has() { hs_state | jq -e --arg e "$1" '.contacts[$e]' >/dev/null; }
hs_props_cleared() { # every krateo_demo_* property that exists on the contact is empty, and it holds at least one
  hs_state | jq -e --arg e "$1" '(.contacts[$e].props | to_entries | map(select(.key | startswith("krateo_demo_")))) as $p | ($p | length) > 0 and all($p[]; .value == "")' >/dev/null
}
exists() { kubectl -n "$NS" get accessrequest "$1" >/dev/null 2>&1; }
gone() { ! exists "$1"; }
decide() { kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest "$1" --type merge -p "{\"spec\":{\"decision\":\"$2\"}}" >/dev/null \
  && pass "admin decides $1: $2" || fail "the decision on $1 was refused"; }
epoch() { date -u -d "$1" +%s; }
blocked() { ar "$1" "{.status.conditions[?(@.type==\"RetentionBlocked\")].$2}"; }
retention_events() { kubectl -n "$NS" get events --field-selector "involvedObject.name=$1,reason=RetentionBlocked,type=Warning" -o name 2>/dev/null | wc -l | tr -d ' '; }
retention_done() { [ -n "$(ar "$1" '{.status.crm.retentionDoneAt}')" ]; }

# Requests (each a portal request, so the form creates the contact, except where seeded):
#   hs-new  a contact our submission creates, not subscribed             -> ARCHIVED
#   hs-sub  a contact our submission creates, subscribed to the newsletter -> KEPT, krateo_demo_* CLEARED
#   hs-rsub a contact our submission creates, subscribed, then REFUSED     -> KEPT for the newsletter, company and country emptied, one CRMSubscriber object
#   hs-pre  a contact that existed before (seeded, an old createdate)      -> KEPT, CLEARED, never archived
#   hs-none a contact removed from HubSpot before the window               -> nothing to remove, deleted
#   hs-down a contact whose every call answers 503 at the window           -> KEPT, RetentionBlocked, retried, then ARCHIVED
#   hs-pend a pending request                                              -> never touched
step "1. requests: five decided (one with a pre-existing contact, one subscribed to the newsletter) and one pending"
hs_post seed "{\"email\":\"$(em hs-pre)\",\"createdate\":\"2020-01-01T00:00:00.000Z\"}"
hs_has "$(em hs-pre)" && pass "the pre-existing contact is seeded (created in 2020)" || fail "seed"
mkar hs-new hsnew
mkar hs-sub hssub true
mkar hs-rsub hsrsub true
mkar hs-pre hspre
mkar hs-none hsnone
mkar hs-down hsdown
mkar hs-pend hspend
for r in hs-new hs-sub hs-rsub hs-pre hs-none hs-down hs-pend; do waitFor 60 phase_is "$r" Pending || fail "$r never reached Pending"; done
for r in hs-new hs-sub hs-rsub hs-none hs-down hs-pend; do
  waitFor 60 sh -c "[ \"\$(kubectl -n $KS exec deploy/stub -- wget -qO- http://127.0.0.1:8080/__hs/state | jq --arg e $(em $r) '[.calls[] | select(.email == \$e and .kind == \"form\" and .created == true)] | length')\" = 1 ]" \
    && pass "$r: our form submission created its contact" || fail "$r: no contact created by the form"
done
expect "$(hs_state | jq --arg e "$(em hs-pre)" '[.calls[] | select(.email == $e and .kind == "form" and .created == false)] | length')" 1 "hs-pre: the form was submitted and merged into the existing contact (created: false)"
expect "$(hs_state | jq --arg e "$(em hs-sub)" '.contacts[$e].subscribed | length')" 1 "hs-sub: the contact is subscribed to the newsletter"
expect "$(hs_state | jq '[.calls[] | select(.kind == "oldpath")] | length')" 0 "nobody called the legacy communication-preferences v3 endpoint (the stand-in answers it 404)"
expect "$(hs_state | jq --arg e "$(em hs-new)" '.contacts[$e].subscribed | length')" 0 "hs-new: the contact is not subscribed"
for r in hs-new hs-sub hs-rsub hs-pre hs-none hs-down hs-pend; do
  waitFor 45 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.crm.copiedAt}')\" ]" && pass "$r: status.crm.copiedAt is set" || fail "$r: no copiedAt"
done

# The default leg (accessRequest.crm.hubspot.formUsernameProperty unset): no form submission carries a username field.
expect "$(hs_state | jq '[.calls[] | select(.kind == "form")] | length >= 6')" true "default leg: the form submissions reached the stand-in"
expect "$(hs_state | jq '[.calls[] | select(.kind == "form" and (.fields | index("username")))] | length')" 0 "default leg: NO form submission carries a username field"
expect "$(hs_state | jq '[.calls[] | select(.kind == "form")] as $f | ([$f[] | select(.fields | index("email") and index("firstname"))] | length) == ($f | length)')" true "control: every submission carries its other fields (email, firstname)"
expect "$(hs_state | jq --arg e "$(em hs-sub)" '.contacts[$e].props | has("username")')" false "default leg: the contact holds no username property"

expect "$(ar hs-new '{.status.crm.provider}')" hubspot "status.crm.provider names the provider"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-new -o jsonpath='{.status.conditions[?(@.type==\"CRMSynced\")].status}')\" != '' ]" \
  && pass "hs-new: the CRMSynced condition is set (it was HubSpotSynced)" || fail "hs-new: no CRMSynced condition"
expect "$(ar hs-new '{.status.hubspot}')" "" "hs-new: no status.hubspot (the old key is not written)"

step "2. decisions"
for r in hs-new hs-sub hs-pre hs-none hs-down; do decide "$r" Approved; done
for r in hs-new hs-sub hs-pre hs-none hs-down; do
  waitFor 90 phase_is "$r" EmailQueued && pass "$r: user created, email queued" || { fail "$r: $(ar "$r" '{.status}')"; diagnose; }
done
decide hs-rsub Rejected
waitFor 90 phase_is hs-rsub Rejected && pass "hs-rsub: rejected" || fail "hs-rsub: $(ar hs-rsub '{.status}')"
UID_NEW=$(ar hs-new '{.metadata.uid}'); UID_SUB=$(ar hs-sub '{.metadata.uid}'); UID_PRE=$(ar hs-pre '{.metadata.uid}')
UID_NONE=$(ar hs-none '{.metadata.uid}'); UID_DOWN=$(ar hs-down '{.metadata.uid}')
AT_NEW=$(epoch "$(ar hs-new '{.status.decidedAt}')"); AT_DOWN=$(epoch "$(ar hs-down '{.status.decidedAt}')")
# before the window: the contact of hs-none is removed from HubSpot, and the contact of hs-down starts to answer 503
hs_post remove "{\"email\":\"$(em hs-none)\"}"
hs_has "$(em hs-none)" && fail "hs-none's contact was not removed" || pass "hs-none: its contact is removed from HubSpot (by someone else)"
hs_post fail "{\"email\":\"$(em hs-down)\",\"on\":true}"
pass "hs-down: HubSpot answers 503 for its contact from now on"

step "3. INSIDE the window: nothing is archived or cleared, and no request is deleted"
NOW=$(date -u +%s)
if [ "$NOW" -lt $(( AT_NEW + RET_S - 15 )) ]; then
  for r in hs-new hs-sub hs-rsub hs-pre hs-none hs-down hs-pend; do exists "$r" || fail "$r was deleted inside the window"; done
  pass "all seven requests exist $(( NOW - AT_NEW ))s after the first decision (window $RETENTION)"
  expect "$(hs_state | jq '[.calls[] | select(.kind == "archive" or .kind == "clear")] | length')" 0 "HubSpot has seen no archive and no clear call before the window"
else
  fail "too slow to prove the window: $(( NOW - AT_NEW ))s after the decision (raise RETENTION)"
fi

step "4. after the window: archived, cleared, cleared, nothing to remove; the unreachable one is kept"
for r in hs-new hs-sub hs-rsub hs-pre hs-none; do
  waitFor 150 gone "$r" && pass "$r: deleted after the window" || { fail "$r still there: $(ar "$r" '{.status.crm} {.status.conditions}')"; diagnose; }
done
NOW=$(date -u +%s)
[ "$NOW" -ge $(( AT_NEW + RET_S )) ] && pass "NOT BEFORE the window: seen gone $(( NOW - AT_NEW ))s after the decision" || fail "deleted before the window"
# hs-new: archived (DELETE, never the GDPR purge: no /gdpr-delete route exists in the stand-in and any other call would be unexpected)
expect "$(hs_n "$(em hs-new)" archive)" 1 "hs-new: its contact was ARCHIVED, once"
hs_has "$(em hs-new)" && fail "hs-new: its contact is still in HubSpot" || pass "hs-new: its contact is gone from HubSpot"
expect "$(hs_n "$(em hs-new)" subscribed)" 1 "hs-new: the newsletter subscription was checked first"
# hs-sub: kept, cleared
expect "$(hs_n "$(em hs-sub)" archive)" 0 "hs-sub (subscribed): NOT archived"
hs_has "$(em hs-sub)" && pass "hs-sub: its contact is KEPT in HubSpot" || fail "hs-sub: its contact is gone"
hs_props_cleared "$(em hs-sub)" && pass "hs-sub: its krateo_demo_* properties are CLEARED" || fail "hs-sub: krateo_demo_* not cleared: $(hs_state | jq -c --arg e "$(em hs-sub)" '.contacts[$e].props | with_entries(select(.key | startswith("krateo_demo_")))')"
expect "$(hs_n "$(em hs-sub)" clear)" 1 "hs-sub: one clearing update"
expect "$(hs_state | jq -c --arg e "$(em hs-sub)" '[.calls[] | select(.email == $e and .kind == "clear")][0].keys')" '["company","country","krateo_demo_access","krateo_demo_decided_at","krateo_demo_use_case","krateo_demo_username"]' "default leg: hs-sub's clearing update writes exactly company, country and the four krateo_demo_* properties"
# hs-rsub: REFUSED and subscribed: kept for the newsletter, its own standard fields emptied, a watching object written (no name, no address)
expect "$(hs_n "$(em hs-rsub)" archive)" 0 "hs-rsub (refused, subscribed): NOT archived"
hs_has "$(em hs-rsub)" && pass "hs-rsub: its contact is KEPT in HubSpot" || fail "hs-rsub: its contact is gone"
expect "$(hs_state | jq -c --arg e "$(em hs-rsub)" '.contacts[$e].props | {company, country, firstname}')" '{"company":"","country":"","firstname":"Ex"}' "hs-rsub: company and country emptied, the name stays"
expect "$(hs_state | jq -r --arg e "$(em hs-rsub)" '[.calls[] | select(.email == $e and .kind == "clear")][0].keys | join(",")')" "company,country,krateo_demo_access,krateo_demo_decided_at,krateo_demo_use_case,krateo_demo_username" "hs-rsub: the clearing update names our properties and the two standard fields the request wrote"
# Every kept subscriber has an object (a refused one and an approved one: the approval ends the watching at its first look), so the objects are
# counted per contact id, and all of them are printed (names, contact ids, removal).
echo "watching objects: $(kubectl -n "$NS" get crmsubscribers -o json | jq -c '[.items[] | {name: .metadata.name, contact: .spec.contactId, removal: .spec.removal}]')"
RSUB_ID=$(hs_state | jq -r --arg e "$(em hs-rsub)" '.contacts[$e].id')
expect "$(kubectl -n "$NS" get crmsubscribers -o json | jq --arg i "$RSUB_ID" '[.items[] | select(.spec.contactId == $i)] | length')" 1 "hs-rsub: one watching object for its contact"
expect "$(kubectl -n "$NS" get crmsubscribers -o json | jq -r --arg i "$RSUB_ID" '[.items[] | select(.spec.contactId == $i)][0].spec.removal')" archive "hs-rsub: the watching object carries the removal setting"
expect "$(kubectl -n "$NS" get crmsubscribers -o json | jq -r '[.items[].spec | tostring | test("@|e2e.example|Ex|Why")] | any')" false "no watching object holds a name or an address"
# hs-pre: kept, cleared, never archived, and the subscription was not even asked
expect "$(hs_n "$(em hs-pre)" archive)" 0 "hs-pre (existed before our submission): NEVER archived"
hs_has "$(em hs-pre)" && pass "hs-pre: its contact is KEPT in HubSpot" || fail "hs-pre: its contact is gone"
hs_props_cleared "$(em hs-pre)" && pass "hs-pre: its krateo_demo_* properties are CLEARED" || fail "hs-pre: not cleared"
expect "$(hs_n "$(em hs-pre)" subscribed)" 0 "hs-pre: no subscription lookup (a contact we did not create is never a candidate for archiving)"
# hs-none: nothing to remove
expect "$(( $(hs_n "$(em hs-none)" archive) + $(hs_n "$(em hs-none)" clear) ))" 0 "hs-none: nothing was archived or cleared (no contact)"
exists hs-pend && pass "hs-pend (Pending) is kept" || fail "a pending request was deleted"
expect "$(( $(hs_n "$(em hs-pend)" archive) + $(hs_n "$(em hs-pend)" clear) ))" 0 "hs-pend: its contact was not touched"

step "5. the cleanup is recorded in the audit trail BEFORE the request goes, and the request is deleted after the cleanup"
snap() { :; }
check_order() { # check_order <name> <uid> <email> <kind> <body text>
  local n=$1 u=$2 e=$3 k=$4 b=$5 tc ta td
  # both records are read through wait_count (bounded, 60s): the collector writes the sink's file in batches, so a record lags its event
  expect "$(wait_count 60 uid_rec_has "$u" accessrequest.crm_cleanup "$b")" 1 "$n: one crm_cleanup record, \"$b\""
  wait_count 60 uid_rec_count "$u" accessrequest.retention_delete >/dev/null
  # the cleanup RESULT is the record of what was done: it follows the CRM call; the INTENT closed by it precedes the call
  wait_count 60 crm_count "$u" result success >/dev/null
  ta=$(crm_ts "$u" result success); ti=$(crm_intent_ts "$u"); td=$(uid_rec_ts "$u" accessrequest.retention_delete)
  if [ "$k" != none ]; then
    tc=$(hs_t "$e" "$k")
    [ "$tc" -gt 0 ] && [ "$ti" -gt 0 ] && [ "$ti" -le "$tc" ] && [ "$tc" -le "$ta" ] && pass "$n: HubSpot's $k call ($tc) lies between the cleanup intent ($ti) and its success result ($ta)" || fail "$n: intent $ti, $k call $tc, success result $ta"
  else
    [ "$ti" -gt 0 ] && [ "$ti" -le "$ta" ] && pass "$n: the cleanup intent ($ti) precedes its result ($ta)" || fail "$n: intent $ti, result $ta"
  fi
  [ "$ta" -gt 0 ] && [ "$ta" -le "$td" ] && pass "$n: the cleanup result ($ta) precedes the deletion record ($td)" || fail "$n: cleanup result $ta, deletion record $td"
}
check_order hs-new "$UID_NEW" "$(em hs-new)" archive "crm contact archived after retention"
check_order hs-sub "$UID_SUB" "$(em hs-sub)" clear "crm contact kept for the newsletter after retention: own standard fields emptied, watched until the person unsubscribes"
expect "$(uid_rec_has "$UID_SUB" accessrequest.crm_cleanup "crm contact properties cleared after retention")" 0 "hs-sub: no crm_cleanup record carries the old text"
check_order hs-pre "$UID_PRE" "$(em hs-pre)" clear "crm contact properties cleared after retention"
check_order hs-none "$UID_NONE" "$(em hs-none)" none "crm contact not found at retention: nothing to remove"
expect "$(audit_all | jq -r '[.[] | select(.a["krateo.action"] == "accessrequest.crm_cleanup") | .a["krateo.audit.crm.provider"]] | unique | join(",")')" hubspot "every cleanup record carries krateo.audit.crm.provider=hubspot"
expect "$(audit_all | jq -r '[.[] | select(.a["krateo.action"] == "crm.request_copy") | .a["krateo.audit.crm.provider"]] | unique | join(",")')" hubspot "every request copy record carries krateo.audit.crm.provider=hubspot"
expect "$(audit_all | jq '[.[] | select(.a["krateo.audit.crm.provider"] != null and (.a["krateo.action"] | IN("crm.request_copy","crm.outcome_update","accessrequest.crm_cleanup") | not))] | length')" 0 "no other action carries krateo.audit.crm.provider"
expect "$(audit_all | jq -r '[.[] | select(.a["krateo.action"] == "accessrequest.crm_cleanup" and .a["krateo.audit.record_phase"] == "result") | .a["krateo.audit.outcome"]] | unique | . - ["failure"] | join(",")')" success "the cleanup results' outcome is success (an attempt the CRM did not take is a failure result, never anything else)"
expect "$(audit_all | jq -r '[.[] | select(.a["krateo.action"] == "accessrequest.crm_cleanup" and .a["krateo.audit.record_phase"] == "intent") | .a["krateo.audit.outcome"] // ""] | unique | join(",")')" "" "the cleanup intents carry no outcome"
expect "$(audit_all | jq '[.[] | select(.a["krateo.action"] == "accessrequest.crm_cleanup" and (.raw | test("e2e.example.invalid")))] | length')" 0 "no cleanup record carries an email address"
expect "$(audit_all | jq '[.[] | select(.raw | test("e2e.example.invalid"))] | length')" 0 "no record of the trail carries an email address"

step "6. HubSpot DOWN for hs-down: the request is KEPT, blocked, warned about, retried; then archived and deleted"
exists hs-down && pass "hs-down is KEPT $(( $(date -u +%s) - AT_DOWN ))s after its decision, past the $RETENTION window" || fail "hs-down was deleted although HubSpot could not be cleaned up"
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-down -o jsonpath='{.status.conditions[?(@.type==\"RetentionBlocked\")].reason}')\" = CRMCleanupPending ]" \
  && pass "hs-down: RetentionBlocked, reason CRMCleanupPending" || fail "hs-down: reason '$(blocked hs-down reason)'"
expect "$(blocked hs-down status)" True "hs-down: RetentionBlocked is True"
[ "$(retention_events hs-down)" -ge 1 ] && pass "hs-down: a Warning event RetentionBlocked was raised" || fail "no Warning event for hs-down"
waitFor 90 sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-down -o jsonpath='{.status.crm.retentionFailures}')\" -ge 2 ] 2>/dev/null" \
  && pass "hs-down: retried on a backoff (status.crm.retentionFailures=$(ar hs-down '{.status.crm.retentionFailures}'))" || fail "hs-down: failures '$(ar hs-down '{.status.crm.retentionFailures}')'"
expect "$(ar hs-down '{.status.crm.retentionDoneAt}')" "" "hs-down: status.crm.retentionDoneAt is empty"
expect "$(crm_count "$UID_DOWN" result success)" 0 "hs-down: no successful cleanup result while HubSpot is down"
[ "$(crm_count "$UID_DOWN" result failure)" -ge 1 ] && pass "hs-down: a failed attempt is a failure result ($(crm_count "$UID_DOWN" result failure))" || fail "hs-down: no failure result for a failed attempt"
expect "$(uid_rec_count "$UID_DOWN" accessrequest.retention_delete)" 0 "hs-down: no deletion record while HubSpot is down"
# An absence read at one instant proves nothing about a collector that lags: the records are also required to be stamped AFTER
# HubSpot answered again (checked below), which fails if one was emitted while it was down, however late it was collected.
RECOVER_MS=$(( $(date -u +%s) * 1000 ))
hs_post fail "{\"email\":\"$(em hs-down)\",\"on\":false}"
pass "HubSpot answers again for hs-down"
waitFor 180 gone hs-down && pass "hs-down: once HubSpot answers, it is cleaned up and deleted" || { fail "hs-down still there: $(ar hs-down '{.status}')"; diagnose; }
expect "$(hs_n "$(em hs-down)" archive)" 1 "hs-down: its contact was archived"
[ "$(wait_count 60 crm_count "$UID_DOWN" result success)" -ge 1 ] && [ "$(crm_ts "$UID_DOWN" result success)" -ge "$RECOVER_MS" ] \
  && pass "hs-down: its cleanup success result is stamped after HubSpot answered again (none was emitted while it was down)" \
  || fail "hs-down: its cleanup success result is missing or stamped before HubSpot answered again ($(crm_ts "$UID_DOWN" result success) < $RECOVER_MS)"
[ "$(wait_count 60 uid_rec_count "$UID_DOWN" accessrequest.retention_delete)" -ge 1 ] && [ "$(uid_rec_ts "$UID_DOWN" accessrequest.retention_delete)" -ge "$RECOVER_MS" ] \
  && pass "hs-down: its accessrequest.retention_delete record is stamped after HubSpot answered again (none was emitted while it was down)" \
  || fail "hs-down: its accessrequest.retention_delete record is missing or stamped before HubSpot answered again ($(uid_rec_ts "$UID_DOWN" accessrequest.retention_delete) < $RECOVER_MS)"
check_order hs-down "$UID_DOWN" "$(em hs-down)" archive "crm contact archived after retention"
# Every attempt is an intent and exactly one result under ITS request id: a failed attempt closes with a failure result and the next
# attempt has an id of its own; the last one closes with the success result. No intent is left without its result.
NI=$(crm_count "$UID_DOWN" intent); NF=$(crm_count "$UID_DOWN" result failure); NS_=$(crm_count "$UID_DOWN" result success)
[ "$NS_" = 1 ] && [ "$NF" -ge 2 ] && [ "$NI" = $((NF + NS_)) ] && pass "hs-down: $NI cleanup intents = $NF failure results + $NS_ success result" || fail "hs-down: $NI intents, $NF failure results, $NS_ success results"
expect "$(audit_all | jq --arg n "$UID_DOWN" '[.[] | select(.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == "accessrequest.crm_cleanup") | .a["krateo.audit.request_id"]] | group_by(.) | map(length) | unique | join(",")' -r)" 2 "hs-down: every cleanup request id has exactly one intent and one result (a new id for each attempt)"
expect "$(audit_all | jq '[.[] | select(.a["krateo.action"] == "accessrequest.crm_cleanup")] | group_by(.a["krateo.audit.request_id"]) | map(select((map(.a["krateo.audit.record_phase"]) | sort) != ["intent","result"])) | length')" 0 "no cleanup intent is left without its result, and no result without its intent, in the whole trail"
exists hs-pend && pass "hs-pend (Pending) survived the whole run" || fail "a pending request was deleted"
if [ "$FAILS" -ne 0 ]; then echo "--- hs-down: its crm_cleanup records"; dump_cleanup "$UID_DOWN"; fi
keep after-step-6

step "6b. formUsernameProperty=username: the submission carries the username; a kept contact has it cleared, an archived one is archived"
# The chart value is the only switch: upgrade the release with it set (the upgrade resets the plain-http HubSpot URLs).
# The upgrade takes the two addresses over from kubectl (HELM_FC), so that between the upgrade and the `set env` the chart's own addresses
# (.invalid, reaching nothing) are in force, and never the default of the real HubSpot.
helm upgrade il "${HELM_FC[@]}" "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --set accessRequest.crm.hubspot.formUsernameProperty=username --wait --timeout 5m > "$W/il-up.log" 2>&1 \
  && pass "helm upgrade with accessRequest.crm.hubspot.formUsernameProperty=username" || { fail "helm upgrade"; cat "$W/il-up.log"; diagnose; exit 1; }
kubectl -n "$KS" set env deploy/identity-lifecycle-controller IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL=http://stub.$KS.svc:8080 IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL=http://stub.$KS.svc:8080 >/dev/null
kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null && pass "the controller talks to the HubSpot stand-in again" || { fail "controller rollout"; diagnose; exit 1; }
expect "$(kubectl -n "$KS" get deploy identity-lifecycle-controller -o json | jq -r '[.spec.template.spec.containers[0].env[] | select(.name == "IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORM_USERNAME_PROPERTY") | .value] | join(",")')" username "the chart rendered IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORM_USERNAME_PROPERTY=username"
#   hs-us-sub  a contact our submission creates, subscribed -> KEPT, krateo_demo_* AND username CLEARED
#   hs-us-new  a contact our submission creates, not subscribed -> ARCHIVED (no clearing write)
mkar hs-us-sub hsussub true
mkar hs-us-new hsusnew
#   hs-us-oe   a contact our submission creates, the status answers an error that is NOT "no entry" -> KEPT (no clear answer), blocked, then ARCHIVED once it answers cleanly
mkar hs-us-oe hsusoe
# hs-nc: a submission the CRM accepts and drops (no contact is made), never decided: the controller's look by the address, five minutes after
# the copy, finds nothing and the condition CRMSynced says so (checked at the end of this step, which lasts longer than five minutes)
hs_post nocontact "{\"email\":\"$(em hs-nc)\",\"on\":true}"
mkar hs-nc hsnc
for r in hs-us-sub hs-us-new hs-us-oe; do
  waitFor 60 phase_is "$r" Pending || fail "$r never reached Pending"
  waitFor 60 sh -c "[ \"\$(kubectl -n $KS exec deploy/stub -- wget -qO- http://127.0.0.1:8080/__hs/state | jq --arg e $(em $r) '[.calls[] | select(.email == \$e and .kind == \"form\")] | length')\" = 1 ]" \
    && pass "$r: its form submission reached the stand-in" || fail "$r: no form submission"
  waitFor 45 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.crm.copiedAt}')\" ]" && pass "$r: status.crm.copiedAt is set" || fail "$r: no copiedAt"
done
expect "$(hs_state | jq -r --arg e "$(em hs-us-sub)" '[.calls[] | select(.email == $e and .kind == "form")][0].username')" hsussub "hs-us-sub: the form submission carries username=<spec.username>"
expect "$(hs_state | jq -r --arg e "$(em hs-us-new)" '[.calls[] | select(.email == $e and .kind == "form")][0].username')" hsusnew "hs-us-new: the form submission carries username=<spec.username>"
expect "$(hs_state | jq -r --arg e "$(em hs-us-sub)" '.contacts[$e].props.username')" hsussub "hs-us-sub: the contact's username property holds the username"
expect "$(hs_state | jq -c --arg e "$(em hs-us-sub)" '[.calls[] | select(.email == $e and .kind == "form")][0].fields')" '["company","country","email","firstname","krateo_demo_use_case","lastname","username"]' "hs-us-sub: the other fields are unchanged, plus username"
# The decision-time update is written once the copy has settled (the controller's copySettle, 60 s after copiedAt), and the controller
# writes nothing more to a copy during the last 80 s of the window (twice the HubSpot client's longest operation). The window of this
# arm is 180 s from the decision, so deciding right after the copy would leave 100 s - 60 s = 40 s for the write, minus a poll (10 s)
# and the queue behind the other requests (measured: the write came 79 s after the copy on a machine): too little on a slow runner.
# So the decision is made once the copy has settled: the write then has the poll and the queue, and the window less the margin,
# about 100 s, to come in. The wait is part of the arm's time and is not a pause for the sake of it: nothing else here waits for it.
COPY_SETTLE_S=60
for r in hs-us-sub hs-us-new hs-us-oe; do
  CA=$(date -d "$(ar "$r" '{.status.crm.copiedAt}')" +%s 2>/dev/null || echo 0)
  while [ "$(date +%s)" -lt $(( CA + COPY_SETTLE_S + 2 )) ]; do sleep 1; done
done
decide hs-us-sub Approved
decide hs-us-new Approved
hs_post statuserr "{\"email\":\"$(em hs-us-oe)\",\"on\":true}"
decide hs-us-oe Approved
for r in hs-us-sub hs-us-new hs-us-oe; do waitFor 90 phase_is "$r" EmailQueued && pass "$r: user created, email queued" || { fail "$r: $(ar "$r" '{.status}')"; diagnose; }; done
UID_USS=$(ar hs-us-sub '{.metadata.uid}'); UID_USN=$(ar hs-us-new '{.metadata.uid}'); UID_USO=$(ar hs-us-oe '{.metadata.uid}')
waitFor 60 sh -c "[ \"\$(kubectl -n $KS exec deploy/stub -- wget -qO- http://127.0.0.1:8080/__hs/state | jq --arg e $(em hs-us-sub) '[.calls[] | select(.email == \$e and .kind == \"patch\")] | length')\" -ge 1 ]" || { fail "hs-us-sub: no decision-time update"
  echo "--- hs-us-sub at the moment of the failure ($(date -u +%FT%TZ)): status.crm, conditions, its lines in the controller's log"
  ar hs-us-sub '{.status.crm}{"\n"}{.status.conditions}{"\n"}'
  kubectl -n "$KS" logs deploy/identity-lifecycle-controller --since=10m --timestamps 2>&1 | grep -E 'hs-us-sub|CRM write|Reconciler error|onflict|leader' | tail -60 | cut -c1-400
  kubectl -n "$KS" get lease -o wide 2>&1 | head -5; }
# The decision-time write is unchanged: it writes krateo_demo_username, never the form's property.
expect "$(hs_state | jq -c --arg e "$(em hs-us-sub)" '[.calls[] | select(.email == $e and .kind == "patch")][0].keys | (index("krateo_demo_username") != null) and (index("username") == null)')" true "hs-us-sub: the decision-time update writes krateo_demo_username, not username"
for r in hs-us-sub hs-us-new; do
  waitFor $(( RET_S + 150 )) gone "$r" && pass "$r: deleted after the window" || { fail "$r still there: $(ar "$r" '{.status.crm} {.status.conditions}')"; diagnose; }
done
# hs-us-oe: the window is over, the status of its address answers an error that is not "no entry": nothing is removed, the request is held and says why
waitFor $(( RET_S + 150 )) sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-us-oe -o jsonpath='{.status.conditions[?(@.type==\"RetentionBlocked\")].reason}')\" = CRMCleanupPending ]" \
  && pass "hs-us-oe: RetentionBlocked, reason CRMCleanupPending" || fail "hs-us-oe: reason '$(blocked hs-us-oe reason)'"
exists hs-us-oe && pass "hs-us-oe: KEPT past the window" || fail "hs-us-oe was deleted although the status answer was not clear"
case "$(blocked hs-us-oe message)" in *"no clear answer"*) pass "hs-us-oe: the condition says that the CRM gave no clear answer";; *) fail "hs-us-oe: message '$(blocked hs-us-oe message)'";; esac
expect "$(( $(hs_n "$(em hs-us-oe)" archive) + $(hs_n "$(em hs-us-oe)" clear) ))" 0 "hs-us-oe: nothing was archived or cleared while the answer was not clear"
hs_post statuserr "{\"email\":\"$(em hs-us-oe)\",\"on\":false}"
waitFor 180 gone hs-us-oe && pass "hs-us-oe: once the answer is clear ('no entry'), it is archived and deleted" || { fail "hs-us-oe still there: $(ar hs-us-oe '{.status.crm} {.status.conditions}')"; diagnose; }
expect "$(hs_n "$(em hs-us-oe)" archive)" 1 "hs-us-oe: its contact was ARCHIVED, once"
hs_has "$(em hs-us-sub)" && pass "hs-us-sub: its contact is KEPT in HubSpot" || fail "hs-us-sub: its contact is gone"
expect "$(hs_n "$(em hs-us-sub)" archive)" 0 "hs-us-sub (subscribed): NOT archived"
expect "$(hs_n "$(em hs-us-sub)" clear)" 1 "hs-us-sub: one clearing update"
expect "$(hs_state | jq -c --arg e "$(em hs-us-sub)" '[.calls[] | select(.email == $e and .kind == "clear")][0].keys')" '["company","country","krateo_demo_access","krateo_demo_decided_at","krateo_demo_use_case","krateo_demo_username","username"]' "hs-us-sub: the clearing update writes username, company, country and the four krateo_demo_* properties"
expect "$(hs_state | jq -r --arg e "$(em hs-us-sub)" '.contacts[$e].props.username | if . == null then "<absent>" else . end')" "" "hs-us-sub: the username property is now empty"
hs_props_cleared "$(em hs-us-sub)" && pass "hs-us-sub: its krateo_demo_* properties are CLEARED" || fail "hs-us-sub: krateo_demo_* not cleared"
expect "$(hs_n "$(em hs-us-new)" archive)" 1 "hs-us-new: its contact was ARCHIVED, once"
expect "$(hs_n "$(em hs-us-new)" clear)" 0 "hs-us-new: an archived contact gets no clearing write"
check_order hs-us-sub "$UID_USS" "$(em hs-us-sub)" clear "crm contact kept for the newsletter after retention: own standard fields emptied, watched until the person unsubscribes"
expect "$(uid_rec_has "$UID_USS" accessrequest.crm_cleanup "crm contact properties cleared after retention")" 0 "hs-us-sub: no crm_cleanup record carries the old text"
check_order hs-us-new "$UID_USN" "$(em hs-us-new)" archive "crm contact archived after retention"
expect "$(audit_all | jq '[.[] | select(.a["krateo.action"] == "accessrequest.crm_cleanup" and (.raw | test("username|krateo_demo_")))] | length')" 0 "no cleanup record names the form's username property or a CRM property (the affected user is the requester's own username, as in every record of the request)"

# hs-nc: the look came five minutes after the copy (waits for it if this step was quicker)
waitFor 330 sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-nc -o jsonpath='{.status.conditions[?(@.type==\"CRMSynced\")].reason}')\" = ContactNotSeen ]" \
  && pass "hs-nc: CRMSynced says ContactNotSeen" || { fail "hs-nc: condition '$(ar hs-nc '{.status.conditions[?(@.type=="CRMSynced")]}')'"; diagnose; }
case "$(ar hs-nc '{.status.conditions[?(@.type=="CRMSynced")].message}')" in
  "the CRM accepted the copy at "*"; no contact was found by the person's address "*" minutes later") pass "hs-nc: the message says that the CRM accepted the copy and that no contact was found";;
  *) fail "hs-nc: message '$(ar hs-nc '{.status.conditions[?(@.type=="CRMSynced")].message}')'";; esac
expect "$(ar hs-nc '{.status.crm.failures}')" "" "hs-nc: no failure counted"
expect "$(hs_n "$(em hs-nc)" form)" 1 "hs-nc: no second submission was sent"
expect "$(ar hs-nc '{.status.crm.contactSeenAt}')" "" "hs-nc: no contactSeenAt"
kubectl -n "$NS" delete accessrequest hs-nc --wait=false >/dev/null
waitFor 120 gone hs-nc && pass "hs-nc: deleted (nothing of it in the CRM to remove)" || { fail "hs-nc still there: $(ar hs-nc '{.status.crm} {.status.conditions}')"; diagnose; }

keep after-step-6b   # the controller of 6b is replaced by the rollout of 6c: its log (one line per pass of every request) is taken first

step "6c. contactRemoval afterRejection=erase, afterApproval=keep: rejected new contacts are erased by object id; an existing contact, a subscriber and an approved request's contact are kept"
helm upgrade il "${HELM_FC[@]}" "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --set accessRequest.crm.hubspot.contactRemoval.afterRejection=erase --set accessRequest.crm.hubspot.contactRemoval.afterApproval=keep --wait --timeout 5m > "$W/il-up2.log" 2>&1 \
  && pass "helm upgrade with accessRequest.crm.hubspot.contactRemoval afterRejection=erase, afterApproval=keep" || { fail "helm upgrade"; cat "$W/il-up2.log"; diagnose; exit 1; }
kubectl -n "$KS" set env deploy/identity-lifecycle-controller IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL=http://stub.$KS.svc:8080 IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL=http://stub.$KS.svc:8080 >/dev/null
kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null && pass "the controller talks to the HubSpot stand-in again" || { fail "controller rollout"; diagnose; exit 1; }
envval() { kubectl -n "$KS" get deploy identity-lifecycle-controller -o json | jq -r --arg n "$1" '[.spec.template.spec.containers[0].env[] | select(.name == $n) | .value] | join(",")'; }
expect "$(envval IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_CONTACT_REMOVAL_AFTER_REJECTION)" erase "the chart rendered ..._CONTACT_REMOVAL_AFTER_REJECTION=erase"
expect "$(envval IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_CONTACT_REMOVAL_AFTER_APPROVAL)" keep "the chart rendered ..._CONTACT_REMOVAL_AFTER_APPROVAL=keep"
#   hs-er-new   REJECTED, a contact our submission creates, not subscribed         -> ERASED (by object id)
#   hs-er-sub   REJECTED, a contact our submission creates, subscribed             -> ERASED by object id, MADE AGAIN by a form with a name and the
#                                                                                  address only, subscribed again (result "recreated"); the refusal's own
#                                                                                  marker (krateo_demo_access=rejected, written by the controller) is on
#                                                                                  the contact when the sequence starts
#   hs-er-pre   REJECTED, a contact that existed before (seeded, an old date)      -> KEPT, CLEARED, never erased
#   hs-er-ahead REJECTED, a contact that existed before whose createdate looks NEW (HubSpot's clock ahead of ours: seeded in 2099)
#                                                                                  -> KEPT, CLEARED, never erased
#   hs-er-none  REJECTED, a contact removed from HubSpot before the window         -> nothing erased (it may be in the recycle bin)
#   hs-er-keep  APPROVED, a contact our submission creates, not subscribed         -> KEPT, CLEARED (afterApproval keep)
#   hs-er-aks   APPROVED, a contact our submission creates, SUBSCRIBED             -> KEPT, exactly the four krateo_demo_* properties emptied, company
#                                                                                  and country unchanged, NO watching object (afterApproval keep)
hs_post seed "{\"email\":\"$(em hs-er-pre)\",\"createdate\":\"2020-01-01T00:00:00.000Z\"}"
hs_post seed "{\"email\":\"$(em hs-er-ahead)\",\"createdate\":\"2099-01-01T00:00:00.000Z\"}"
mkar hs-er-new hsernew
mkar hs-er-sub hsersub true
mkar hs-er-pre hserpre
mkar hs-er-ahead hserahead
mkar hs-er-none hsernone
mkar hs-er-keep hserkeep
mkar hs-er-aks hseraks true
ER_ALL="hs-er-new hs-er-sub hs-er-pre hs-er-ahead hs-er-none hs-er-keep hs-er-aks"
for r in $ER_ALL; do
  waitFor 60 phase_is "$r" Pending || fail "$r never reached Pending"
  waitFor 60 sh -c "[ \"\$(kubectl -n $KS exec deploy/stub -- wget -qO- http://127.0.0.1:8080/__hs/state | jq --arg e $(em $r) '[.calls[] | select(.email == \$e and .kind == \"form\")] | length')\" = 1 ]" \
    && pass "$r: its form submission reached the stand-in" || fail "$r: no form submission"
  waitFor 45 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.crm.copiedAt}')\" ]" && pass "$r: status.crm.copiedAt is set" || fail "$r: no copiedAt"
done
for r in hs-er-new hs-er-sub hs-er-none hs-er-keep hs-er-aks; do expect "$(ar "$r" '{.status.crm.contactBeforeCopy}')" absent "$r: the answer stored before the copy is absent"; done
for r in hs-er-pre hs-er-ahead; do expect "$(ar "$r" '{.status.crm.contactBeforeCopy}')" present "$r: the answer stored before the copy is present"; done
# The look-up came before the form, for every request.
for r in $ER_ALL; do
  expect "$(hs_state | jq --arg e "$(em $r)" '[.calls[] | select(.email == $e and (.kind == "find" or .kind == "form"))] | .[0].kind')" '"find"' "$r: HubSpot was asked for the address BEFORE the form was submitted"
done
for r in hs-er-new hs-er-sub hs-er-pre hs-er-ahead hs-er-none; do decide "$r" Rejected; done
decide hs-er-keep Approved
decide hs-er-aks Approved
for r in hs-er-new hs-er-sub hs-er-pre hs-er-ahead hs-er-none; do waitFor 90 phase_is "$r" Rejected && pass "$r: rejected" || { fail "$r: $(ar "$r" '{.status}')"; diagnose; }; done
waitFor 90 phase_is hs-er-keep EmailQueued && pass "hs-er-keep: user created, email queued" || { fail "hs-er-keep: $(ar hs-er-keep '{.status}')"; diagnose; }
waitFor 90 phase_is hs-er-aks EmailQueued && pass "hs-er-aks: user created, email queued" || { fail "hs-er-aks: $(ar hs-er-aks '{.status}')"; diagnose; }
hs_post remove "{\"email\":\"$(em hs-er-none)\"}"   # removed by someone else before the window (an archive by hand looks the same by address)
UID_ERX=$(ar hs-er-none '{.metadata.uid}')
UID_ERN=$(ar hs-er-new '{.metadata.uid}'); UID_ERS=$(ar hs-er-sub '{.metadata.uid}'); UID_ERP=$(ar hs-er-pre '{.metadata.uid}'); UID_ERA=$(ar hs-er-ahead '{.metadata.uid}'); UID_ERK=$(ar hs-er-keep '{.metadata.uid}'); UID_ERQ=$(ar hs-er-aks '{.metadata.uid}')
gone_or_stuck() { gone "$1" || [ "$(ar "$1" '{.status.crm.retentionFailures}')" -ge 2 ] 2>/dev/null; }
for r in $ER_ALL; do
  waitFor $(( RET_S + 150 )) gone_or_stuck "$r"; gone "$r" && pass "$r: deleted after the window" || { fail "$r still there: $(ar "$r" '{.status.crm} {.status.conditions}')"; diagnose; }
done
hs_has "$(em hs-er-new)" && fail "hs-er-new: its contact is still in HubSpot" || pass "hs-er-new: its contact is gone from HubSpot"
expect "$(hs_n "$(em hs-er-new)" erase)" 1 "hs-er-new: its contact was ERASED, once"
expect "$(hs_n "$(em hs-er-new)" archive)" 0 "hs-er-new: and not archived"
expect "$(hs_state | jq -c '[.calls[] | select(.kind == "erase")] | map(.keys) | unique')" '[["objectId"]]' "every erase call carried objectId and nothing else"
expect "$(hs_state | jq -c '.blocked')" '[]' "no address reached HubSpot's block list (no erase by idProperty)"
expect "$(hs_n "$(em hs-er-new)" erase-by-property)" 0 "hs-er-new: no erase by idProperty"
# hs-er-sub: erased once, by object id, and made again; the new contact carries no krateo_demo_* property and nothing of the request but the
# name and the address; the address is subscribed again; the second form is the only extra submission
hs_has "$(em hs-er-sub)" && pass "hs-er-sub: a contact is in HubSpot again" || fail "hs-er-sub: the person is missing from HubSpot"
expect "$(hs_n "$(em hs-er-sub)" erase)" 1 "hs-er-sub: its first contact was ERASED, once, by object id"
expect "$(hs_n "$(em hs-er-sub)" archive)" 0 "hs-er-sub: and not archived"
expect "$(hs_n "$(em hs-er-sub)" form)" 2 "hs-er-sub: two form submissions: the copy and the one that makes the contact again"
expect "$(hs_state | jq -c --arg e "$(em hs-er-sub)" '[.calls[] | select(.email == $e and .kind == "form")] | .[1].fields')" '["email","firstname","lastname"]' "hs-er-sub: the form that makes the contact again carries the first name, the last name and the address only"
expect "$(hs_state | jq -c --arg e "$(em hs-er-sub)" '[.calls[] | select(.email == $e and .kind == "form")] | .[1].legal')" 'null' "hs-er-sub: and no legal part"
expect "$(hs_state | jq --arg e "$(em hs-er-sub)" '[.contacts[$e].props | keys[] | select(startswith("krateo_demo_"))] | length')" 0 "hs-er-sub: the new contact carries none of the controller's properties"
# the copy subscribes through the FORM (its consent part); the status API is called exactly once, after the erase and after the second form
# (the contact is subscribed again only once it is made again), and only for the person who ticked
ER_S=$(em hs-er-sub); ER_N=$(em hs-er-new)
hs_subd() { # hs_subd <email>: true when the contact that exists now is subscribed to type 7 (by a form's consent part or by the status API)
  hs_state | jq -r --arg e "$1" '(.contacts[$e] // null) as $c | if $c == null then "false" else ((($c.subscribed // []) + ((.subs // {})[$e] // [])) | map(tostring) | index("7") != null | tostring) end'
}
expect "$(hs_state | jq -r --arg e "$ER_S" '[.calls[] | select(.email == $e and .kind == "form")][0].legal.consent.communications | map(select(.value == true and (.subscriptionTypeId | tostring) == "7")) | length > 0')" true "hs-er-sub: the copy subscribed the first contact through the form's consent part"
expect "$(hs_n "$ER_S" subscribe)" 1 "hs-er-sub: exactly one status-API call subscribed the address"
expect "$(hs_state | jq -r --arg e "$ER_S" '([.calls[] | select(.email == $e and .kind == "subscribe")][0].t) as $s | ([.calls[] | select(.email == $e and .kind == "erase")][0].t) as $x | ([.calls[] | select(.email == $e and .kind == "form")][1].t) as $f | ($s != null and $x != null and $f != null and $s >= $x and $s >= $f) | tostring')" true "hs-er-sub: that call came AFTER the erase and AFTER the second form"
expect "$(hs_subd "$ER_S")" true "hs-er-sub: at the end the contact that exists is subscribed to type 7"
expect "$(hs_n "$ER_N" subscribe)" 0 "hs-er-new: no tick, no subscribe call"
expect "$(hs_subd "$ER_N")" false "hs-er-new: and at the end it is not subscribed"
for r in hs-er-pre hs-er-ahead hs-er-keep; do
  hs_has "$(em $r)" && pass "$r: its contact is KEPT in HubSpot" || fail "$r: its contact is gone"
  expect "$(hs_n "$(em $r)" erase)" 0 "$r: NEVER erased"
  expect "$(hs_n "$(em $r)" archive)" 0 "$r: NEVER archived"
  hs_props_cleared "$(em $r)" && pass "$r: its krateo_demo_* properties are CLEARED" || fail "$r: krateo_demo_* not cleared"
done
expect "$(hs_n "$(em hs-er-ahead)" subscribed)" 0 "hs-er-ahead: not even a subscription lookup (the answer stored before the copy already says it is not ours)"
check_order hs-er-new "$UID_ERN" "$(em hs-er-new)" erase "crm contact erased permanently after retention"
check_order hs-er-sub "$UID_ERS" "$(em hs-er-sub)" erase "crm contact erased permanently after retention and made again with only a name and the address, the person stays subscribed to the newsletter"
check_order hs-er-pre "$UID_ERP" "$(em hs-er-pre)" clear "crm contact properties cleared after retention"
check_order hs-er-ahead "$UID_ERA" "$(em hs-er-ahead)" clear "crm contact properties cleared after retention"
check_order hs-er-keep "$UID_ERK" "$(em hs-er-keep)" clear "crm contact properties cleared after retention"
# hs-er-aks: an ACCEPTED person who ticked the newsletter, under afterApproval=keep: accepted people stay, only our own properties are emptied
hs_has "$(em hs-er-aks)" && pass "hs-er-aks: its contact is KEPT in HubSpot" || fail "hs-er-aks: its contact is gone"
expect "$(hs_n "$(em hs-er-aks)" erase)" 0 "hs-er-aks: NEVER erased"
expect "$(hs_n "$(em hs-er-aks)" archive)" 0 "hs-er-aks: NEVER archived"
expect "$(hs_n "$(em hs-er-aks)" clear)" 1 "hs-er-aks: one clearing update"
expect "$(hs_state | jq -c --arg e "$(em hs-er-aks)" '[.calls[] | select(.email == $e and .kind == "clear")][0].keys')" '["krateo_demo_access","krateo_demo_decided_at","krateo_demo_use_case","krateo_demo_username"]' "hs-er-aks: the clearing update writes exactly the four krateo_demo_* properties"
expect "$(hs_state | jq -c --arg e "$(em hs-er-aks)" '.contacts[$e].props | {company, country}')" '{"company":"C","country":"IT"}' "hs-er-aks: company and country are unchanged (accepted people stay)"
ERQ_ID=$(hs_state | jq -r --arg e "$(em hs-er-aks)" '.contacts[$e].id')
expect "$(kubectl -n "$NS" get crmsubscribers -o json | jq --arg i "$ERQ_ID" '[.items[] | select(.spec.contactId == $i)] | length')" 0 "hs-er-aks: NO watching object (nobody is watched under keep)"
expect "$(hs_props_cleared "$(em hs-er-aks)" && echo yes || echo no)" yes "hs-er-aks: its krateo_demo_* properties are CLEARED"
check_order hs-er-aks "$UID_ERQ" "$(em hs-er-aks)" clear "crm contact properties cleared after retention"
check_order hs-er-none "$UID_ERX" "$(em hs-er-none)" none "crm contact not live at retention: it may still be restorable"
expect "$(hs_n "$(em hs-er-none)" erase)" 0 "hs-er-none: nothing was erased (the contact may be in the recycle bin)"
expect "$(audit_all | jq --arg n "$UID_ERN" '[.[] | select(.a["krateo.audit.cause_ref.uid"] == $n and .a["krateo.action"] == "accessrequest.crm_cleanup" and (.raw | contains("archived")))] | length')" 0 "hs-er-new: no cleanup record says archived"
expect "$(audit_all | jq '[.[] | select(.raw | test("e2e.example.invalid"))] | length')" 0 "no record of the trail carries an email address (erase leg)"

step "6d. a rejected request deleted by hand: its contact is erased before the request goes; a new request for the same address starts clean"
# Still afterRejection=erase, afterApproval=keep. A decider deletes a REJECTED request (the page's Delete or Reopen): retention never sees it,
# so the deletion itself runs the cleanup, by the request's decision, before the finalizer comes off.
mkar hs-del hsdel
waitFor 60 phase_is hs-del Pending || fail "hs-del never reached Pending"
waitFor 45 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest hs-del -o jsonpath='{.status.crm.copiedAt}')\" ]" && pass "hs-del: status.crm.copiedAt is set" || fail "hs-del: no copiedAt"
expect "$(ar hs-del '{.status.crm.contactBeforeCopy}')" absent "hs-del: the answer stored before the copy is absent"
[ -n "$(ar hs-del '{.status.crm.copyAttemptedAt}')" ] && pass "hs-del: the time of the copy attempt is stored" || fail "hs-del: no copyAttemptedAt"
decide hs-del Rejected
waitFor 90 phase_is hs-del Rejected && pass "hs-del: rejected" || fail "hs-del: $(ar hs-del '{.status}')"
UID_DEL=$(ar hs-del '{.metadata.uid}')
hs_has "$(em hs-del)" && pass "hs-del: its contact is in HubSpot before the deletion" || fail "hs-del: no contact"
kubectl -n "$NS" "${ADMIN[@]}" delete accessrequest hs-del --wait=false >/dev/null && pass "hs-del: deleted by hand" || fail "hs-del: the delete was refused"
waitFor 120 gone hs-del && pass "hs-del: the request is gone (the finalizer came off after the cleanup)" || { fail "hs-del still there: $(ar hs-del '{.status.crm} {.status.conditions}')"; diagnose; }
hs_has "$(em hs-del)" && fail "hs-del: its contact is still in HubSpot" || pass "hs-del: its contact was erased from HubSpot"
expect "$(hs_n "$(em hs-del)" erase)" 1 "hs-del: erased once, by object id"
# A cleanup that a deletion started has its own texts ("... at the request's deletion"), never retention's.
expect "$(wait_count 60 uid_rec_has "$UID_DEL" accessrequest.crm_cleanup "crm contact erased permanently at the request's deletion")" 1 "hs-del: one crm_cleanup record says erased at the request's deletion"
expect "$(uid_rec_has "$UID_DEL" accessrequest.crm_cleanup "crm contact erased permanently after retention")" 0 "hs-del: no crm_cleanup record carries retention's text (a deletion started the cleanup)"
expect "$(uid_rec_has "$UID_DEL" accessrequest.crm_cleanup "crm contact cleanup at the request's deletion started")" 1 "hs-del: one crm_cleanup intent says the cleanup at the deletion started"
# The person applies again with the same address: HubSpot holds nothing for it, so the answer is absent and the next rejection erases again.
mkar hs-del hsdel2
waitFor 60 phase_is hs-del Pending || fail "hs-del (again) never reached Pending"
waitFor 45 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest hs-del -o jsonpath='{.status.crm.copiedAt}')\" ]" && pass "hs-del (again): status.crm.copiedAt is set" || fail "hs-del (again): no copiedAt"
expect "$(ar hs-del '{.status.crm.contactBeforeCopy}')" absent "hs-del (again): the address was unknown to HubSpot, the answer is absent"
decide hs-del Rejected
UID_DEL2=$(ar hs-del '{.metadata.uid}')
waitFor $(( RET_S + 150 )) gone hs-del && pass "hs-del (again): deleted after the window" || { fail "hs-del (again) still there: $(ar hs-del '{.status.crm} {.status.conditions}')"; diagnose; }
hs_has "$(em hs-del)" && fail "hs-del (again): its contact is still in HubSpot" || pass "hs-del (again): its contact was erased by retention"
expect "$(hs_n "$(em hs-del)" erase)" 2 "hs-del: erased a second time, by retention"
expect "$(wait_count 60 uid_rec_has "$UID_DEL2" accessrequest.crm_cleanup "crm contact erased permanently after retention")" 1 "hs-del (again): one crm_cleanup record says erased, before the retention deletion record"
# The deletion by retention is two records with one request id (the intent, then the result): one of each.
expect "$(wait_count 60 uid_rec_phase "$UID_DEL2" accessrequest.retention_delete result)" 1 "hs-del (again): the retention deletion result record follows"
expect "$(uid_rec_phase "$UID_DEL2" accessrequest.retention_delete intent)" 1 "hs-del (again): and one retention deletion intent record"
expect "$(uid_rec_has "$UID_DEL2" accessrequest.crm_cleanup "at the request's deletion")" 0 "hs-del (again): no crm_cleanup record carries the deletion's texts (retention started the cleanup)"

step "6e. a request whose first tick was a notice: its copy to HubSpot never claims a consent to process"
# What the copy of a notice says is one function of the HubSpot provider (the form is chosen after the measurement in the HubSpot test
# account); what holds for every form is checked here against the stand-in: no body carries consentToProcess true, and the notice text is
# never sent as a consent text. The control is a request that records no kind (filed before the feature): its copy does claim consent.
T_NOTICE="EXAMPLE notice text (e2e)"
T_NEWS="EXAMPLE newsletter text (e2e)"
cat > "$W/notice-values.yaml" <<YAML
accessRequest:
  consent:
    enabled: true
    defaultLanguage: en
    processing:
      kind: notice
      current: "2026-12"
      versions:
        - name: "2026-12"
          texts:
            - language: en
              text: "$T_NOTICE"
    newsletter:
      current: "2026-12"
      versions:
        - name: "2026-12"
          texts:
            - language: en
              text: "$T_NEWS"
YAML
helm upgrade il "${HELM_FC[@]}" "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" -f "$W/notice-values.yaml" --wait --timeout 5m > "$W/il-up.log" 2>&1 \
  && pass "helm upgrade with consent versions, kind notice, and the CRM copy on" || { fail "helm upgrade"; cat "$W/il-up.log"; diagnose; exit 1; }
kubectl -n "$KS" set env deploy/identity-lifecycle-controller IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL=http://stub.$KS.svc:8080 IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL=http://stub.$KS.svc:8080 >/dev/null
kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null && pass "the controller talks to the HubSpot stand-in again" || { fail "controller rollout"; diagnose; exit 1; }
NSHA=$(printf '%s' "$T_NOTICE" | sha256sum | cut -d' ' -f1)
for i in $(seq 1 30); do
  out=$(kubectl -n "$NS" create -f - 2>&1 <<MKEOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: hs-notice, namespace: $NS}
spec:
  firstName: Ex
  lastName: Why
  email: "hs-notice@e2e.example.invalid"
  company: C
  country: IT
  username: hsnotice
  useCase: u
  consentProcessing: true
  consentNewsletter: false
  source: portal
  decision: Pending
  consent:
    processing:
      kind: notice
      version: 2026-12/en
      sha256: $NSHA
      at: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
MKEOF
) && break
  sleep 2
done
waitFor 60 phase_is hs-notice Pending || fail "hs-notice never reached Pending"
waitFor 60 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest hs-notice -o jsonpath='{.status.crm.copiedAt}')\" ]" \
  && pass "hs-notice: status.crm.copiedAt is set (the copy of a notice was made)" || { fail "hs-notice: no copiedAt: $(ar hs-notice '{.status.conditions}')"; diagnose; }
LEGAL=$(hs_state | jq -c --arg e "$(em hs-notice)" '[.calls[] | select(.email == $e and .kind == "form")][0].legal')
echo "      measured: the legal part the stand-in received for the notice: $LEGAL"
expect "$(jq '[.. | .consentToProcess? // empty | select(. == true)] | length' <<<"$LEGAL")" 0 "hs-notice: no body part claims consentToProcess true"
expect "$(jq --arg t "$T_NOTICE" '[.consent.text? // empty | select(. == $t)] | length' <<<"$LEGAL")" 0 "hs-notice: the notice text is not sent as a consent text"
# The control: the copy of a request that records no kind (a request filed before the feature) does claim the consent.
expect "$(hs_state | jq -r --arg e "$(em hs-us-sub)" '[.calls[] | select(.email == $e and .kind == "form")][0].legal.consent.consentToProcess')" true "control: a request that records no kind is copied as a consent to process"

# The newsletter tick of a notice is a step of its own (the form carries none): a read of the status, then a write only when nothing is
# subscribed or unsubscribed. The stand-in refuses a consent part whose consentToProcess is not true, as HubSpot does.
#   hs-nt   notice, newsletter ticked                       -> the form has no legal part; one subscription write (CONSENT_WITH_NOTICE, the newsletter text); result "set"
#   hs-nn   notice, newsletter not ticked                   -> no status read, no write
#   hs-nu   notice, ticked, the person had unsubscribed     -> never written; result "leftalone"
#   hs-n403 notice, ticked, the token lacks the right       -> the condition names communication_preferences.write and not the server's words; once the right is there the step is made
NSHA_N=$(printf '%s' "$T_NEWS" | sha256sum | cut -d' ' -f1)
mknotice() { # mknotice <name> <username> <consentNewsletter true|false>
  local out i nl=""
  [ "$3" = true ] && nl="    newsletter: {version: 2026-12/en, sha256: $NSHA_N, at: \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}"
  for i in $(seq 1 30); do
    out=$(kubectl -n "$NS" create -f - 2>&1 <<MKEOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequest
metadata: {name: $1, namespace: $NS}
spec:
  firstName: Ex
  lastName: Why
  email: "$1@e2e.example.invalid"
  company: C
  country: IT
  username: $2
  useCase: u
  consentProcessing: true
  consentNewsletter: $3
  source: portal
  decision: Pending
  consent:
    processing: {kind: notice, version: 2026-12/en, sha256: $NSHA, at: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"}
$nl
MKEOF
) && return 0
    sleep 2
  done
  fail "mknotice $1: $out"
}
hs_post unsub "{\"email\":\"$(em hs-nu)\",\"on\":true}"
hs_post forbid "{\"email\":\"$(em hs-n403)\",\"on\":true}"
mknotice hs-nt hsnt true
mknotice hs-nn hsnn false
mknotice hs-nu hsnu true
mknotice hs-n403 hsn403 true
for r in hs-nt hs-nn hs-nu hs-n403; do
  waitFor 60 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.crm.copiedAt}')\" ]" && pass "$r: copied" || { fail "$r: no copiedAt: $(ar $r '{.status.conditions}')"; diagnose; }
  expect "$(hs_state | jq -c --arg e "$(em $r)" '[.calls[] | select(.email == $e and .kind == "form")][0].legal')" null "$r: the form has no legal part (also with the newsletter ticked)"
done
waitFor 150 sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-nt -o jsonpath='{.status.crm.newsletterResult}')\" = set ]" \
  && pass "hs-nt: status.crm.newsletterResult is set" || { fail "hs-nt: no newsletter result: $(ar hs-nt '{.status.crm} {.status.conditions}')"; diagnose; }
expect "$(hs_n "$(em hs-nt)" subscribe)" 1 "hs-nt: ONE subscription write"
expect "$(hs_state | jq -c --arg e "$(em hs-nt)" '[.calls[] | select(.email == $e and .kind == "subscribe")][0] | [.state, .basis, .explanation, .type, .channel]')" "[\"SUBSCRIBED\",\"CONSENT_WITH_NOTICE\",\"$T_NEWS\",7,\"EMAIL\"]" "hs-nt: SUBSCRIBED, CONSENT_WITH_NOTICE, the recorded newsletter text, type 7, EMAIL"
expect "$(ar hs-nt '{.status.conditions[?(@.type=="CRMSynced")].status}')" True "hs-nt: CRMSynced is True once the step is done"
# hs-nn: nothing, ever (the others have been through their step by now)
expect "$(hs_n "$(em hs-nn)" subscribe)" 0 "hs-nn (no tick): no subscription write"
expect "$(hs_n "$(em hs-nn)" subscribed)" 0 "hs-nn (no tick): no status read for the step"
expect "$(ar hs-nn '{.status.crm.newsletterResult}')" "" "hs-nn: no newsletter result"
waitFor 150 sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-nu -o jsonpath='{.status.crm.newsletterResult}')\" = leftalone ]" \
  && pass "hs-nu: the person had unsubscribed: result leftalone" || { fail "hs-nu: no result: $(ar hs-nu '{.status.crm} {.status.conditions}')"; diagnose; }
expect "$(hs_n "$(em hs-nu)" subscribe)" 0 "hs-nu: never subscribed again"
waitFor 150 sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-n403 -o jsonpath='{.status.crm.newsletterFailures}')\" -ge 1 ] 2>/dev/null" \
  && pass "hs-n403: the step failed and is counted apart from the other writes" || { fail "hs-n403: no failure: $(ar hs-n403 '{.status.crm} {.status.conditions}')"; diagnose; }
MSG=$(ar hs-n403 '{.status.conditions[?(@.type=="CRMSynced")].message}')
case "$MSG" in *communication_preferences.write*) pass "hs-n403: the condition names the missing right";; *) fail "hs-n403: message '$MSG'";; esac
case "$MSG" in *STUB-SERVER-WORDS*|*MISSING_SCOPES*) fail "hs-n403: the server's words reached the condition: '$MSG'";; *) pass "hs-n403: the server's words are not in the condition";; esac
expect "$(ar hs-n403 '{.status.crm.failures}')" "" "hs-n403: the main failure count is untouched (the step does not hold up the other writes)"
hs_post forbid "{\"email\":\"$(em hs-n403)\",\"on\":false}"
waitFor 180 sh -c "[ \"\$(kubectl -n $NS get accessrequest hs-n403 -o jsonpath='{.status.crm.newsletterResult}')\" = set ]" \
  && pass "hs-n403: once the right is there the step is made (result set)" || { fail "hs-n403: still no result: $(ar hs-n403 '{.status.crm} {.status.conditions}')"; diagnose; }
# The step is tried again after a refusal (after 30 s, then 60 s), so how many refusals there were depends on the speed of the runner: exactly one write
# was accepted, at least one was refused, and no call came after the accepted one.
N403=$(hs_state | jq --arg e "$(em hs-n403)" '[.calls[] | select(.kind == "subscribe" and .email == $e)]')
expect "$(jq '[.[] | select(.answer == 200)] | length' <<<"$N403")" 1 "hs-n403: exactly one write was accepted"
expect "$(jq '[.[] | select(.answer == 403)] | length >= 1' <<<"$N403")" true "hs-n403: at least one write was refused"
expect "$(jq 'if length > 0 then (.[-1].answer == 200) else false end' <<<"$N403")" true "hs-n403: no call came after the accepted one"
for r in hs-nt hs-nn hs-nu hs-n403; do kubectl -n "$NS" delete accessrequest "$r" --wait=false >/dev/null; done
for r in hs-nt hs-nn hs-nu hs-n403; do waitFor 120 gone "$r" && pass "$r: deleted" || { fail "$r still there: $(ar $r '{.status.crm} {.status.conditions}')"; diagnose; }; done

step "6e. the copy switched on later: a request that came in while it was off is copied exactly once"
# The release is upgraded with the copy off, a portal request is filed, and the release is upgraded with the copy on again (the upgrade
# resets the plain-http HubSpot URLs to the chart's .invalid ones, so they are set again). The controller is then restarted once more.
set_urls() { kubectl -n "$KS" set env deploy/identity-lifecycle-controller IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL=http://stub.$KS.svc:8080 IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL=http://stub.$KS.svc:8080 >/dev/null; }
helm upgrade il "${HELM_FC[@]}" "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --set accessRequest.crm.enabled=false --wait --timeout 5m > "$W/il-off.log" 2>&1 \
  && pass "helm upgrade with the CRM copy OFF" || { fail "helm upgrade (copy off)"; cat "$W/il-off.log"; diagnose; exit 1; }
kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null || { fail "controller rollout (copy off)"; diagnose; exit 1; }
mkar hs-late hslate true
waitFor 60 phase_is hs-late Pending && pass "hs-late: filed with the copy off" || fail "hs-late never reached Pending"
sleep 20
expect "$(ar hs-late '{.status.crm}')" "" "hs-late: status.crm stays empty while the copy is off"
expect "$(hs_n "$(em hs-late)" form)" 0 "hs-late: nothing was sent while the copy was off"
helm upgrade il "${HELM_FC[@]}" "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --wait --timeout 5m > "$W/il-on.log" 2>&1 \
  && pass "helm upgrade with the CRM copy ON again" || { fail "helm upgrade (copy on)"; cat "$W/il-on.log"; diagnose; exit 1; }
set_urls
kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null && pass "the controller talks to the HubSpot stand-in again" || { fail "controller rollout"; diagnose; exit 1; }
waitFor 180 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest hs-late -o jsonpath='{.status.crm.copiedAt}')\" ]" \
  && pass "hs-late: copied after the switch" || { fail "hs-late: no copiedAt: $(ar hs-late '{.status.crm} {.status.conditions}')"; diagnose; }
expect "$(ar hs-late '{.status.crm.contactBeforeCopy}')" absent "hs-late: the look came first and is stored"
expect "$(hs_n "$(em hs-late)" form)" 1 "hs-late: exactly ONE form submission"
kubectl -n "$KS" rollout restart deploy/identity-lifecycle-controller >/dev/null
kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null && pass "the controller restarted once more" || { fail "controller rollout"; diagnose; exit 1; }
sleep 45
expect "$(hs_n "$(em hs-late)" form)" 1 "hs-late: still ONE form submission after another restart"
kubectl -n "$NS" delete accessrequest hs-late --wait=false >/dev/null
waitFor 120 gone hs-late && pass "hs-late: deleted" || { fail "hs-late still there"; diagnose; }

step "6f. a request nobody decides expires: it takes the way of a refused one, and only after its date was shown for 24 hours"
# Still afterRejection=erase. undecidedAfter is the shortest a run can wait out; the date is still never earlier than 24 hours after it was
# first shown, so no request of the earlier steps expires. To get past those 24 hours the run does what only the passing of time does, with the
# rights of the cluster's administrator: it moves the two dates the controller SHOWED into the past, together (moving one alone reads as a
# shorter setting, and the wait starts over). The product has no switch for this.
#   hs-ex-sub  undecided, ticked the newsletter   -> erased and made again, stays subscribed
#   hs-ex-new  undecided, no tick                 -> erased, nothing made
#   hs-ex-dec  decided while its date was shown   -> never expires, even with dates in the past
helm upgrade il "${HELM_FC[@]}" "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --set accessRequest.crm.hubspot.contactRemoval.afterRejection=erase --set accessRequest.crm.hubspot.contactRemoval.afterApproval=keep --set accessRequest.retention.undecidedAfter=1m --wait --timeout 5m > "$W/il-up3.log" 2>&1 \
  && pass "helm upgrade with accessRequest.retention.undecidedAfter=1m" || { fail "helm upgrade"; cat "$W/il-up3.log"; diagnose; exit 1; }
kubectl -n "$KS" set env deploy/identity-lifecycle-controller IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL=http://stub.$KS.svc:8080 IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL=http://stub.$KS.svc:8080 >/dev/null
kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null && pass "the controller talks to the HubSpot stand-in again" || { fail "controller rollout"; diagnose; exit 1; }
EX_ALL="hs-ex-sub hs-ex-new hs-ex-dec"
mkar hs-ex-sub hsexsub true
mkar hs-ex-new hsexnew
mkar hs-ex-dec hsexdec
MADE=$(date -u +%s)
for r in $EX_ALL; do
  waitFor 60 phase_is "$r" Pending || fail "$r never reached Pending"
  waitFor 45 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.crm.copiedAt}')\" ]" && pass "$r: status.crm.copiedAt is set" || fail "$r: no copiedAt"
  waitFor 45 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.undecidedExpiresAt}')\" ]" \
    && pass "$r: the date is in status.undecidedExpiresAt" || { fail "$r: no date: $(ar "$r" '{.status}')"; diagnose; }
done
UID_EXS=$(ar hs-ex-sub '{.metadata.uid}'); UID_EXN=$(ar hs-ex-new '{.metadata.uid}'); UID_EXD=$(ar hs-ex-dec '{.metadata.uid}')
shown_wait() { echo $(( $(epoch "$(ar "$1" '{.status.undecidedExpiresAt}')") - $(epoch "$(ar "$1" '{.status.undecidedShownAt}')") )); }
for r in $EX_ALL; do [ "$(shown_wait "$r")" -ge 86399 ] && pass "$r: the date is at least 24 hours after it was first shown" || fail "$r: date only $(shown_wait "$r")s after it was shown"; done
decide hs-ex-dec Approved
waitFor 60 sh -c "[ -z \"\$(kubectl -n $NS get accessrequest hs-ex-dec -o jsonpath='{.status.undecidedExpiresAt}')\" ]" \
  && pass "hs-ex-dec: decided, the date is gone from its status" || fail "hs-ex-dec: still shows a date"
# past the period, and two passes of the sweep more
while [ "$(date -u +%s)" -lt $(( MADE + 90 )) ]; do sleep 5; done
for r in hs-ex-sub hs-ex-new; do
  expect "$(ar "$r" '{.status.expiry}')" "" "$r: older than undecidedAfter and NOT expired (its date has not been shown for 24 hours)"
done
# The CRM does not answer for the two, so that the expired requests stay long enough to be looked at.
hs_post fail "{\"email\":\"$(em hs-ex-sub)\",\"on\":true}"
hs_post fail "{\"email\":\"$(em hs-ex-new)\",\"on\":true}"
backdate() { kubectl -n "$NS" patch accessrequest "$1" --subresource=status --type merge \
  -p "{\"status\":{\"undecidedShownAt\":\"$(date -u -d '-25 hours' +%Y-%m-%dT%H:%M:%SZ)\",\"undecidedExpiresAt\":\"$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)\"}}" >/dev/null; }
for r in $EX_ALL; do backdate "$r" && pass "$r: the shown dates are moved into the past" || fail "$r: the status patch was refused"; done
for r in hs-ex-sub hs-ex-new; do
  waitFor 60 sh -c "[ -n \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.expiry.recordedAt}')\" ]" \
    && pass "$r: the expiry is locked and recorded" || { fail "$r: $(ar "$r" '{.status}')"; diagnose; }
  out=$(kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest "$r" --type merge -p '{"spec":{"decision":"Approved"}}' 2>&1); rc=$?
  [ "$rc" -ne 0 ] && pass "$r: a decision after the lock is refused by the API server" || fail "$r: the decision was accepted"
  has "$out" "its decision can no longer be changed" "$r: ... by the CRD's rule"
  expect "$(ar "$r" '{.spec.decision}')" Pending "$r: and it is still undecided"
  waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequest $r -o jsonpath='{.status.conditions[?(@.type==\"RetentionBlocked\")].reason}')\" = CRMCleanupPending ]" \
    && pass "$r: kept while the CRM does not answer (RetentionBlocked, CRMCleanupPending)" || fail "$r: reason '$(blocked "$r" reason)'"
done
hs_post fail "{\"email\":\"$(em hs-ex-sub)\",\"on\":false}"
hs_post fail "{\"email\":\"$(em hs-ex-new)\",\"on\":false}"
for r in hs-ex-sub hs-ex-new; do
  waitFor 180 gone "$r" && pass "$r: deleted after its expiry" || { fail "$r still there: $(ar "$r" '{.status.crm} {.status.conditions}')"; diagnose; }
done
EXS=$(em hs-ex-sub); EXN=$(em hs-ex-new)
expect "$(hs_n "$EXS" erase)" 1 "hs-ex-sub: its first contact was ERASED, once"
expect "$(hs_n "$EXS" form)" 2 "hs-ex-sub: made again by one more form submission"
expect "$(hs_state | jq -c --arg e "$EXS" '[.calls[] | select(.email == $e and .kind == "form")] | .[1].fields')" '["email","firstname","lastname"]' "hs-ex-sub: which carries the first name, the last name and the address only"
expect "$(hs_n "$EXS" subscribe)" 1 "hs-ex-sub: subscribed again by one status-API call"
hs_has "$EXS" && expect "$(hs_subd "$EXS")" true "hs-ex-sub: the contact that exists is subscribed to type 7" || fail "hs-ex-sub: the person is missing from HubSpot"
hs_has "$EXN" && fail "hs-ex-new: its contact is still in HubSpot" || pass "hs-ex-new: its contact is gone from HubSpot"
expect "$(hs_n "$EXN" erase)" 1 "hs-ex-new: erased, once"
expect "$(hs_n "$EXN" form)" 1 "hs-ex-new: nothing was made again"
expect "$(hs_n "$EXN" subscribe)" 0 "hs-ex-new: no tick, no subscribe call"
check_order hs-ex-sub "$UID_EXS" "$EXS" erase "crm contact erased permanently at the request's expiry and made again with only a name and the address, the person stays subscribed to the newsletter"
check_order hs-ex-new "$UID_EXN" "$EXN" erase "crm contact erased permanently at the request's expiry"
for u in "$UID_EXS" "$UID_EXN"; do
  expect "$(wait_count 60 uid_rec_count "$u" accessrequest.expire)" 1 "$u: one expiry record"
  [ "$(uid_rec_ts "$u" accessrequest.expire)" -le "$(crm_intent_ts "$u")" ] && pass "$u: the expiry is recorded before the CRM cleanup is started" || fail "$u: the cleanup intent precedes the expiry record"
  expect "$(uid_rec_has "$u" accessrequest.retention_delete "access request data deleted after expiry")" 2 "$u: the deletion after the expiry: its intent and its result"
done
# Read after the other two requests' records arrived, so the collector has caught up with anything written for this one.
expect "$(uid_rec_count "$UID_EXD" accessrequest.expire)" 0 "hs-ex-dec: decided before the expiry, never expired"
expect "$(hs_n "$(em hs-ex-dec)" erase)" 0 "hs-ex-dec: its contact was never erased"

step "7. the render refuses the CRM copy without its deletion, and renders the token ExternalSecret"
# helm template reads no cluster, so the authn CRD gate (a lookup) is told the CRD is verified.
RENDER=(helm template il "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --set accessRequest.authn.usernameCheckCRDVerified=true)
off=$("${RENDER[@]}" --set accessRequest.retention.afterDecision= 2>&1); rc=$?
[ $rc -ne 0 ] && pass "crm.enabled without retention.afterDecision: the render is refused" || fail "the render was not refused"
case "$off" in *accessRequest.crm.enabled*accessRequest.retention.afterDecision*) pass "the refusal names both keys";; *) fail "the refusal does not name both keys: $(printf '%s' "$off" | head -3)";; esac
old=$("${RENDER[@]}" --set accessRequest.hubspot.enabled=true --set accessRequest.hubspot.portalId=1 2>&1); rc=$?
[ $rc -ne 0 ] && pass "the old accessRequest.hubspot key is refused" || fail "the old accessRequest.hubspot key was accepted"
case "$old" in *accessRequest.crm.hubspot*) pass "the refusal names accessRequest.crm.hubspot";; *) fail "the refusal does not name accessRequest.crm.hubspot: $(printf '%s' "$old" | head -3 | cut -c1-300)";; esac
nop=$("${RENDER[@]}" --set accessRequest.crm.provider= 2>&1); rc=$?
[ $rc -ne 0 ] && pass "crm.enabled without a provider is refused" || fail "crm.enabled without a provider was accepted"
ctl=$("${RENDER[@]}" 2>&1) && pass "control: the same values with retention.afterDecision render" || fail "control: render with retention failed: $(printf '%s' "$ctl" | head -3 | cut -c1-300)"
es=$("${RENDER[@]}" --set accessRequest.crm.hubspot.externalSecret.enabled=true --set accessRequest.crm.hubspot.externalSecret.storeRef.name=example-store \
     --set accessRequest.crm.hubspot.externalSecret.remoteKey=example-remote-key 2>&1)
printf '%s\n' "$es" | grep -qx "kind: ExternalSecret" && pass "externalSecret.enabled renders an ExternalSecret" || fail "no ExternalSecret rendered"
printf '%s\n' "$es" | grep -q "apiVersion: external-secrets.io/v1" && pass "... external-secrets.io/v1" || fail "wrong apiVersion"
"${RENDER[@]}" 2>&1 | grep -x "kind: ExternalSecret" >/dev/null && fail "an ExternalSecret rendered by default" || pass "control: off by default, no ExternalSecret"
"${RENDER[@]}" --set accessRequest.crm.hubspot.externalSecret.enabled=true >/dev/null 2>&1 && fail "externalSecret without storeRef.name and remoteKey was accepted" || pass "externalSecret.enabled without storeRef.name and remoteKey is refused"

step "8. nothing in this suite can reach the real HubSpot"
# Over ALL ReplicaSets of the controller (every revision the suite went through), the two HubSpot addresses are, where the copy is on,
# present, not empty, and the stand-in or a .invalid host; where it is off they are absent or the same. Over the specs and the log of every
# controller pod still there, the real hosts appear nowhere. (A pod that was replaced leaves its spec in its ReplicaSet and its log nowhere:
# the log check covers the pods that are still there; the spec check covers every revision.)
url_violations() { # url_violations <ReplicaSet list as json>: one line per violation
  jq -r --arg ok "^(http://stub\\.[a-z0-9-]+\\.svc:8080|https://[a-z0-9.-]*\\.invalid)$" '
    .items[] | select(any(.metadata.ownerReferences[]?; .name == "identity-lifecycle-controller")) | .metadata.name as $n
    | (.spec.template.spec.containers[0].env // []) as $env
    | ([$env[] | select(.name == "IDENTITY_LIFECYCLE_AR_CRM_ENABLED" and .value == "true")] | length > 0) as $on
    | ("IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL", "IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL") as $k
    | ([$env[] | select(.name == $k)] | first // null) as $e
    | if $e == null then (if $on then "\($n): \($k) is missing while the copy is on" else empty end)
      elif (($e.value // "") == "") then "\($n): \($k) is empty (an empty value means the real default)"
      elif (($e.value | test($ok)) | not) then "\($n): \($k) points to \($e.value)"
      else empty end,
      (tojson | select(test("hubapi\\.com|hsforms\\.com")) | "\($n): the spec names a real HubSpot host")' <<<"$1" | sort -u
}
RS_JSON=$(kubectl -n "$KS" get rs -o json)
VIOL=$(url_violations "$RS_JSON")
[ -z "$VIOL" ] && pass "every ReplicaSet of the controller points the copy at the stand-in or a .invalid host ($(jq '[.items[] | select(any(.metadata.ownerReferences[]?; .name == "identity-lifecycle-controller"))] | length' <<<"$RS_JSON") revisions)" || fail "a revision could reach the real HubSpot: $VIOL"
expect "$(jq '[.items[] | select(any(.metadata.ownerReferences[]?; .name == "identity-lifecycle-controller"))] | length >= 3' <<<"$RS_JSON")" true "control: the check looked at several revisions"
# Negative controls: fabricated ReplicaSets, one with the real default, one with an empty value, one with a missing one while the copy is on.
FAB='{"items":[
 {"metadata":{"name":"fab-real","ownerReferences":[{"name":"identity-lifecycle-controller"}]},"spec":{"template":{"spec":{"containers":[{"env":[
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_ENABLED","value":"true"},
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL","value":"https://forms.hsforms.com"},
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL","value":"https://api.hubapi.com"}]}]}}}},
 {"metadata":{"name":"fab-empty","ownerReferences":[{"name":"identity-lifecycle-controller"}]},"spec":{"template":{"spec":{"containers":[{"env":[
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_ENABLED","value":"true"},
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL","value":"https://hubspot-forms.invalid"},
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL","value":""}]}]}}}},
 {"metadata":{"name":"fab-missing","ownerReferences":[{"name":"identity-lifecycle-controller"}]},"spec":{"template":{"spec":{"containers":[{"env":[
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_ENABLED","value":"true"},
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL","value":"http://stub.krateo-system.svc:8080"}]}]}}}},
 {"metadata":{"name":"fab-fine","ownerReferences":[{"name":"identity-lifecycle-controller"}]},"spec":{"template":{"spec":{"containers":[{"env":[
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_ENABLED","value":"true"},
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL","value":"http://stub.krateo-system.svc:8080"},
   {"name":"IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL","value":"https://hubspot-api.invalid"}]}]}}}}]}'
FABV=$(url_violations "$FAB")
expect "$(grep -c '^fab-real' <<<"$FABV")/$(grep -c '^fab-empty' <<<"$FABV")/$(grep -c '^fab-missing' <<<"$FABV")/$(grep -c '^fab-fine' <<<"$FABV")" "3/1/1/0" "negative control: the check hits the real hosts, the empty and the missing value, and passes the fine one"
LOGHIT=0
for pod in $(kubectl -n "$KS" get pods -o name | grep identity-lifecycle-controller); do
  kubectl -n "$KS" logs "$pod" 2>/dev/null | grep -E 'hubapi\.com|hsforms\.com' >/dev/null && LOGHIT=$((LOGHIT+1))
done
expect "$LOGHIT" 0 "no log of a controller pod that is still there names a real HubSpot host"
printf 'a line naming api.hubapi.com\n' | grep -qE 'hubapi\.com|hsforms\.com' && pass "negative control: the log pattern hits a fabricated line" || fail "negative control: the log pattern misses a fabricated line"

keep end
echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED"; diagnose; exit 1; fi
