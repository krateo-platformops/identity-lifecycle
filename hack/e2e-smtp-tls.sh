#!/usr/bin/env bash
# The controller's mail sender over a verified private CA, end to end, on a disposable kind cluster, with no credentials.
#
#   usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> \
#          hack/e2e-smtp-tls.sh
#
# Mailpit is the SMTP server: STARTTLS REQUIRED, SMTP AUTH (PLAIN/LOGIN), with a certificate issued by a private CA
# generated here (never a system root). The controller is the image built from THIS tree, configured as an operator with
# an internal relay would: accessRequest.smtp.mode basic, the password from the mounted Secret, the CA from
# accessRequest.smtp.caBundle. Verification is never skipped anywhere.
#
# Proves (PASS/FAIL lines):
#   A. with the bundle, a confirmation email is DELIVERED over STARTTLS with basic auth (the sink requires both, so a
#      message in the inbox proves TLS verified against the private CA and the password read from the Secret);
#   B. without the bundle (same server, same password) the send is REFUSED at the TLS stage: nothing reaches the inbox,
#      the submission says the email failed at starttls;
#   C. with the bundle and a host name the certificate does not carry, the send is REFUSED too;
#   D. mode xoauth2, against a stand-in provider (hack/oauth-mail.py: a token endpoint over HTTPS and an SMTP server that takes
#      only a token it issued): the email is DELIVERED, so the token request and the sign-in are what such a provider expects;
#   E. xoauth2 with a scope the token endpoint refuses: no token, no sign-in, nothing delivered, and the submission says so;
#   F. the password, the client secret and the tokens appear in no log, status or event.
# Real providers' behaviour (their AUTH mechanisms, rate limits, token endpoints) is NOT proven here: only the protocol
# and the verification against a private CA.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
: "${IL_IMAGE:?the controller image loaded into the cluster (repository:tag)}"

KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}"  # Kyverno v1.19.2 (policies.kyverno.io/v1)
AUTHN_VERSION="${AUTHN_VERSION:-0.61.0}"                 # authn-crds: the mapping CRD the chart's ServiceAccount mapping needs
STUB_IMAGE="${STUB_IMAGE:-python:3.12-alpine}"
MAILPIT_IMAGE="${MAILPIT_IMAGE:-axllent/mailpit:v1.28.0@sha256:c076638db1e15662150be4fb62b8a6e96ef6ba5bde90c838a0239225854830f7}"
SMTP_HOST_OK=mailpit.mail.svc.cluster.local   # the name the certificate carries
OAUTH_HOST=oauth-mail.mail.svc.cluster.local  # the stand-in OAuth2 provider: token endpoint and SMTP server
SMTP_HOST_WRONG=mailpit.mail                  # resolves to the same server, but the certificate does not carry it

ROOT=$(cd "$(dirname "$0")/.." && pwd)
NS=krateo-access-requests
KS=krateo-system
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
trap 'rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
diagnose() {
  echo "--- diagnostics"
  for n in "$KS" "$NS" mail kyverno; do kubectl -n "$n" get pods -o wide 2>&1 | head -12; kubectl -n "$n" get events --sort-by=.lastTimestamp 2>&1 | tail -8; done
  kubectl -n "$KS" logs deploy/identity-lifecycle-controller --tail=60 2>&1 | tail -60
  kubectl -n mail logs deploy/mailpit --tail=30 2>&1 | tail -30
}

# =====================================================================================
step "1. Kyverno $KYVERNO_CHART_VERSION, authn-crds $AUTHN_VERSION, CRDs, the stand-in services"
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
    def do_GET(self):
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

# =====================================================================================
step "2. a private CA, a server certificate for $SMTP_HOST_OK, the SMTP password (generated here, never printed)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=e2e private CA" \
  -keyout "$W/ca.key" -out "$W/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$SMTP_HOST_OK" -keyout "$W/tls.key" -out "$W/tls.csr" 2>/dev/null
# One certificate for both servers: Mailpit and the stand-in OAuth2 provider.
printf 'subjectAltName=DNS:%s,DNS:%s\nextendedKeyUsage=serverAuth\n' "$SMTP_HOST_OK" "$OAUTH_HOST" > "$W/ext.cnf"
openssl x509 -req -in "$W/tls.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 1 -extfile "$W/ext.cnf" -out "$W/tls.crt" 2>/dev/null
[ -s "$W/tls.crt" ] && pass "the certificate is issued by the private CA" || { fail "openssl"; exit 1; }
SMTP_USER=e2e-mailer
MAILBOX=noreply@e2e.example.invalid
OAUTH_CLIENT=e2e-mail-client
OAUTH_SCOPE=https://mail.e2e.example.invalid/.default
openssl rand -hex 16 | tr -d '\n' > "$W/smtp-password"
printf '%s:%s\n' "$SMTP_USER" "$(cat "$W/smtp-password")" > "$W/smtp-auth"
kubectl create ns mail >/dev/null 2>&1
kubectl -n mail create secret generic mailpit-tls --from-file=tls.crt="$W/tls.crt" --from-file=tls.key="$W/tls.key" >/dev/null
kubectl -n mail create secret generic mailpit-auth --from-file=auth="$W/smtp-auth" >/dev/null
kubectl -n "$KS" create secret generic smtp-password --from-file=password="$W/smtp-password" >/dev/null
# The identity provider's client secret (a stand-in's): generated here, kept in the cluster, never printed.
openssl rand -hex 16 | tr -d '\n' | kubectl -n "$KS" create secret generic ilc-secret --from-file=secret=/dev/stdin >/dev/null
# The OAuth2 client's secret, for the controller and for the stand-in provider that checks it.
openssl rand -hex 16 | tr -d '\n' > "$W/client-secret"
for n in "$KS" mail; do kubectl -n "$n" create secret generic oauth-client --from-file=client-secret="$W/client-secret" >/dev/null; done
kubectl -n "$KS" create configmap smtp-ca --from-file=ca.crt="$W/ca.crt" >/dev/null

step "3. Mailpit: STARTTLS required, AUTH, the private CA's certificate"
kubectl -n mail apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: mailpit}
spec:
  selector: {matchLabels: {app: mailpit}}
  template:
    metadata: {labels: {app: mailpit}}
    spec:
      containers:
        - name: mailpit
          image: $MAILPIT_IMAGE
          args: [--smtp-tls-cert, /tls/tls.crt, --smtp-tls-key, /tls/tls.key, --smtp-require-starttls, --smtp-auth-file, /auth/auth]
          ports: [{containerPort: 1025, name: smtp}, {containerPort: 8025, name: http}]
          readinessProbe: {httpGet: {path: /readyz, port: 8025}, periodSeconds: 3}
          volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}, {name: auth, mountPath: /auth, readOnly: true}]
      volumes:
        - {name: tls, secret: {secretName: mailpit-tls}}
        - {name: auth, secret: {secretName: mailpit-auth}}
---
apiVersion: v1
kind: Service
metadata: {name: mailpit}
spec:
  selector: {app: mailpit}
  ports: [{name: smtp, port: 1025, targetPort: 1025}, {name: http, port: 8025, targetPort: 8025}]
EOF
kubectl -n mail rollout status deploy/mailpit --timeout=300s >/dev/null && pass "mailpit up" || { fail "mailpit"; diagnose; exit 1; }
kubectl -n mail create configmap oauth-mail-src --from-file=oauth-mail.py="$ROOT/hack/oauth-mail.py" >/dev/null
kubectl -n mail apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: oauth-mail}
spec:
  selector: {matchLabels: {app: oauth-mail}}
  template:
    metadata: {labels: {app: oauth-mail}}
    spec:
      containers:
        - name: oauth-mail
          image: $STUB_IMAGE
          command: [python3, -u, /src/oauth-mail.py]
          env:
            - {name: CLIENT_ID, value: "$OAUTH_CLIENT"}
            - {name: SCOPE, value: "$OAUTH_SCOPE"}
            - {name: USER, value: "$MAILBOX"}
          readinessProbe: {httpGet: {path: /counts, port: 8080}, periodSeconds: 3}
          volumeMounts: [{name: src, mountPath: /src}, {name: tls, mountPath: /tls, readOnly: true}, {name: secret, mountPath: /secret, readOnly: true}]
      volumes:
        - {name: src, configMap: {name: oauth-mail-src}}
        - {name: tls, secret: {secretName: mailpit-tls}}
        - {name: secret, secret: {secretName: oauth-client}}
---
apiVersion: v1
kind: Service
metadata: {name: oauth-mail}
spec:
  selector: {app: oauth-mail}
  ports: [{name: smtp, port: 1025}, {name: token, port: 8443}, {name: state, port: 8080}]
EOF
kubectl -n mail rollout status deploy/oauth-mail --timeout=180s >/dev/null && pass "stand-in OAuth2 mail provider up" \
  || { fail "oauth-mail"; kubectl -n mail logs deploy/oauth-mail --tail=30; diagnose; exit 1; }
oauth() { # oauth </messages|/counts|/tokens> <jq filter>
  kubectl -n "$KS" exec deploy/stub -- wget -qO- "http://$OAUTH_HOST:8080$1" 2>/dev/null | jq -r "$2" 2>/dev/null || echo err
}
# Mailpit's API is read from inside the cluster (the stand-in pod has wget).
inbox() { # inbox <address>: the number of messages to the address
  kubectl -n "$KS" exec deploy/stub -- wget -qO- "http://mailpit.mail.svc.cluster.local:8025/api/v1/search?query=to:%22$1%22&limit=50" 2>/dev/null | jq -r '.messages | length' 2>/dev/null || echo err
}

step "4. the controller: mode basic, the password from the Secret, the CA from accessRequest.smtp.caBundle"
REPO=${IL_IMAGE%:*}; TAG=${IL_IMAGE##*:}
smtp_basic() { # smtp_basic <smtp host>
  printf '    mode: basic\n    host: %s\n    username: %s\n    secretRef: {name: smtp-password, key: password}\n' "$1" "$SMTP_USER"
}
smtp_xoauth2() { # smtp_xoauth2 <scope>: the SMTP user is the mailbox, the default
  printf '    mode: xoauth2\n    host: %s\n    clientId: %s\n    token: {url: "https://%s:8443/token", scope: "%s"}\n    secretRef: {name: oauth-client, key: client-secret}\n' \
    "$OAUTH_HOST" "$OAUTH_CLIENT" "$OAUTH_HOST" "$1"
}
il_values() { # il_values <the lines of accessRequest.smtp that depend on the mode> <caBundle configMap, or empty>
cat > "$W/il-values.yaml" <<VALEOF
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
image:
  repository: $REPO
  tag: "$TAG"
  pullPolicy: Never
controller:
  pollInterval: 10s
accessRequest:
  enabled: true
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
  smtp:
$1
    port: 1025
    mailbox: $MAILBOX
    caBundle: {configMap: "$2", key: ca.crt}
VALEOF
}
quota_ready() { kubectl -n "$NS" get resourcequota identity-lifecycle-access-request-submissions -o json | jq -e '(.spec.hard|keys) - ((.status.used // {})|keys) | length == 0' >/dev/null; }
il_install() { # il_install <mode lines> <caBundle configMap> <what>
  il_values "$1" "$2"
  helm upgrade --install il "$W/identity-lifecycle" -n "$KS" -f "$W/il-values.yaml" --wait --timeout 5m > "$W/il.log" 2>&1 \
    && pass "identity-lifecycle installed: $3" || { fail "chart install ($3)"; cat "$W/il.log"; diagnose; exit 1; }
  kubectl -n "$KS" rollout status deploy/identity-lifecycle-controller --timeout=180s >/dev/null || { fail "controller rollout"; diagnose; exit 1; }
  # A just-installed CRD's ResourceQuota has no usage until the quota controller's resync (up to 5 minutes): until then every
  # create of that kind is refused with "status unknown for quota" (hack/e2e-acr-kog-absent.sh waits the same way).
  local q0; q0=$(date +%s)
  waitFor 180 quota_ready && pass "quota identity-lifecycle-access-request-submissions has its usage computed ($(( $(date +%s) - q0 ))s after the install)" \
    || { fail "the submissions quota never got usage"; diagnose; exit 1; }
}
mksub() { # mksub <email>: files a submission directly (the intake's create), with the name the controller derives
  local email=$1 name out i
  name="sub-$(printf '%s' "$email" | tr 'A-Z' 'a-z' | openssl dgst -sha256 -hex | sed 's/^.*= //' | cut -c1-32)"
  for i in $(seq 1 30); do
    out=$(kubectl -n "$NS" create -f - 2>&1 <<MKEOF
apiVersion: identity.krateo.io/v1alpha1
kind: AccessRequestSubmission
metadata: {name: $name, namespace: $NS}
spec: {firstName: "Ex", lastName: "Why", email: "$email", company: "C", country: "IT", useCase: "u", consentProcessing: true, source: "portal"}
MKEOF
) && { echo "$name"; return 0; }
    sleep 2
  done
  echo "$out" >&2; return 1
}
field() { kubectl -n "$NS" get accessrequestsubmission "$1" -o jsonpath="{.status.$2}" 2>/dev/null; }
# attempts NAME LABEL: a refusing server is tried once and the next attempt is stored (30 s away), not every few milliseconds
attempts() {
  sleep 10
  case "$(field "$1" emailAttempts)" in 1) pass "$2: one attempt in 15 seconds";; *) fail "$2: emailAttempts is '$(field "$1" emailAttempts)', want 1";; esac
  [ -n "$(field "$1" nextEmailAttemptAt)" ] && pass "$2: the next attempt is stored ($(field "$1" nextEmailAttemptAt))" || fail "$2: no nextEmailAttemptAt"
}
cond() { kubectl -n "$NS" get accessrequestsubmission "$1" -o jsonpath="{.status.conditions[?(@.type==\"ConfirmationEmail\")].$2}" 2>/dev/null; }

# =====================================================================================
step "A. with the bundle: delivered over STARTTLS with basic auth"
il_install "$(smtp_basic "$SMTP_HOST_OK")" smtp-ca "host $SMTP_HOST_OK, caBundle smtp-ca"
A=$(mksub a@e2e.example.invalid) || { fail "could not file a submission"; diagnose; exit 1; }
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequestsubmission $A -o jsonpath='{.status.conditions[?(@.type==\"ConfirmationEmail\")].status}')\" = True ]" \
  && pass "the confirmation email is recorded as sent" || { fail "no ConfirmationEmail=True: $(cond "$A" message)"; diagnose; }
expect "$(inbox a@e2e.example.invalid)" 1 "the message is in the inbox (STARTTLS was required and AUTH was needed: verified TLS and the right password)"

# =====================================================================================
step "B. without the bundle (same server, same password): refused at the TLS stage"
il_install "$(smtp_basic "$SMTP_HOST_OK")" "" "host $SMTP_HOST_OK, no caBundle"
B=$(mksub b@e2e.example.invalid) || { fail "could not file a submission"; diagnose; exit 1; }
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequestsubmission $B -o jsonpath='{.status.conditions[?(@.type==\"ConfirmationEmail\")].status}')\" = False ]" \
  && pass "the email is recorded as failed" || fail "no ConfirmationEmail=False"
case "$(cond "$B" message)" in *starttls*) pass "it failed at the starttls stage";; *) fail "the failure is not at starttls: $(cond "$B" message)";; esac
sleep 5
expect "$(inbox b@e2e.example.invalid)" 0 "nothing reached the inbox"
attempts "$B" "B"

# =====================================================================================
step "C. with the bundle and a host name the certificate does not carry: refused"
il_install "$(smtp_basic "$SMTP_HOST_WRONG")" smtp-ca "host $SMTP_HOST_WRONG, caBundle smtp-ca"
C=$(mksub c@e2e.example.invalid) || { fail "could not file a submission"; diagnose; exit 1; }
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequestsubmission $C -o jsonpath='{.status.conditions[?(@.type==\"ConfirmationEmail\")].status}')\" = False ]" \
  && pass "the email is recorded as failed" || fail "no ConfirmationEmail=False"
case "$(cond "$C" message)" in *starttls*) pass "it failed at the starttls stage";; *) fail "the failure is not at starttls: $(cond "$C" message)";; esac
sleep 5
expect "$(inbox c@e2e.example.invalid)" 0 "nothing reached the inbox"
attempts "$C" "C"

# =====================================================================================
step "D. mode xoauth2: a token from the token endpoint, and delivered with it"
expect "$(oauth /counts '"\(.tokensIssued) \(.tokensRefused) \(.signInsRefused)"')" "0 0 0" "the stand-in provider was not asked before"
il_install "$(smtp_xoauth2 "$OAUTH_SCOPE")" smtp-ca "xoauth2 against $OAUTH_HOST"
D=$(mksub d@e2e.example.invalid) || { fail "could not file a submission"; diagnose; exit 1; }
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequestsubmission $D -o jsonpath='{.status.conditions[?(@.type==\"ConfirmationEmail\")].status}')\" = True ]" \
  && pass "the confirmation email is recorded as sent" || { fail "no ConfirmationEmail=True: $(cond "$D" message)"; kubectl -n mail logs deploy/oauth-mail --tail=20; diagnose; }
expect "$(oauth /messages '[.[]|select(.to==["d@e2e.example.invalid"])]|length')" 1 "the message arrived at the provider that takes only its own token"
expect "$(oauth /messages '.[0]|"\(.from) \(.user)"')" "$MAILBOX $MAILBOX" "sent from the mailbox, signed in as the mailbox"
expect "$(oauth /counts '"\(.tokensIssued > 0) \(.tokensRefused) \(.signInsRefused)"')" "true 0 0" "a token was issued, nothing was refused"

# =====================================================================================
step "E. mode xoauth2 with a scope the token endpoint refuses: no token, nothing delivered"
issued=$(oauth /counts .tokensIssued)
il_install "$(smtp_xoauth2 "$OAUTH_SCOPE.wrong")" smtp-ca "xoauth2, wrong scope"
E=$(mksub e@e2e.example.invalid) || { fail "could not file a submission"; diagnose; exit 1; }
waitFor 60 sh -c "[ \"\$(kubectl -n $NS get accessrequestsubmission $E -o jsonpath='{.status.conditions[?(@.type==\"ConfirmationEmail\")].status}')\" = False ]" \
  && pass "the email is recorded as failed" || fail "no ConfirmationEmail=False"
case "$(cond "$E" message)" in *token*) pass "it failed at the token stage";; *) fail "the failure is not at the token: $(cond "$E" message)";; esac
expect "$(oauth /messages '[.[]|select(.to==["e@e2e.example.invalid"])]|length')" 0 "nothing arrived"
expect "$(oauth /counts '"\(.tokensIssued) \(.tokensRefused > 0) \(.signInsRefused)"')" "$issued true 0" "the token was refused, and no sign-in was tried without one"
attempts "$E" "E"

# =====================================================================================
step "F. the password, the client secret and the tokens appear in no log, status or event"
where=$( { kubectl -n "$KS" logs deploy/identity-lifecycle-controller --tail=-1; kubectl -n "$NS" get accessrequestsubmissions -o yaml; kubectl get events -A -o yaml; } 2>/dev/null )
expect "$(grep -c 'e@e2e.example.invalid' <<< "$where" | awk '{print ($1 > 0)}')" 1 "there is something to look through"
expect "$(grep -cF -- "$(cat "$W/smtp-password")" <<< "$where")" 0 "the SMTP password is in no controller log, submission or event"
expect "$(grep -cF -- "$(cat "$W/client-secret")" <<< "$where")" 0 "the client secret is in no controller log, submission or event"
oauth /tokens '.[]' > "$W/tokens"
[ -s "$W/tokens" ] && ! grep -q '^err$' "$W/tokens" && pass "$(wc -l < "$W/tokens" | tr -d ' ') issued token(s) to look for" || fail "the issued tokens could not be read"
expect "$(grep -cF -f "$W/tokens" <<< "$where")" 0 "no issued token is in a controller log, submission or event"

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; else echo "$FAILS FAILED"; diagnose; exit 1; fi
