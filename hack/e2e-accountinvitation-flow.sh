#!/usr/bin/env bash
# AccountInvitation, end to end, on a disposable kind cluster: real Keycloak, real authn, a mail sink, Kyverno,
# keycloak-config-kog (the writer of group memberships), the charts of this tree and an image built from this tree.
#
#   usage: ARM=<arm> KUBECONFIG=<disposable cluster> EXPECT_CONTEXT=<its context> IMAGE=<controller image> \
#          REALM_RENDERED=<file> AUTHN_CHARTS=<dir> AUTHN_VERSION=<x.y.z> AUTHN_IMAGE_DIGEST=sha256:<digest> \
#          hack/e2e-accountinvitation-flow.sh
#   The inputs are the ones of hack/e2e-accessrequest.sh (see its header); the realm chart's renders are made by the caller, and the
#   workflow .github/workflows/e2e-accountinvitation-flow.yaml shows how (and holds the versions it runs with: its env block).
#   RENDER_ONLY=1 hack/e2e-accountinvitation-flow.sh   (no cluster: renders and parses everything the arms would feed to kubectl and helm)
#   Nothing here is specific to one installation: versions, namespaces and group names are variables or are read from the realm chart.
#
# Arms (ARM=...):
#   core          a CONTROL part that does not need the controller (a person made directly in Keycloak, sent the same execute-actions mail, sets a
#                 password from the mail and signs in through authn; then the account is disabled and the same sign-in helper must say "disabled",
#                 and "network" when Keycloak cannot be reached: if it fails, the harness is at fault, not the controller), then the journey
#                 (invite, mail, set the password from the mail, sign in, SignedIn), authn's list of groups, withdrawal before, after and during the
#                 first sign-in, an old mail link, the account id in every GroupMembership. It runs on a hardened realm (password policy,
#                 brute-force and session limits, the realm's own browser flow with levels, the reset flow), read back from Keycloak and compared
#                 with the render, every rendered kind accounted for.
#   failures      the same set-up, then the ways the journey goes wrong or is cut short: name taken, groups that are missing, not allowed or
#                 protected, a mail server that refuses and recovers, calls to Keycloak dropped or delayed by a recording proxy, an invitation
#                 without the inviting person's stamp, send again, restarts at every step, renamed accounts, group rules that change before the
#                 first sign-in, an invitation deleted or replaced while its account is being made, a name that went to another account, a
#                 person who comes back, a membership of an earlier account, a namespace deleted with an invitation in it.
#   browser       a real browser signs in (the set-up pages, the step-up levels, the realm's flow); browser-totp also asks for the code app in the mail.
#   reservation   the name is reserved at authn (authn >= 0.82.0) and released on withdrawal.
#   names         a UserLifecycle (not an invitation) and people whose username on the platform differs from the one at the identity provider: whose account
#                 is disabled, whose grants go, and what is said when the owner of a name cannot be told.
#   failures-gap  only the rows about an invitation deleted, or replaced under the same name, between the last check and the creation of
#                 the account (prints PARTIAL; for a quick look, never a substitute).
#   failures-14b  only the rows about group rules that change before the first sign-in (prints PARTIAL; for a quick look, never a substitute).
#   upgrade-off   an earlier release of identity-lifecycle (UPGRADE_FROM) RUNS (its published image and CRDs) with access requests in it; this tree's CRDs, chart and
#                 image go over it with the feature off (nothing changes; invitations that are open are listed with the README's command), then the
#                 feature on, off again with an invitation waiting, and an invitation deleted while off finishes when it is switched on again.
# Every arm ends with a search of everything it produced (output, logs, events, conditions, audit lines, metrics) for mail links, tokens, passwords,
# secrets, ids and addresses, with planted positive controls.
#
# Not tested here: a restarted or replaced Keycloak (its calls are dropped or delayed instead); a second replica of the controller; a real mail
# provider (the sink inside the cluster refuses and recovers on request); a browser other than Chromium; Keycloak or authn versions other than the
# ones named in the workflow's env block; an upgrade from a release other than UPGRADE_FROM; the behaviour of access requests, which
# hack/e2e-accessrequest.sh covers (here they appear only in the upgrade arm). The list is printed at the end of every run.
#
# Test people live under example.com; the mail sink is inside the cluster. Every secret is generated per run, kept
# in shell variables or in the cluster, and never printed.
set -uo pipefail
ARM="${ARM:-core}"
# arm_normalize: ARM=browser-totp is the browser arm with the code app asked for in the invitation mail (BROWSER_TOTP=1). ARM_LABEL names what ran, and
# is the last word of the summary line, so the two browser runs cannot be confused.
arm_normalize() {
  if [ "$ARM" = browser-totp ]; then ARM=browser; BROWSER_TOTP=1; fi
  ARM_LABEL=$ARM; case "$ARM" in failures-14b|failures-gap) ARM_LABEL=$ARM-PARTIAL;; esac
  if [ "$ARM" = browser ] && [ -n "${BROWSER_TOTP:-}" ]; then ARM_LABEL=browser-totp; fi
}
arm_normalize
# EMAIL_LANDING=1: the invitation mail names the chart's landing client (accessRequest.email.clientId) and its first redirect address (accessRequest.email.redirectUri),
# both read from the realm chart's render. The core arm checks the link, the page after the last action and the refusal of the sign-in callback as the address;
# the browser arms (also the one with the code app) follow the same values and read where the page after the last action leads.
case "$ARM" in core|browser) EMAIL_LANDING=1;; esac
# log_verdict <log> <arm> <floor>: the verdict on a finished run's output, for the workflow (LOG_CHECK=<log> CHECK_ARM=<arm> CHECK_FLOOR=<n>). The last line must be the
# summary of THIS arm with no failure, no skipped step and no partial run; the arms that run on the hardened realm must say so (the realm is what they are for);
# the number of checks must reach the floor. Prints why it says no.
log_verdict() {
  local log=$1 arm=$2 floor=$3 want last n all
  [ -r "$log" ] || { echo "no log to judge: $log"; return 1; }
  case "$arm" in core|browser|browser-totp) want="$arm+hardened-realm+realmflow";; *) want=$arm;; esac
  last=$(tail -n 1 "$log")
  case "$last" in
    "SUMMARY FAILS=0 PASSES="*" SKIPPED=0 COMMIT="*" ARM=$want") ;;
    *) echo "the last line is not the summary of a clean $arm run on its realm (wanted ARM=$want, FAILS=0, SKIPPED=0): $last"; return 1;;
  esac
  n=${last#*PASSES=}; n=${n%% *}
  case "$n" in ''|*[!0-9]*) echo "no number of checks in: $last"; return 1;; esac
  all=$(sed -n 's/^ALL PASS (\([0-9][0-9]*\) checks)\(.*\)$/\1\2/p' "$log" | tail -n 1)
  [ "$all" = "$n" ] || { echo "the ALL PASS line ('${all:-none}') does not match the summary ($n checks)"; return 1; }
  if grep -q '^SKIPPED' "$log"; then echo "a step was skipped"; return 1; fi
  [ "$n" -ge "$floor" ] || { echo "$n checks passed, the floor of $arm is $floor"; return 1; }
  echo "$arm: $n checks passed (floor $floor)"
}
if [ -n "${LOG_CHECK:-}" ]; then log_verdict "$LOG_CHECK" "${CHECK_ARM:?}" "${CHECK_FLOOR:?}"; exit $?; fi
if [ -z "${RENDER_ONLY:-}" ]; then
  : "${KUBECONFIG:?point KUBECONFIG at a disposable cluster}"
  : "${EXPECT_CONTEXT:?the context this run may write to}"
  ctx=$(kubectl config current-context 2>/dev/null || true)
  [ "$ctx" = "$EXPECT_CONTEXT" ] || { echo "refusing: current context '$ctx' is not '$EXPECT_CONTEXT'"; exit 2; }
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=audit-lines.sh
. "$ROOT/hack/audit-lines.sh"
# The Keycloak image: the official Keycloak plus Krateo's login and e-mail theme, the one the published keycloak chart
# (krateo-blueprints/charts/keycloak 0.14.0, values keycloak.image) pins by digest. The realm chart's render is asked for emailTheme=$EMAIL_THEME.
KC_IMAGE="${KC_IMAGE:-ghcr.io/krateo-blueprints/krateo-keycloak:26.8.3-0.2.0@sha256:190a5fe9f72e87bc4473b721996df1684cc730717bb9c862b6e00cb7025924a6}"
EMAIL_THEME="${EMAIL_THEME:-krateo}"
MAILPIT_IMAGE="${MAILPIT_IMAGE:-axllent/mailpit:v1.28.0@sha256:c076638db1e15662150be4fb62b8a6e96ef6ba5bde90c838a0239225854830f7}"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
PROXY_IMAGE="${PROXY_IMAGE:-python:3.13.1-slim@sha256:031ebf3cde9f3719d2db385233bcb18df5162038e9cda20e64e08f49f4b47a2f}" # index digest: amd64 and arm64 among others
BROWSER_IMAGE="${BROWSER_IMAGE:-mcr.microsoft.com/playwright:v1.49.1-noble@sha256:70e367e0cbf60340a5b5fd562f6247a34eb3196efab9f88a3dd56482d9fe09d2}" # index digest: amd64 and arm64
PLAYWRIGHT_VERSION="${PLAYWRIGHT_VERSION:-1.49.1}"
KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}" # Kyverno v1.19.2 (policies.kyverno.io/v1)
KOG_VERSION="${KOG_VERSION:-0.32.0}" OASGEN_VERSION="${OASGEN_VERSION:-1.18.0}" SNOWPLOW_VERSION="${SNOWPLOW_VERSION:-1.12.96}"   # the same as env: of the workflow (the render check compares them)
REALM_CHART_VERSION="${REALM_CHART_VERSION:-0.26.0}" # only printed: the realm chart is rendered by the caller
UPGRADE_FROM="${UPGRADE_FROM:-0.20.0}"               # the last published release without AccountInvitation: the upgrade arm starts from it (pinned)
vge() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]; }   # vge A B: version A >= B
from_ge() { vge "$UPGRADE_FROM" "$1"; }                                          # the start version is at least $1
if from_ge 0.22.0; then KNOWN_LINES=5; else KNOWN_LINES=7; fi   # lines of the known difference left against the start version (the GroupMembership controller's two are in it from 0.22.0)
AUTHN_VERSION="${AUTHN_VERSION:-0.81.0}"   # the reservation arm needs >= 0.82.0 (the workflow gives it AUTHN_VERSION_RESERVATION)
NS="${NS:-krateo-access-requests}"            # accessRequest.namespace, where invitations live
ALLOWED="${ALLOWED_GROUP:-/tenants}"          # a group of the realm chart; accountInvitation.allowedGroups
SUB="$ALLOWED/e2e-sub" PROT="$ALLOWED/e2e-protected" OUTSIDE=/e2e-outside GHOST="$ALLOWED/e2e-ghost" OTHER=/e2e-other
CANARY_WAIT="${CANARY_WAIT:-90}"              # seconds the controller gets to write any status on the first invitation
W="$(mktemp -d)"; ART="$W/artifacts"; CTRLART="$W/control-artifacts"; mkdir -p "$ART" "$CTRLART"; chmod 700 "$W"
SECRETS="$W/secrets"; CSECRETS="$W/control-secrets"; ( umask 077; : > "$SECRETS"; : > "$CSECRETS" )
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
OUT="$W/out.log"; exec > >(tee -a "$OUT") 2>&1
PFS=(); FAILS=0; PASSES=0; SKIPS=0; DONE=0
RUNKEY="$(openssl rand -hex 16)"; ADMINPW="$(openssl rand -hex 16)"; CS="$(openssl rand -hex 16)"; KOGSEC="$(openssl rand -hex 16)"
# Every address an invitation is made for goes into a file as it is used, so the leak search looks for what was really used.
ADDRLOG="$W/addresses-used"; : > "$ADDRLOG"
note_addr() { printf '%s\n' "$1" >> "$ADDRLOG"; return 0; }
note_secret() { [ "${#1}" -ge 8 ] && printf '%s\n' "$1" >> "$SECRETS"; return 0; }
note_secret "$RUNKEY"; note_secret "$ADMINPW"; note_secret "$CS"; note_secret "$KOGSEC"

pass() { echo "PASS  $*"; PASSES=$((PASSES+1)); }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
skip() { echo "SKIPPED  $*"; SKIPS=$((SKIPS+1)); }
step() { echo; echo "== $(date -u +%H:%M:%SZ) $* =="; [ -z "${LIVE_SNAP:-}" ] || snap_live; }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
finish() {
  local rc=$?
  for p in "${PFS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  echo; echo "skipped steps: $SKIPS"; SUMMARY_COMMIT="${TESTED_COMMIT:-$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)}"
  if [ "$DONE" = 1 ] && [ "$FAILS" -eq 0 ] && [ "$PASSES" -gt 0 ] && [ "$rc" -eq 0 ]; then echo "ALL PASS ($PASSES checks)$(case "$ARM" in failures-14b|failures-gap) echo "; PARTIAL: only the rows of $ARM, this is not the failures arm";; esac)"; rc=0
  else [ "$FAILS" -gt 0 ] || FAILS=1; echo "$FAILS FAILED ($PASSES checks passed; the run ended early: $([ "$DONE" = 1 ] && echo no || echo yes))"; rc=1; fi
  echo "SUMMARY FAILS=$FAILS PASSES=$PASSES SKIPPED=$SKIPS COMMIT=$SUMMARY_COMMIT ARM=$ARM_LABEL"
  sleep 1; rm -rf "$W"; exit $rc
}
trap finish EXIT
die() { fail "$*"; diagnose; exit 1; }
# net CMD...: up to 4 tries, 20 s apart, for DOWNLOADS in the set-up only (a registry answers with an error now and then). Never around a check.
net() { local i; for i in 1 2 3 4; do "$@" && return 0; echo "download try $i failed: $1 $2 $3" >&2; sleep 20; done; return 1; }

# await <seconds> <label> <want> <command...>: polls until the command prints <want>. A command that fails prints ERR,
# which is never wanted: a failed read is a retry and then a FAIL, never a pass.
# A command that is broken must not look like "not yet": a failed wait shows the last error output of its command.
last_error() { local e; e=$(tail -n 3 "$W/last-stderr" 2>/dev/null); [ -z "$e" ] || echo "; the last error output: $(redact <<<"$e" | tr '\n' ' ' | head -c 300)"; }
await() { local t=$1 l=$2 w=$3 got="" i; shift 3
  for ((i = 0; i < t; i += 2)); do got=$("$@" 2>"$W/last-stderr" | head -c 300); [ "$got" = "$w" ] && { pass "$l"; return 0; }; sleep 2; done
  fail "$l (last saw '$got', want '$w', after ${t}s)$(last_error)"; return 1; }
# holds <seconds> <label> <want> <command...>: the command prints <want> on every read for the whole time.
holds() { local t=$1 l=$2 w=$3 got i; shift 3
  for ((i = 0; i < t; i += 2)); do got=$("$@" 2>"$W/last-stderr" | head -c 300)
    [ "$got" = "$w" ] || { fail "$l (saw '$got' after ${i}s, want '$w' throughout)$(last_error)"; return 1; }; sleep 2; done
  pass "$l"; }
redact() { python3 -I -c '
import re, sys
secrets = [s for s in open(sys.argv[1]).read().split("\n") if len(s) >= 8]
t = sys.stdin.read()
for s in sorted(set(secrets), key=len, reverse=True): t = t.replace(s, "<secret>")
t = re.sub(r"eyJ[A-Za-z0-9_.-]+", "<jwt>", t); t = re.sub(r"Bearer [A-Za-z0-9._~+/=-]+", "Bearer <token>", t)
t = re.sub(r"key=[A-Za-z0-9._-]+", "key=<token>", t); t = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", "<address>", t)
sys.stdout.write(t)' "$SECRETS"; }
diagnose() {
  echo "--- diagnostics (secrets and addresses redacted)"
  for n in krateo-system "$NS" kyverno idp mail; do
    { kubectl -n "$n" get pods -o wide 2>&1 | head -14; kubectl -n "$n" get events --sort-by=.lastTimestamp 2>&1 | tail -8; } | redact
  done
  kubectl -n "$NS" get accountinvitations -o wide 2>&1 | redact
  kubectl -n "$NS" get accountinvitations -o json 2>/dev/null | jq -c '.items[]? | {name: .metadata.name, finalizers: .metadata.finalizers, status}' 2>&1 | head -12 | redact
  kubectl -n krateo-system logs -l app.kubernetes.io/name=identity-lifecycle --all-containers --tail=40 2>&1 | tail -40 | redact
}

pf() { # pf <ns> <target> <local> <remote>: a supervised port-forward (it dies with its pod)
  ( trap 'kill "$c" 2>/dev/null; exit 0' TERM
    while :; do kubectl -n "$1" port-forward "$2" "$3:$4" >/dev/null 2>&1 & c=$!; wait "$c"; sleep 1; done ) & PFS+=($!)
}
KCH=keycloak.idp.svc.cluster.local:8080; KC=http://$KCH; MP=http://localhost:18025; AUTHNP=http://localhost:18192
# Every call to Keycloak uses the name the cluster uses, so the links in its mails and the token issuer are the real ones.
kcb() { curl -sS --connect-to "$KCH:127.0.0.1:${KC_LOCAL_PORT:-18180}" "$@"; }
A() { # the admin API; a fresh token per call (they live 60 s); the token and the password reach curl on stdin
  local tok
  tok=$(printf %s "$ADMINPW" | kcb -f "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password \
    -d client_id=admin-cli -d username=admin --data-urlencode "password@-" | jq -r '.access_token // empty') && [ -n "$tok" ] || return 1
  note_secret "$tok"
  printf 'Authorization: Bearer %s\n' "$tok" | kcb "${A_FAIL:--f}" -H @- -H 'Content-Type: application/json' "$@"
}

# ---------------------------------------------------------------------------------------------------------------------
# The mail sink. Every reader prints ERR (never 0, never empty) when the sink cannot be read.
mails() { local o; o=$(curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200") && jq -r '.messages_count' <<<"$o" || echo ERR; }
mail_times() { curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=200" | jq -r '.messages[] | .Created | sub("\\.[0-9]+"; "") | sub("\\+00:00$"; "Z") | fromdateiso8601' | sort -n; }
mail_link() { # the action link of the newest mail to <address>; kept as a secret, never printed
  local id l
  id=$(curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=1" | jq -r '.messages[0].ID // empty') && [ -n "$id" ] || return 1
  l=$(curl -sf "$MP/api/v1/message/$id" | jq -r '.HTML // .Text' | grep -oE "http://$KCH/realms/[^/]+/login-actions/action-token\?[^\"<> ]+" | head -1 | sed 's/&amp;/\&/g')
  [ -n "$l" ] || return 1
  note_secret "$l"; note_secret "$(sed -nE 's/.*[?&]key=([^&]*).*/\1/p' <<<"$l")"; printf '%s' "$l"
}
smtp_port() { # smtp_port <port>: the realm's mail server points at that port; 1025 is the sink, 1 refuses at once
  A "$KC/admin/realms/$REALM" | jq --arg p "$1" '.smtpServer.port = $p' > "$W/realm-put.json" || return 1
  A -X PUT "$KC/admin/realms/$REALM" -d @"$W/realm-put.json" -o /dev/null || return 1
  [ "$(A "$KC/admin/realms/$REALM" | jq -r '.smtpServer.port')" = "$1" ]
}
# ---------------------------------------------------------------------------------------------------------------------
# The identity provider's accounts.
kcuid() { local o; o=$(A "$KC/admin/realms/$REALM/users?username=$1&exact=true") || { echo ERR; return 1; }; jq -r 'if type == "array" then (.[0].id // "") else "ERR" end' <<<"$o"; }
kcusers() { local o; o=$(A "$KC/admin/realms/$REALM/users?username=$1&exact=true") || { echo ERR; return 1; }; jq -r 'if type == "array" then length else "ERR" end' <<<"$o"; }
kcget() { A "$KC/admin/realms/$REALM/users/$1" | jq -r "$2" || echo ERR; }                     # kcget <id> <jq>
kcgroups() { A "$KC/admin/realms/$REALM/users/$1/groups" | jq -r '[.[].path] | sort | join(",")' || echo ERR; }
kcsessions() { A "$KC/admin/realms/$REALM/users/$1/sessions" | jq -r 'length' || echo ERR; }
kcenable() { # kcenable <id> <true|false>
  A "$KC/admin/realms/$REALM/users/$1" | jq --argjson e "$2" '.enabled = $e' > "$W/user-put.json" || return 1
  A -X PUT "$KC/admin/realms/$REALM/users/$1" -d @"$W/user-put.json" -o /dev/null; }
kcgroupid() { A "$KC/admin/realms/$REALM/groups?search=${1##*/}&exact=true" | jq -r --arg p "$1" '[.. | objects | select(.path? == $p)][0].id // empty'; }
pw_for() { local p; p="$(printf %s "$RUNKEY-$1" | openssl dgst -sha256 -r | cut -c1-20)Aa1!"; note_secret "$p"; printf %s "$p"; }


# What the script feeds to kubectl and helm is made by these functions, so that RENDER_ONLY=1 can check every one of them without a cluster.
gen_invitation() { cat <<EOF
{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "AccountInvitation", "metadata": {"name": "$1", "namespace": "$NS"},
 "spec": {"username": "$1", "email": "$2", "firstName": "E2E", "lastName": "$1"${3:+, "groups": $3}}}
EOF
}
gen_mail() { cat <<EOF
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
          ports: [{containerPort: 1025}, {containerPort: 8025}]
          readinessProbe: {httpGet: {path: /readyz, port: 8025}, periodSeconds: 3}
---
apiVersion: v1
kind: Service
metadata: {name: mailpit}
spec: {selector: {app: mailpit}, ports: [{name: smtp, port: 1025}, {name: http, port: 8025}]}
EOF
}
gen_obs() { cat <<EOF
apiVersion: v1
kind: ConfigMap
metadata: {name: otel-config}
data:
  config.yaml: |
    receivers: {otlp: {protocols: {http: {endpoint: "0.0.0.0:4318"}}}}
    exporters: {file/logs: {path: /data/logs.json, flush_interval: 1s}}
    service: {pipelines: {logs: {receivers: [otlp], exporters: [file/logs]}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: otel}
spec:
  selector: {matchLabels: {app: otel}}
  template:
    metadata: {labels: {app: otel}}
    spec:
      volumes: [{name: data, emptyDir: {}}, {name: config, configMap: {name: otel-config}}]
      containers:
        - {name: collector, image: $OTEL_IMAGE, args: ["--config=/etc/otel/config.yaml"], ports: [{containerPort: 4318}],
           volumeMounts: [{name: data, mountPath: /data}, {name: config, mountPath: /etc/otel}]}
        - {name: reader, image: $READER_IMAGE, command: [sleep, "86400"], volumeMounts: [{name: data, mountPath: /data}]}
---
apiVersion: v1
kind: Service
metadata: {name: otel}
spec: {selector: {app: otel}, ports: [{port: 4318}]}
EOF
}
gen_idp_a() { cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak}
spec:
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
          resources: {requests: {cpu: 500m, memory: 768Mi}}
---
apiVersion: v1
kind: Service
metadata: {name: keycloak}
spec: {selector: {app: keycloak}, ports: [{port: 8080}]}
EOF
}
gen_idp_b() { cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: kcproxy}
spec:
  selector: {matchLabels: {app: kcproxy}}
  template:
    metadata: {labels: {app: kcproxy}}
    spec:
      volumes: [{name: app, configMap: {name: kcproxy}}]
      containers:
        - name: proxy
          image: $PROXY_IMAGE
          command: [python, -u, /app/proxy.py, "8080=kc=http://keycloak.idp.svc.cluster.local:8080", "8090=authn=http://authn-internal.krateo-system.svc.cluster.local:8090"]
          ports: [{containerPort: 8080}, {containerPort: 8090}, {containerPort: 9000}]
          volumeMounts: [{name: app, mountPath: /app}]
          readinessProbe: {tcpSocket: {port: 9000}, periodSeconds: 2}
---
apiVersion: v1
kind: Service
metadata: {name: kcproxy}
spec: {selector: {app: kcproxy}, ports: [{name: kc, port: 8080}, {name: authn, port: 8090}, {name: control, port: 9000}]}
EOF
}
# authn_people: from 0.100.0 authn writes a Person object for each name it knows, once it is told where.
authn_people() { ver_ge "$AUTHN_VERSION" 0.100.0; }
gen_authn_values() { if authn_people; then printf 'people:\n  namespace: people\n'; fi; cat <<EOF
internal:
  networkPolicy:
    from:
      - podSelector:
          matchLabels: {app.kubernetes.io/name: identity-lifecycle, app.kubernetes.io/instance: il}
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: idp}}
        podSelector: {matchLabels: {app: kcproxy}}
EOF
}
gen_oasgen_values() { cat <<EOF
rdc:
  env: {URL_SNOWPLOW: "http://snowplow.krateo-system.svc.cluster.local:8081", URL_AUTHN: "http://authn.krateo-system.svc.cluster.local:8082"}
  volumes: [{name: authn-token, projected: {sources: [{serviceAccountToken: {audience: authn, expirationSeconds: 3600, path: token}}]}}]
  volumeMounts: [{name: authn-token, mountPath: /var/run/secrets/krateo.io/serviceaccount, readOnly: true}]
EOF
}
gen_kog_config() { cat <<EOF
apiVersion: keycloak.ogen.krateo.io/v1alpha1
kind: KeycloakUserGroupMembershipConfiguration
metadata: {name: keycloak-admin, namespace: krateo-system}
spec: {authentication: {bearer: {tokenRef: {name: keycloak-admin-token, namespace: krateo-system, key: token}}}}
EOF
}
gen_il_values() {
  local RSV="" ACT="" IDPS="" IMG_REPO="${IMAGE%%:*}" IMG_TAG="${IMAGE#*:}" AIB
  [ -z "${START_RELEASED:-}" ] || { IMG_REPO=$REL_REPO; IMG_TAG=$REL_TAG; }   # the release the upgrade arm starts from runs its own image
  AIB=$(printf 'accountInvitation:\n  enabled: true\n  allowedGroups: ["%s"]\n  protectedGroups: ["%s"]' "$ALLOWED" "$PROT")
  [ "${AI_ON:-1}" = 1 ] || AIB='accountInvitation: {enabled: false}'
  [ -z "${RESERVE:-}" ] || RSV=", usernameReserve: {enabled: true}"
  [ -z "${UL_SECRET:-}" ] || IDPS="identityProvider: {secretRefs: [{namespace: krateo-system, name: \"$ILC_SECRET_NAME\"}]}"   # a UserLifecycle names its client Secret; the chart grants `get` on declared ones only
  local EMB=""
  [ -z "${EMAIL_LANDING:-}" ] || [ -z "${EMAIL_CID:-}" ] || EMB=$(printf '    clientId: "%s"\n    redirectUri: "%s"' "$EMAIL_CID" "$EMAIL_RURI")
  [ -z "${BROWSER_TOTP:-}" ] || EMB=$(printf '%s%s' "${EMB:+$EMB$'\n'}" $'    actions:\n      - VERIFY_EMAIL\n      - UPDATE_PASSWORD\n      - CONFIGURE_TOTP')
  [ -z "$EMB" ] || ACT=$(printf '  email:\n%s' "$EMB")
  cat <<EOF
groupMemberships: {kog: {configurationRef: {name: keycloak-admin, namespace: krateo-system}}}
image: {repository: "$IMG_REPO", tag: "$IMG_TAG", pullPolicy: IfNotPresent}
controller: {pollInterval: 15s}
${IDPS}
extraEnv:
  - {name: OTEL_ENABLED, value: "true"}
  - {name: OTEL_EXPORTER_OTLP_ENDPOINT, value: "http://otel.obs.svc.cluster.local:4318"}
accessRequest:
  enabled: true
  namespace: $NS
  keycloak:
    url: http://kcproxy.idp.svc.cluster.local:8080
    realm: $REALM
    issuer: http://$KCH/realms/$REALM
    clientId: identity-lifecycle
    clientSecretRef:
      name: "$ILC_SECRET_NAME"
      key: "$ILC_SECRET_KEY"
  authn: {url: "http://kcproxy.idp.svc.cluster.local:8090", namespace: krateo-system${RSV}}
  confirmation: {linkBaseUrl: "https://portal.example.com/confirm"}
  smtp: {mode: plain, host: mailpit.mail.svc.cluster.local, port: 1025, mailbox: noreply@example.com}
${ACT}
${AIB}
EOF
}
gen_mapping_a() { cat <<EOF
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: e2e-admin}
rules: [{apiGroups: [identity.krateo.io], resources: [accountinvitations], verbs: [get, list, watch, patch, update, delete]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: e2e-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: e2e-admin}
subjects: [{kind: User, apiGroup: rbac.authorization.k8s.io, name: e2e-admin}]
EOF
}
gen_mapping_b() { cat <<EOF
apiVersion: oidc.authn.krateo.io/v1alpha1
kind: OIDCConfig
metadata: {name: keycloak, namespace: krateo-system}
spec:
  discoveryURL: http://$KCH/realms/$REALM/.well-known/openid-configuration
  issuer: http://$KCH/realms/$REALM
  redirectURI: "$REDIR"
  clientID: $(jq -r .clientId "$W/portal.json")
  allowedGroups: $(AG=""; [ "${REALM_HARDENED:-0}" != 1 ] || AG=$(chart_docs OIDCConfig 2>/dev/null | jq -c '.allowedGroups // empty' 2>/dev/null); [ -n "$AG" ] && echo "$AG" || echo "[${ALLOWED#/}, admins]")
$([ -z "${STEPUP:-}" ] || echo "  stepUp: $(chart_docs OIDCConfig | jq -c .stepUp)")
EOF
}
gen_nostamp() { cat <<EOF
{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "AccountInvitation", "metadata": {"name": "$NS_NAME", "namespace": "$NS"},
 "spec": {"username": "$NS_NAME", "email": "nostamp@e2e.example.com", "firstName": "E2E", "lastName": "x", "groups": ["$ALLOWED"]}}
EOF
}
gen_browse_pod() { cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: browse}
spec:
  restartPolicy: Never
  containers:
    - name: browse
      image: $BROWSER_IMAGE
      # The script is mounted from a ConfigMap, i.e. through a symlink, and Node looks for modules beside the REAL path: it is copied
      # into the directory where npm puts the module and started from there. npm is retried like every other download.
      command: [sh, -c]
      args:
        - |
          mkdir -p /w && cd /w && cp /app/browse.js /w/browse.js && npm init -y >/dev/null 2>&1 || { echo "SETUPFAIL=cannot prepare /w"; exit 3; }
          for i in 1 2 3 4; do
            npm i playwright@$PLAYWRIGHT_VERSION >/w/npm.log 2>&1 && break
            if [ "\$i" = 4 ]; then echo "SETUPFAIL=npm install failed: \$(tail -c 300 /w/npm.log | tr '\n' ' ')"; exit 3; fi
            sleep 10
          done
          exec node /w/browse.js
      env:
        - {name: PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD, value: "1"}
        - {name: STAGE, value: "$1"}
        - {name: WRONG_OK, value: "${WRONG_OK:-0}"}
        - {name: REALM_FLOW, value: "${REALM_FLOW_ON:-0}"}
        - {name: TOKEN_URL, value: "http://$KCH/realms/$REALM/protocol/openid-connect/token"}
        - {name: AUTHN_URL, value: "http://authn.krateo-system.svc.cluster.local:8082"}
        - {name: USERNAME_E2E, value: "$IVY"}
        - {name: REDIR_PREFIX, value: "${REDIR%%\?*}"}
      envFrom: [{secretRef: {name: browse-in}}]
      volumeMounts: [{name: app, mountPath: /app}]
  volumes: [{name: app, configMap: {name: browse}}]
EOF
}

gen_upgrade_values() { cat <<EOF
groupMemberships: {kog: {configurationRef: {name: keycloak-admin, namespace: krateo-system}}}
accessRequest:
  enabled: true
  namespace: $NS
  maxStoredRequests: 0
  deciders: {groups: [admins], users: [carol]}
  keycloak: {url: "http://keycloak.invalid:8080", realm: krateo, issuer: "http://keycloak.invalid:8080/realms/krateo", clientId: identity-lifecycle, clientSecretRef: {name: unused, key: secret}}
  authn: {url: "http://authn.invalid:8090", namespace: krateo-system}
  confirmation: {linkBaseUrl: "https://portal.invalid/request-access/confirm"}
  smtp: {mode: plain, host: smtp.invalid, port: 1025, mailbox: noreply@example.com}
EOF
}

# selfcheck <label> <client id> <secret> <base url>: run from inside the proxy pod, with that client's OWN credentials, a token and two admin reads,
# the way the service calls Keycloak. A refusal stops the run at once with what the proxy saw, not ten minutes later as "MailSent never came".
selfcheck() {
  local label=$1 out gp; gp=${ALLOWED#/}
  out=$(printf '%s\n%s\n%s\n%s\n%s\n' "$2" "$3" "$REALM" "$gp" "$4" | kubectl -n idp exec -i deploy/kcproxy -- python3 -I -c '
import sys, json, urllib.request, urllib.error, urllib.parse
cid, cs, realm, gp, b = [l.rstrip("\n") for l in sys.stdin.read().split("\n")[:5]]
def call(url, data=None, tok=None):
    r = urllib.request.Request(url, data=data)
    if tok: r.add_header("Authorization", "Bearer " + tok)
    try:
        x = urllib.request.urlopen(r, timeout=30); return x.status, x.read(), ""
    except urllib.error.HTTPError as e:
        return e.code, e.read(), (e.headers.get("WWW-Authenticate") or "")[:200]
    except Exception as e:
        return 0, b"", type(e).__name__
st, body, www = call(b + "/realms/%s/protocol/openid-connect/token" % realm, urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": cid, "client_secret": cs}).encode())
print("token", st, www)
if st == 200:
    tok = json.loads(body)["access_token"]
    for name, path in (("list groups", "/admin/realms/%s/groups?max=1" % realm), ("group by path", "/admin/realms/%s/group-by-path/%s" % (realm, gp))):
        st, body, www = call(b + path, tok=tok); print(name, st, www)
' 2>&1) || { echo "      the self-check could not run: $(redact <<<"$out" | tail -3)"; fail "the self-check of $label could not run"; return 1; }
  echo "$out" | sed 's/^/      self-check: /'
  if [ "$(grep -cE '^(token|list groups|group by path) 200 *$' <<<"$out")" = 3 ]; then pass "$label gets a token and reads groups (200, 200, 200)"; return 0; fi
  echo "      what the proxy saw (statuses, no tokens):"; curl -s "$PX/status?target=kc" | tail -8 | sed 's/^/        /'
  die "$label is refused by Keycloak ${KC_IMAGE##*:} (see the lines above): nothing built on it could work"
}
proxy_selfcheck() { selfcheck "the controller's own client through the recording proxy" "$(jq -r .clientId "$W/ilc-raw.json")" "$CS" "http://localhost:8080"; }

# The documents of the realm chart's render (REALM_RENDERED) that have this kind (and this clientId): one JSON spec per line.
chart_docs() { python3 -I - "$REALM_RENDERED" "$@" <<'PY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
kind = sys.argv[2]; cid = sys.argv[3] if len(sys.argv) > 3 else None
sel = [d for d in docs if d.get("kind") == kind and (cid is None or d["spec"].get("clientId") == cid)]
assert len(sel) >= 1, "the realm chart renders no %s %s" % (kind, cid or "")
for d in sel: print(json.dumps(d["spec"]))
PY
}

# Keycloak's own pages, followed like a browser with a cookie jar.
KCRC=0
kc_follow() { # kc_follow <jar> <url>: one request; the headers in $HD, the body in $BD
  kcb -b "$1" -c "$1" -D "$HD" -o "$BD" "$2" || KCRC=$?
}
HD="$W/h.txt"; BD="$W/b.html"
form_action() { grep -oE '<form[^>]*action="[^"]*"' "$BD" | head -1 | sed -E 's/.*action="([^"]*)".*/\1/; s/&amp;/\&/g'; }
set_password_from_mail() { # set_password_from_mail <address> <password>: opens the mailed link, accepts the actions, sets the password
  # LINK=<url> opens that link instead of the newest mail's; DRY=1 stops at the password form (returns 2: the form is there).
  local link=${LINK:-} jar=$W/jar-actions-$RANDOM loc act prc ok=1
  [ -n "$link" ] || link=$(mail_link "$1") || { echo "      no action link in the newest mail to the address"; return 1; }
  KCRC=0; kc_follow "$jar" "$link"
  for _ in $(seq 1 8); do
    loc=$(sed -nE 's/^[Ll]ocation: (.*)$/\1/p' "$HD" | tr -d '\r')
    if [ -n "$loc" ]; then case "$loc" in http://$KCH*) kc_follow "$jar" "$loc"; continue;; *) ok=0; break;; esac; fi
    act=$(form_action)
    if grep -q 'name="password-new"' "$BD"; then
      [ -z "${DRY:-}" ] || return 2
      printf 'password-new=%s&password-confirm=%s' "$2" "$2" | kcb -b "$jar" -c "$jar" -D "$HD" -o "$BD" --data-binary @- "$act" || KCRC=$?; continue
    fi
    prc=$(grep -oE 'href="[^"]*login-actions[^"]*"' "$BD" | head -1 | sed -E 's/href="([^"]*)"/\1/; s/&amp;/\&/g')
    if [ -n "$prc" ]; then kc_follow "$jar" "$prc"; continue; fi
    grep -q 'kc-info-message' "$BD" && ok=0
    break
  done
  [ "$KCRC" = 0 ] || return 3
  [ "$ok" = 0 ] || echo "      the action pages ended on: $(grep -oE '<title>[^<]*' "$BD" | head -1)"
  return $ok
}
link_claims() { # link_claims <url>: the claims of the action token of a mail link as one JSON line; the token itself is never printed
  sed -nE 's/.*[?&]key=([^&]*).*/\1/p' <<<"$1" | python3 -I -c 'import sys,base64,json; t=sys.stdin.read().strip().split("."); p=t[1] if len(t) > 1 else ""; p+="="*(-len(p)%4); print(json.dumps(json.loads(base64.urlsafe_b64decode(p))))' 2>/dev/null || echo '{}'
}
# landing_links: where the last page of the action pages leads: the Location of the last answer when it leaves Keycloak, and every link of the last page that is not a step of the flow
landing_links() { { sed -nE 's/^[Ll]ocation: (.*)$/\1/p' "$HD" | tr -d '\r'; grep -oE 'href="[^"]*"' "$BD" | sed -E 's/href="([^"]*)"/\1/; s/&amp;/\&/g'; } | grep -v -e 'login-actions' -e '^$' | sort -u; }
# landing_check <label> <expected address>: the last page offers exactly this address and never the sign-in callback
landing_check() {
  local l=$1 want=$2 links n
  links=$(landing_links); n=$(grep -c . <<<"$links")
  echo "      info: $l: the last page leads to $n address(es): $(tr '\n' ' ' <<<"$links" | cut -c1-300)"
  expect "$(grep -Fxc -- "$want" <<<"$links")" 1 "$l: the last page offers exactly the address of accessRequest.email.redirectUri"
  expect "$(grep -c -E "^${REDIR%%\?*}([?#].*)?\$" <<<"$links")" 0 "$l: the last page does not offer the sign-in callback"
}
# browser_landing <label>: where the page after the last action led in the browser (the line LANDING= of the browser's log): the address of
# accessRequest.email.redirectUri and never the sign-in callback, with or without the code app in the mail
browser_landing() {
  local l; l=$(grep '^LANDING=' "$W/browse.log" | head -1 | cut -c9-); [ -n "$l" ] || l='[]'
  echo "      info: $1: the page after the last action leads to $(jq -c . <<<"$l" | cut -c1-300)"
  expect "$(jq -r --arg w "$EMAIL_RURI" 'index($w) != null' <<<"$l")" true "$1: the page after the last action leads to the address of accessRequest.email.redirectUri"
  expect "$(jq -r --arg c "${REDIR%%\?*}" '[.[] | select(startswith($c))] | length' <<<"$l")" 0 "$1: it does not lead to the sign-in callback"
}
link_form() { # link_form <url>: form | noform | network (the password form is reached or not; nothing is submitted)
  LINK=$1 DRY=1 set_password_from_mail x x >/dev/null; case $? in 2) echo form;; 3) echo network;; *) echo noform;; esac; }
# page_open <url>: follows a mail link to the password form and keeps it, unsubmitted (PAGE_JAR, PAGE_ACT). page_submit <password> posts it.
page_open() {
  local loc prc; PAGE_JAR=$W/jar-page-$RANDOM; PAGE_ACT=""; KCRC=0; kc_follow "$PAGE_JAR" "$1"
  for _ in $(seq 1 8); do
    loc=$(sed -nE 's/^[Ll]ocation: (.*)$/\1/p' "$HD" | tr -d '\r')
    if [ -n "$loc" ]; then case "$loc" in http://$KCH*) kc_follow "$PAGE_JAR" "$loc"; continue;; *) return 1;; esac; fi
    if grep -q 'name="password-new"' "$BD"; then PAGE_ACT=$(form_action); note_secret "$PAGE_ACT"; return 0; fi
    prc=$(grep -oE 'href="[^"]*login-actions[^"]*"' "$BD" | head -1 | sed -E 's/href="([^"]*)"/\1/; s/&amp;/\&/g')
    [ -n "$prc" ] || return 1
    kc_follow "$PAGE_JAR" "$prc"
  done
  return 1
}
page_submit() { printf 'password-new=%s&password-confirm=%s' "$1" "$1" | kcb -b "$PAGE_JAR" -c "$PAGE_JAR" -D "$HD" -o "$BD" --data-binary @- "$PAGE_ACT"; }
kcpasswords() { A "$KC/admin/realms/$REALM/users/$1/credentials" | jq -r '[.[] | select(.type == "password")] | length' || echo ERR; }
pkce() { VER=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64); CH=$(printf %s "$VER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='); }
# signin <user> <password>: the portal's sign-in (authn's authorize URL, Keycloak's form, then the code at authn).
# SIGNIN is one of: ok | disabled | badcreds | network | authn:<http code> | other:<page title>. The reason is read from
# the form's return and the account's state (no page wording), so "the account is disabled" is told from "Keycloak could not be reached" and from a wrong password.
signin() {
  local u=$1 pw=$2 jar=$W/jar-login-$RANDOM url loc act st
  SIGNIN=other; CODE=""; KCRC=0; pkce; local posted=0
  url=$(curl -sf "$AUTHNP/strategies" | jq -r '.[] | select(.kind=="oidc" and .name=="keycloak") | .extensions.authCodeURL') || url=""
  [ -n "$url" ] || { SIGNIN="other:authn lists no keycloak strategy"; return 1; }
  case "$url" in *code_challenge=*) ;; *) url="$url&code_challenge=$CH&code_challenge_method=S256";; esac
  : > "$HD"; : > "$BD"; kc_follow "$jar" "$url"
  for _ in $(seq 1 8); do
    [ "$KCRC" = 0 ] || { SIGNIN=network; return 1; }
    loc=$(sed -nE 's/^[Ll]ocation: (.*)$/\1/p' "$HD" | tr -d '\r')
    if [ -n "$loc" ]; then
      case "$loc" in "${REDIR%%\?*}"*) CODE=$(sed -nE 's/.*[?&]code=([^&]*).*/\1/p' <<<"$loc"); break;; esac
      kc_follow "$jar" "$loc"; continue
    fi
    act=$(form_action)
    grep -q 'name="password"' "$BD" && [ "$posted" = 0 ] || break
    posted=1
    printf 'username=%s&password=%s&credentialId=' "$u" "$pw" | kcb -b "$jar" -c "$jar" -D "$HD" -o "$BD" --data-binary @- "$act" || KCRC=$?
  done
  if [ -z "$CODE" ]; then
    if [ "$KCRC" != 0 ]; then SIGNIN=network
    elif grep -q 'name="password"' "$BD"; then
      # the form came back: told apart by the account's own state, never by the page's wording
      local suid; suid=$(kcuid "$u"); if [ -n "$suid" ] && [ "$suid" != ERR ] && [ "$(kcget "$suid" .enabled)" = false ]; then SIGNIN=disabled; else SIGNIN=badcreds; fi
    else SIGNIN="other:$(grep -oE '<title>[^<]*' "$BD" | head -1 | cut -c8-60)"; fi
    return 1
  fi
  [ -z "${STOP_AT_CODE:-}" ] || { SIGNIN=code; return 0; }
  st=$(curl -s -o /dev/null -w '%{http_code}' -H "X-Auth-Code: $CODE" -H "X-Code-Verifier: $VER" "$AUTHNP/oidc/login?name=keycloak")
  [ "$st" = 200 ] && { SIGNIN=ok; return 0; }
  SIGNIN="authn:$st"; return 1
}
# kc_login <user> <password>: Keycloak's login only (a session, no code given to authn); prints ok or what it saw.
kc_login() { local jar=$W/jar-kc-$1 url act e loc
  # The same start as signin: authn's authorize URL, with a PKCE challenge (the portal client demands one).
  pkce; url=$(curl -sf "$AUTHNP/strategies" | jq -r '.[] | select(.kind=="oidc" and .name=="keycloak") | .extensions.authCodeURL') || url=""
  [ -n "$url" ] || { echo "no-strategy"; return 1; }
  case "$url" in *code_challenge=*) ;; *) url="$url&code_challenge=$CH&code_challenge_method=S256";; esac
  KCRC=0; : > "$HD"; : > "$BD"; kc_follow "$jar" "$url"
  [ "$KCRC" = 0 ] || { echo network; return 1; }
  act=$(form_action)
  if ! grep -q 'name="password"' "$BD"; then
    e=$(sed -nE 's/^[Ll]ocation: .*[?&]error=([^&]*).*/\1/p' "$HD" | tr -d '\r' | head -1)
    [ -n "$e" ] || e=$(grep -oE '(kc-feedback-text|error)[^>]*>[^<]{1,80}' "$BD" | head -1 | cut -c1-90)
    echo "no-form (keycloak says: ${e:-nothing}; page: $(grep -oE '<title>[^<]*' "$BD" | head -1 | cut -c8-50))"; return 1
  fi
  printf 'username=%s&password=%s&credentialId=' "$1" "$2" | kcb -b "$jar" -c "$jar" -D "$HD" -o "$BD" --data-binary @- "$act" || { echo network; return 1; }
  loc=$(sed -nE 's/^[Ll]ocation: (.*)$/\1/p' "$HD" | tr -d '\r')
  case "$loc" in
    *[?\&]code=*) sed -nE 's/.*[?&]code=([^&]*).*/\1/p' <<<"$loc" > "$W/kc-code-$1"; note_secret "$(cat "$W/kc-code-$1")"; printf %s "$VER" > "$W/kc-ver-$1"; note_secret "$VER"
      sed -nE 's/.*[?&]client_id=([^&]*).*/\1/p' <<<"$url" > "$W/kc-cid-$1"; sed -nE 's/.*[?&]redirect_uri=([^&]*).*/\1/p' <<<"$url" > "$W/kc-ru-$1"; echo ok;;
    *) echo refused;;
  esac; }
clientconfig() { local o; if o=$(kubectl -n krateo-system get secret "$1-clientconfig" -o name 2>&1); then echo signed-in; elif grep -q NotFound <<<"$o"; then echo never; else echo ERR; fi; }

# ---------------------------------------------------------------------------------------------------------------------
# Invitations.
ADMIN=(--as e2e-admin --as-group admins)
invite() { # invite <username> <email> [groups as a JSON list]
  note_addr "$2"
  gen_invitation "$@" | kubectl -n "$NS" "${ADMIN[@]}" create -f - 2>&1
}
ij() { local o; o=$(kubectl -n "$NS" get accountinvitation "$1" -o json 2>/dev/null) || { echo ERR; return 1; }; jq -r "$2" <<<"$o"; }
phase() { ij "$1" '.status.phase // "none"'; }
reason() { ij "$1" '[.status.conditions[]? | select(.type == "Ready")][0].reason // "none"'; }
pr() { echo "$(phase "$1")/$(reason "$1")"; }
fins() { ij "$1" '(.metadata.finalizers // []) | length'; }
inv_state() { local o; if o=$(kubectl -n "$NS" get accountinvitation "$1" -o name 2>&1); then echo present; elif grep -q NotFound <<<"$o"; then echo gone; else echo ERR; fi; }
withdraw() { snap_live; kubectl -n "$NS" "${ADMIN[@]}" delete accountinvitation "$1" --wait=false >/dev/null 2>&1; }
kc_state() { local c; c=$(A -o /dev/null -w '%{http_code}' "$KC/admin/realms/$REALM/users/$1" 2>/dev/null); case "$c" in 200) echo exists;; 404) echo gone;; *) echo ERR;; esac; }
wd_account() { # wd_account <id> <username> <label>: a withdrawal before the first sign-in deletes the account; a proven answer, never a failed read
  expect "$(kc_state "$1")" gone "$3: the account is gone (looked up by its id: 404)"
  expect "$(kcusers "$2")" 0 "$3: nobody has the name any more (looked up by name: an empty list)"
}
# stranger_make <tag>: two accounts that are NOT this invitation's, made before a withdrawal: one carries another invitation's UID in the
# attribute, the other carries none. stranger_check <tag> <label>: after the withdrawal both still exist, exactly as they were.
fresh_uuid() { if command -v uuidgen >/dev/null 2>&1; then uuidgen | tr '[:upper:]' '[:lower:]'; else python3 -I -c 'import uuid;print(uuid.uuid4())'; fi; }
stranger_make() {
  local k id uid; : > "$W/str-$1"
  for k in a b; do
    uid=""; [ "$k" = a ] && uid=',"attributes":{"krateo-access-request-uid":["'"$(fresh_uuid)"'"]}'
    A_FAIL=--fail-with-body A -X POST "$KC/admin/realms/$REALM/users" -d "{\"username\":\"e2e-str-$1-$k\",\"email\":\"str-$1-$k@e2e.example.com\",\"firstName\":\"Str\",\"lastName\":\"anger\",\"enabled\":true$uid}" -o "$W/str-err" || { fail "stranger $1-$k could not be made (Keycloak said: $(head -c 300 "$W/str-err" | redact))"; continue; }
    id=$(kcuid "e2e-str-$1-$k"); [ -n "$id" ] && [ "$id" != ERR ] && echo "$id $(acct_hash "$id")" >> "$W/str-$1" || fail "stranger $1-$k not found after it was made"
  done
  expect "$(wc -l < "$W/str-$1" | tr -d ' ')" 2 "two strangers exist beside the invitation ($1): one with another UID, one with none"
}
stranger_check() {
  local id h n=0 bad=0
  while read -r id h; do n=$((n+1)); [ "$(kc_state "$id")" = exists ] && [ "$(acct_hash "$id")" = "$h" ] || bad=$((bad+1)); done < "$W/str-$1"
  [ "$n" = 2 ] && [ "$bad" = 0 ] && pass "$2: the two strangers beside it still exist, unchanged" || fail "$2: strangers changed or gone ($bad of $n), $n recorded"
}
# watch_withdrawal <invitation> <id> <seconds>: prints the steps seen on the way out (nothing is demanded of the order), until the object is gone
watch_withdrawal() {
  local end=$((SECONDS + $3)) last="" now ph en st; local trail=""
  while [ "$SECONDS" -lt "$end" ]; do
    st=$(inv_state "$1"); ph=$(phase "$1")
    case "$(kc_state "$2")" in exists) en="account:enabled=$(kcget "$2" .enabled)";; gone) en="account:gone";; *) en="account:?";; esac
    now="$ph/$(ij "$1" '[.status.conditions[]? | select(.type == "Ready")][0].message // ""' 2>/dev/null | cut -c1-48)/fin=$(fins "$1" 2>/dev/null)/$en"
    [ "$st" = gone ] && { trail="$trail | object gone"; break; }
    [ "$now" = "$last" ] || trail="$trail | $now"; last=$now
    sleep 1
  done
  echo "      info: seen on the way out of $1:$trail"
}
# SSO: after kc_login, does Keycloak still give a code from the person's cookie alone? (code | login | other | network)
kc_sso() {
  local jar=$W/jar-sso-$RANDOM url loc; cp "$W/jar-kc-$1" "$jar" 2>/dev/null || { echo nojar; return 1; }
  pkce; url=$(curl -sf "$AUTHNP/strategies" | jq -r '.[] | select(.kind=="oidc" and .name=="keycloak") | .extensions.authCodeURL') || url=""
  [ -n "$url" ] || { echo no-strategy; return 1; }
  case "$url" in *code_challenge=*) ;; *) url="$url&code_challenge=$CH&code_challenge_method=S256";; esac
  KCRC=0; : > "$HD"; : > "$BD"; kc_follow "$jar" "$url"; [ "$KCRC" = 0 ] || { echo network; return 1; }
  loc=$(sed -nE 's/^[Ll]ocation: (.*)$/\1/p' "$HD" | tr -d '\r')
  case "$loc" in "${REDIR%%\?*}"*) echo code; return 0;; esac
  grep -q 'name="password"' "$BD" && echo login || echo other
}
# kc_tokens <user>: trades the code of kc_login for tokens at Keycloak's token endpoint; prints the HTTP status (the refresh token is kept in a file, never printed)
kc_tokens() {
  local code ver cid ru st
  code=$(cat "$W/kc-code-$1" 2>/dev/null) && ver=$(cat "$W/kc-ver-$1" 2>/dev/null) && cid=$(cat "$W/kc-cid-$1" 2>/dev/null) && ru=$(cat "$W/kc-ru-$1" 2>/dev/null) || { echo nocode; return 1; }
  st=$(kcb -s -o "$W/tok-$1.json" -w '%{http_code}' "$KC/realms/$REALM/protocol/openid-connect/token" -d grant_type=authorization_code -d "client_id=$cid" -d "redirect_uri=$ru" -d "code=$code" -d "code_verifier=$ver")
  if [ "$st" = 200 ]; then jq -r '.refresh_token // empty' "$W/tok-$1.json" > "$W/kc-refresh-$1"; note_secret "$(cat "$W/kc-refresh-$1")"; fi
  rm -f "$W/tok-$1.json"; echo "$st"
}
# kc_refresh <user>: uses the refresh token kept by kc_tokens; prints the HTTP status
kc_refresh() {
  local rt cid st; rt=$(cat "$W/kc-refresh-$1" 2>/dev/null); cid=$(cat "$W/kc-cid-$1" 2>/dev/null); [ -n "$rt" ] || { echo notoken; return 1; }
  st=$(printf 'refresh_token=%s' "$rt" | kcb -s -o "$W/tok-$1.json" -w '%{http_code}' "$KC/realms/$REALM/protocol/openid-connect/token" -d grant_type=refresh_token -d "client_id=$cid" --data-binary @-)
  if [ "$st" = 200 ]; then jq -r '.refresh_token // empty' "$W/tok-$1.json" > "$W/kc-refresh-$1"; note_secret "$(cat "$W/kc-refresh-$1")"; fi
  rm -f "$W/tok-$1.json"; echo "$st"
}
rready() { ij "$1" '[.status.conditions[]? | select(.type == "Ready")][0].status // "missing"'; }
rmsg() { ij "$1" '[.status.conditions[]? | select(.type == "Ready")][0].message // ""'; }
# groups_in_token <user> <label>: authn's credential lists one group per line: the invited group is one of the lines, and every other line is authn's
# own principal group (krateo:principal:human), never a further Keycloak group.
groups_in_token() {
  local g; g=$(kubectl -n krateo-system get secret "$1-clientconfig" -o json | jq -r '.metadata.annotations["authn.krateo.io/groups"] // "ERR"')
  if [ "$g" != ERR ] && grep -qx "${ALLOWED#/}" <<<"$g" && [ -z "$(grep -vx -e "${ALLOWED#/}" -e 'krateo:principal:human' <<<"$g")" ]; then pass "$2"
  else fail "$2 (the annotation holds: $(tr '\n' ' ' <<<"$g"))"; fi
}
mail_text() { local id; id=$(curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=1" | jq -r '.messages[0].ID // empty') && [ -n "$id" ] && curl -sf "$MP/api/v1/message/$id" | jq -r '.Text // ""' || echo ERR; }
mail_subject() { curl -sf "$MP/api/v1/search?query=to:%22$1%22&limit=1" | jq -r '.messages[0].Subject // "none"' || echo ERR; }
acct_hash() { A "$KC/admin/realms/$REALM/users/$1" | jq -S -c '{id, username, email, firstName, lastName, enabled, emailVerified, createdTimestamp, attributes, requiredActions}' | openssl dgst -sha256 -r | cut -c1-16; }
memberships() { kubectl -n "$NS" get groupmembership -o json | jq "[.items[] | select(.spec.username == \"$1\")] | length"; }
SAC=system:serviceaccount:krateo-system:identity-lifecycle-controller
FINALIZER=identity.krateo.io/account-invitation
# ctrl_update <invitation> <jq filter> [jq options]: change the object the way the controller does, with an UPDATE (read it, change it, replace it)
# by the controller's own identity. That identity has get, list, watch and update on invitations and no patch.
ctrl_update() {
  local n=$1 f=$2 o; shift 2
  o=$(kubectl -n "$NS" get accountinvitation "$n" -o json 2>&1) || { echo "      could not read $n: $(redact <<<"$o" | head -c 300)"; return 1; }
  o=$(jq "$@" "del(.metadata.managedFields) | $f" <<<"$o" | kubectl -n "$NS" --as "$SAC" replace -f - 2>&1) \
    || { echo "      the controller's identity could not update $n: $(redact <<<"$o" | head -c 400)"; return 1; }
}
# write_zero_replicas <file>: a helm post-renderer that renders the controller's Deployment with no replica (the chart says 1), so that an upgrade
# can change the controller's configuration without ever starting it.
write_zero_replicas() { printf '#!/bin/sh\nsed "s/^  replicas: 1$/  replicas: 0/"\n' > "$1"; chmod +x "$1"; }
# manifest_content (stdin: a manifest): what is INSTALLED, one line per value: comments are gone, and so are what every version changes (the chart's own
# version labels, the image, the checksums). Parsed, not grepped: a "#" line inside a value is content and stays.
# split_known_diff <diff file>: "<known> <unexplained>". The upgrade arm compares what the chart owns before and after the upgrade. A line that other merged
# work adds, and that is not part of the invitation feature, is listed here with where it comes from, counted apart, and printed: never hidden.
#   the access-request controller's env var IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS (accessRequest.email.actions), now always rendered with its default
#   VERIFY_EMAIL,UPDATE_PASSWORD, which is what the controller used when the variable was absent;
#   the GroupMembership controller: the label identity.krateo.io/shared-membership on its Deployment, and the verb patch on the membership object;
#   the env var IDENTITY_LIFECYCLE_GLOBAL_RECONCILE_RATE (controller.globalReconcileRate), always rendered with its default 30;
#   the time the controller's pod has to stop (terminationGracePeriodSeconds: 60).
# Each of the five is known only whole and only once; a second line of the same text is unexplained.
manifest_content() {
  python3 -I -c '
import sys, yaml
DROP = ("helm.sh/chart", "app.kubernetes.io/version")
def clean(o):
    if isinstance(o, dict):
        return {k: clean(v) for k, v in o.items() if k not in DROP and not str(k).startswith("checksum/") and not (k == "image" and isinstance(v, str))}
    return [clean(v) for v in o] if isinstance(o, list) else o
docs = [d for d in yaml.safe_load_all(sys.stdin) if d]
if not docs: sys.exit("no object in the manifest")
for d in docs: sys.stdout.write("---\n" + yaml.safe_dump(clean(d), sort_keys=False, width=100000))
'
}
split_known_diff() {
  python3 -I - "$1" <<'PY'
import sys
groups = [['- name: IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS', 'value: VERIFY_EMAIL,UPDATE_PASSWORD'],
          ["identity.krateo.io/shared-membership: 'true'"], ['- patch'],
          ['- name: IDENTITY_LIFECYCLE_GLOBAL_RECONCILE_RATE', "value: '30'"],
          ['terminationGracePeriodSeconds: 60']]
known = [line for g in groups for line in g]
seen, other = [], 0
for line in open(sys.argv[1]):
    if line[:1] not in "<>":
        continue
    body = line[1:].strip()
    if line[0] == ">" and body in known and body not in seen:
        seen.append(body)
    else:
        other += 1
whole = sum(len(g) for g in groups if all(line in seen for line in g))
print(whole, other + len(seen) - whole)
PY
}
ctrl_scale() { kubectl -n krateo-system scale deploy/identity-lifecycle-controller --replicas="$1" >/dev/null || return 1; if [ "$1" = 0 ]; then await_pods_gone; else ctrl_ready; fi; }
await_pods_gone() { local i; for i in $(seq 1 45); do [ -z "$(kubectl -n krateo-system get pods -l app.kubernetes.io/name=identity-lifecycle -o name 2>/dev/null)" ] && return 0; sleep 2; done; return 1; }
# timeline <name> <seconds> <address> <mails> [accountinvitation|accessrequest]: what the status goes through until the address holds that many mails, with the seconds since the start.
timeline() {
  local t0 cur last=""; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$2" ]; do
    cur="$(kubectl -n "$NS" get "${5:-accountinvitation}" "$1" -o jsonpath='{.status.phase} {.status.conditions[?(@.type=="Ready")].reason} disabledAt={.status.replacement.disabledAt} removed={.status.replacement.removed}' 2>/dev/null) memberships=$(kubectl -n "$NS" get groupmemberships -o json 2>/dev/null | jq -r --arg u "$1" '[.items[] | select(.spec.username == $u) | (.status.phase // "new") + (if .metadata.deletionTimestamp then "(deleting)" else "" end)] | join(",")')"
    [ "$cur" = "$last" ] || echo "      info: +$(( $(date +%s) - t0 ))s $cur"; last=$cur
    [ "$(mails "$3")" = "$4" ] && return 0
    sleep 2
  done
}
# The recording proxy (hack/e2e-proxy.py) between the controller and Keycloak / authn.
PX=http://localhost:18300
px_count() { local o; o=$(curl -sf "$PX/log?target=$1") || { echo ERR; return 1; }; grep -cE -- "$2" <<<"$o" || true; }
px_rule() { curl -sf -X POST -d "$1" "$PX/rule" >/dev/null; }
px_status() { curl -sf "$PX/status?target=$1"; }
px_rules_left() { curl -sf "$PX/rules?target=$1" || echo ERR; }
px_clear() { curl -sf -X DELETE "$PX/rules" >/dev/null; }
px_clear_target() { curl -sf -X DELETE "$PX/rules?target=$1" >/dev/null; }
authn_heard() { # authn_heard <label>: remember the status authn gives through the proxy BEFORE it is silenced (any status is an answer; which one depends on the port the proxy forwards to)
  AUTHN_HEARD=$(authn_proxy_code); case "$AUTHN_HEARD" in [1-5][0-9][0-9]) pass "$1: control: authn answers through the proxy before it is silenced (status $AUTHN_HEARD)";; *) fail "$1: authn does not answer through the proxy even before it is silenced ($AUTHN_HEARD)";; esac
}
authn_proxy_code() { # what the controller would get from authn through the recording proxy: an HTTP status, or down
  kubectl -n idp exec deploy/kcproxy -- python3 -I -c 'import urllib.request, urllib.error
try: print(urllib.request.urlopen("http://127.0.0.1:8090/strategies", timeout=8).status)
except urllib.error.HTTPError as e: print(e.code)
except Exception: print("down")' 2>/dev/null || echo ERR; }
# audit_count <name> <ERE over the action>: audit records of the invitation, from the audit sink (waits for the collector)
audit_recs() { kubectl -n obs exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -r --arg n "$1" '.resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
  | ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}) | select(.["krateo.audit.cause_ref.name"] == $n) | .["krateo.action"]'; }
audit_count() { local o; o=$(audit_recs "$1") || { echo ERR; return 1; }; grep -ciE -- "$2" <<<"$o" || true; }
# audit_in_order <name>: the successful actions of the invitation's records, in the order of their times
audit_in_order() { kubectl -n obs exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -rs --arg n "$1" '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
  | {t: ((.timeUnixNano // .observedTimeUnixNano // "0") | tonumber), a: ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})}
  | select(.a["krateo.audit.cause_ref.name"] == $n and .a["krateo.audit.outcome"] == "success")] | sort_by(.t) | .[].a["krateo.action"]'; }
# replaced_in_order <name>: yes when the first account was disabled before it was deleted, and the second mail went out after the new account was made
replaced_in_order() { audit_in_order "$1" | awk '$0 == "deactivate.user" && !d {d = NR} $0 == "user.delete" && !x {x = NR}
  $0 == "user.create" && ++c == 2 {n = NR} $0 == "user.actions_email" && ++m == 2 {s = NR} END {print (d && d < x && x < n && n < s) ? "yes" : "no"}'; }
epoch() { jq -rn --arg t "$1" '$t | fromdateiso8601'; }
# audit_rows <cause uid> <action>: the object_ref uid and kind of the audit records whose cause_ref is the object with that uid, one "uid kind" line each, sorted
audit_rows() { kubectl -n obs exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -r --arg c "$1" --arg a "$2" '.resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
  | ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})
  | select(.["krateo.audit.cause_ref.uid"] == $c and .["krateo.action"] == $a and .["krateo.audit.outcome"] == "success")
  | "\(.["krateo.audit.object_ref.uid"] // "-") \(.["krateo.audit.object_ref.kind"] // "-")"' | sort -u; }
# request_rows <cause uid>: audit_rows of membership.request on one line
request_rows() { audit_rows "$1" membership.request | paste -sd, -; }
# withdraw_rows <cause uid>: audit_rows of membership.withdraw on one line, only the rows of a GroupMembership
withdraw_rows() { audit_rows "$1" membership.withdraw | grep " GroupMembership$" | paste -sd, -; }
# preview_rows <cause uid>: action, preview mark and incomplete marker of every record about a GroupMembership with that cause, each kind once
preview_rows() { kubectl -n obs exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -r --arg c "$1" '.resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
  | ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {})
  | select(.["krateo.audit.cause_ref.uid"] == $c and .["krateo.audit.object_ref.kind"] == "GroupMembership")
  | "\(.["krateo.action"]) preview=\(.["krateo.audit.preview"] | tostring) incomplete=\(has("krateo.audit.incomplete"))"' | sort -u | paste -sd, -; }
# gm_uids <invitation uid>: the uids of the GroupMemberships made for the invitation, sorted
gm_uids() { kubectl -n "$NS" get groupmembership -o json | jq -r --arg u "$1" '[.items[] | select(.metadata.annotations["access.krateo.io/account-invitation-uid"] == $u) | .metadata.uid] | sort | .[]'; }
refused() { # refused <label> <text> <command...>: the command is refused and says <text>
  local l=$1 t=$2 o; shift 2
  if o=$("$@" 2>&1); then fail "$l: it was ADMITTED"; elif grep -qF -- "$t" <<<"$o"; then pass "$l"; else fail "$l: refused, but not with '$t': $(redact <<<"$o" | head -c 300)"; fi; }
ctrl_ready() { kubectl -n krateo-system rollout status deploy/identity-lifecycle-controller --timeout=240s >/dev/null 2>&1; }
restart_ctrl() { snap_live; collect "before-restart-$RANDOM"; kubectl -n krateo-system rollout restart deploy/identity-lifecycle-controller >/dev/null && ctrl_ready; }
# snap_live: the status of every invitation that lives right now, kept in its own snapshot (name and status, as the conditions' search reads them).
# The invitations are deleted by the rows, so the final collection alone would find none: this is called at each row's start, before every
# delete and before every restart. LIVE_SNAP is set once the stack is up.
snap_live() {
  local d; d="$ART/live-$(date +%s)-$RANDOM"; mkdir -p "$d"
  kubectl -n "$NS" get accountinvitations -o json 2>/dev/null | jq '[.items[] | {name: .metadata.name, status}]' > "$d/status.json" 2>/dev/null || : > "$d/status.json"
  kubectl -n "$NS" get accountinvitations -o json 2>/dev/null | jq -r '.items[] | .status.conditions[]? | .message' > "$d/messages.txt" 2>/dev/null || : > "$d/messages.txt"
}
# snap_stats <dir>: "<statuses with a condition message> <distinct account ids in statuses>", counted over every status.json under the directory.
snap_stats() {
  local n i
  n=$(find "$1" -name status.json -exec cat {} + 2>/dev/null | jq -s '[.[][] | select(((.status.conditions // []) | map(.message // "") | any(. != "")))] | length' 2>/dev/null) || n=ERR
  i=$(find "$1" -name status.json -exec cat {} + 2>/dev/null | jq -r -s '[.[][] | .status.keycloakUserId // empty] | unique | .[]' 2>/dev/null | wc -l | tr -d ' ') || i=ERR
  echo "${n:-ERR} ${i:-ERR}"
}
# collect <tag>: everything the run can leak into, kept for the final search (pods that restart take their logs along).
collect() {
  local d="$ART/$1"; mkdir -p "$d"
  kubectl -n krateo-system logs -l app.kubernetes.io/name=identity-lifecycle --all-containers --prefix --tail=-1 --max-log-requests=10 > "$d/logs-controller.log" 2>&1
  kubectl -n krateo-system logs -l app.kubernetes.io/name=identity-lifecycle --all-containers --prefix --previous --tail=-1 --max-log-requests=10 >> "$d/logs-controller.log" 2>/dev/null
  for p in $(kubectl -n krateo-system get pods -o name 2>/dev/null | grep -v identity-lifecycle); do kubectl -n krateo-system logs "$p" --all-containers --tail=-1 >> "$d/logs-other.log" 2>/dev/null; done
  kubectl get events -A -o json > "$d/events.json" 2>/dev/null
  kubectl -n "$NS" get accountinvitations -o json 2>/dev/null | jq '[.items[] | {name: .metadata.name, status}]' > "$d/status.json" 2>/dev/null
  kubectl -n "$NS" get accountinvitations -o json 2>/dev/null | jq -r '.items[] | .status.conditions[]? | .message' > "$d/messages.txt" 2>/dev/null
  for p in $(kubectl -n krateo-system get pods -l app.kubernetes.io/name=identity-lifecycle -o name 2>/dev/null); do
    kubectl get --raw "/api/v1/namespaces/krateo-system/pods/${p#pod/}:8080/proxy/metrics" >> "$d/metrics.txt" 2>/dev/null
  done
  kubectl -n obs exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines > "$d/audit.json"
}

# =====================================================================================================================
# The upgrade arm: the feature off changes nothing on an upgrade from an earlier release (UPGRADE_FROM).
# =====================================================================================================================
# =====================================================================================================================
# The upgrade arm: the whole stack with an earlier release of identity-lifecycle RUNNING (its image, its CRDs), requests in it, then this tree's
# CRDs, chart and image over it, the feature off, then on, then off again.

# released_image <chart dir>: "<repository> <tag>" the release's values name (the chart's appVersion when the tag is empty).
released_image() {
  python3 -I - "$1" <<'PYEOF'
import sys, yaml
v = yaml.safe_load(open(sys.argv[1] + "/values.yaml")); c = yaml.safe_load(open(sys.argv[1] + "/Chart.yaml"))
i = v.get("image") or {}
print(i.get("repository") or "", str(i.get("tag") or c.get("appVersion") or ""))
PYEOF
}
# The access requests of the fixtures. A request is filed straight in the namespace (the steps hack/e2e-accessrequest.sh takes in "7. bypassing the
# intake": the same kind of object, Pending, no stamp), approved by a decider through the gate (its step 8), the person sets the password from the
# mail and signs in (its step 15). The intake is not needed for any of it.
gen_ar() { cat <<EOF
{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "AccessRequest", "metadata": {"name": "$1", "namespace": "$NS"},
 "spec": {"firstName": "E2E", "lastName": "$1", "email": "$2", "company": "E2E", "country": "IT", "username": "$1",
          "useCase": "upgrade test", "consentProcessing": true, "source": "portal", "decision": "Pending"}}
EOF
}
ar_make() { # ar_make <username> <email>: filed Pending (the policies may still be coming up: tried for a minute)
  local i o; note_addr "$2"
  for i in $(seq 1 10); do o=$(gen_ar "$1" "$2" | kubectl create -f - 2>&1) && return 0; sleep 6; done
  echo "      $(redact <<<"$o" | head -c 300)"; return 1
}
ar_approve() { kubectl -n "$NS" "${ADMIN[@]}" patch accessrequest "$1" --type merge -p '{"spec":{"decision":"Approved"}}' >/dev/null 2>&1; }
ar_phase() { kubectl -n "$NS" get accessrequest "$1" -o jsonpath='{.status.phase}' 2>/dev/null || echo ERR; }
ar_to_mail() { # ar_to_mail <user>: filed, approved, the account made, the mail sent (phase EmailQueued): the waiting state
  local u=$1 m=$1@e2e.example.com
  ar_make "$u" "$m" && pass "request $u is filed (Pending, straight in $NS)" || die "request $u was not admitted"
  ar_approve "$u" && pass "request $u is approved by a decider ($(printf '%s ' "${ADMIN[@]}"))" || die "approval of $u refused"
  await 240 "request $u reaches EmailQueued" EmailQueued ar_phase "$u"
  await 60 "the mail to $u arrives, exactly one" 1 mails "$m"
  expect "$(kcusers "$u")" 1 "the account $u exists in Keycloak"
}
ar_to_signed_in() { # ar_to_signed_in <user>: the person sets the password from the mail and signs in; the request says Onboarded
  local u=$1 m=$1@e2e.example.com pw; pw=$(pw_for "$1")
  set_password_from_mail "$m" "$pw" && pass "$u set the password through the link in the mail" || fail "$u: the action pages did not complete"
  expect "$(clientconfig "$u")" never "authn holds no credential for $u before the first sign-in"
  signin "$u" "$pw"; expect "$SIGNIN" ok "$u signs in through Keycloak and authn"
  await 60 "authn wrote the credential for $u" signed-in clientconfig "$u"
  await 240 "request $u reaches Onboarded" Onboarded ar_phase "$u"
}
# What an upgrade must not change about a request and its account, one text per request; the rest of the status is kept apart (a status field may
# legitimately move: it is printed, never hidden, and does not decide).
ar_strict() {
  local u=$1 id o
  o=$(kubectl -n "$NS" get accessrequest "$u" -o json 2>&1) || { echo "ERR request unreadable"; return 1; }
  jq -S '{uid: .metadata.uid, spec, annotations: (.metadata.annotations // {}), finalizers: (.metadata.finalizers // []), phase: .status.phase,
          keycloakUserId: .status.keycloakUserId, decidedBy: .status.decidedBy, ready: [.status.conditions[]? | select(.type == "Ready") | {status, reason}]}' <<<"$o"
  id=$(kcuid "$u")
  if [ -n "$id" ] && [ "$id" != ERR ]; then
    echo "account: $(kcget "$id" '[.id, .username, .email, .firstName, .lastName, .enabled, .emailVerified, ((.requiredActions // []) | sort | join(","))] | @tsv')"
    echo "attributes: $(kcget "$id" '.attributes // {} | tojson')"
    echo "groups: $(kcgroups "$id")"
  else echo "ERR account unreadable or absent"; fi
  echo "memberships: $(kubectl -n "$NS" get groupmembership -o json | jq -c "[.items[] | select(.spec.username == \"$u\") | {name: .metadata.name, uid: .metadata.uid, phase: .status.phase}] | sort_by(.name)")"
  echo "mails: $(mails "$u@e2e.example.com")"
}
ar_status() { kubectl -n "$NS" get accessrequest "$1" -o json 2>/dev/null | jq -S '.status | walk(if type == "object" then del(.lastTransitionTime) else . end)'; }
ar_snap() { local t=$1 u; shift; for u in "$@"; do ar_strict "$u" > "$W/ar-$t-$u.strict" 2>&1; ar_status "$u" > "$W/ar-$t-$u.status" 2>&1; done; }
ar_same() { # ar_same <tag A> <tag B> <label> <users...>
  local a=$1 b=$2 l=$3 u; shift 3
  for u in "$@"; do
    if grep -q '^ERR' "$W/ar-$a-$u.strict" "$W/ar-$b-$u.strict" || [ ! -s "$W/ar-$a-$u.strict" ]; then fail "$l: $u: a snapshot could not be read (a failed read is not 'unchanged')"; continue; fi
    if diff "$W/ar-$a-$u.strict" "$W/ar-$b-$u.strict" > "$W/ar-d.txt"; then
      pass "$l: $u: spec, annotations, finalizers, phase, Ready, the account, its groups, the memberships and the mail count are unchanged"
    else fail "$l: $u changed:"; redact < "$W/ar-d.txt" | head -20 | sed 's/^/        /'; fi
    if diff "$W/ar-$a-$u.status" "$W/ar-$b-$u.status" > "$W/ar-d.txt"; then echo "      info: $u: the whole status is identical"
    else echo "      info: $u: status fields that moved (lastTransitionTime apart):"; redact < "$W/ar-d.txt" | head -14 | sed 's/^/        /'; fi
  done
}
# The controller's pods (not the terminating ones): "name <TAB> image <TAB> imageID <TAB> restarts <TAB> ready".
ctrl_pods() {
  local sel; sel=$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o json 2>/dev/null | jq -r '.spec.selector.matchLabels | to_entries | map("\(.key)=\(.value)") | join(",")') || return 1
  [ -n "$sel" ] || return 1
  kubectl -n krateo-system get pods -l "$sel" -o json 2>/dev/null | jq -r '.items[] | select(.metadata.deletionTimestamp == null) | .status.containerStatuses[0] as $c
    | [.metadata.name, .spec.containers[0].image, ($c.imageID // ""), ($c.restartCount // 0), (($c.ready // false) | tostring)] | @tsv'
}
ctrl_log() { local p; p=$(ctrl_pods | head -1 | cut -f1); [ -n "$p" ] && kubectl -n krateo-system logs "$p" --tail=-1 2>&1; }
BAD_LOG='forbidden|no matches for kind|no kind is registered|failed to (get informer|wait for|list|watch)|failed to get restmapping|could not find the requested resource|unable to (retrieve|get|list)|failed to (watch|list)|panic:|not sync'
log_bad() { grep -ciE -- "$BAD_LOG"; }
check_ctrl_log() { # check_ctrl_log <label>
  local l=$1 log n; log=$(ctrl_log)
  grep -q 'AccessRequest controller enabled' <<<"$log" && pass "$l: the log is the controller's own (it says the AccessRequest controller is enabled; $(wc -l <<<"$log" | tr -d ' ') lines)" \
    || fail "$l: the controller's log does not hold its start line ($(wc -l <<<"$log" | tr -d ' ') lines)"
  n=$(log_bad <<<"$log"); expect "$n" 0 "$l: no 'forbidden', no 'no matches for kind', no missing informer or CRD error in the log"
  [ "$n" = 0 ] || { grep -iE -- "$BAD_LOG" <<<"$log" | head -6 | redact | sed 's/^/        /'; }
}
# check_roll <label> <image the pod must run> <image id the pod must NOT have, or empty> <seconds it must stay as it is>
check_roll() {
  local l=$1 want=$2 old=$3 hold=$4 rows n name img iid rc rdy i r
  ctrl_ready && pass "$l: the rollout is complete" || fail "$l: the rollout did not complete"
  rows=$(ctrl_pods); n=$(grep -c . <<<"$rows"); expect "$n" 1 "$l: exactly one controller pod is running"
  IFS=$'\t' read -r name img iid rc rdy <<<"$rows"
  if [ "$img" = "$want" ]; then pass "$l: the pod runs the image $want"
  else fail "$l: the pod runs '$img', not $want: everything after this would say nothing about this tree"; diagnose; leak_search; exit 1; fi
  expect "$rdy/$rc" "true/0" "$l: the pod is Ready with 0 restarts"
  if [ -n "$old" ]; then [ -n "$iid" ] && [ "$iid" != "$old" ] && pass "$l: the pod's image id differs from the one before it ($iid; before: $old)" || fail "$l: the pod's image id is '$iid', the one before was '$old'"; fi
  if [ -n "${IMAGE_ID:-}" ]; then
    case "$iid" in *"${IMAGE_ID#sha256:}"*) pass "$l: the pod's image id is the id of the image built from this tree";; *) echo "      info: the pod's image id '$iid' does not contain the built image's id '${IMAGE_ID#sha256:}' (the runtime may name it differently); the image reference and the change of id above are what decide";; esac
  fi
  for i in $(seq 1 $((hold / 10))); do
    sleep 10; r=$(ctrl_pods | cut -f1,4,5)
    [ "$r" = "$(printf '%s\t0\ttrue' "$name")" ] || { fail "$l: after $((i * 10)) s the pod is '$r' (want $name, 0 restarts, ready)"; return 1; }
  done
  pass "$l: the same pod stayed Ready with 0 restarts for ${hold} s"
}
invite_mismatch() { gen_invitation "$1" "$2" | jq '.spec.username = "other"' | kubectl create -f - 2>&1; }

open_state() { echo "$(pr "$1")/fin=$(fins "$1")/enabled=$(kcget "$2" .enabled)/mails=$(mails "$3")"; }   # open_state <invitation> <account id> <address>
del_state() { echo "$(inv_state "$1")/del=$(ij "$1" '(.metadata.deletionTimestamp // "") != ""')/fin=$(fins "$1")/acct=$(kc_state "$2")/enabled=$(kcget "$2" .enabled)/mails=$(mails "$3")"; }
# feature_switch <on|off> <label>: the chart of this tree with accountInvitation on or off, this tree's image, and the pod rolled and looked at.
feature_switch() {
  collect "before-$(printf %s "$2" | tr -c 'a-z0-9' '-')"
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-$1.yaml" > "$W/log" 2>&1 && pass "$2: the chart with accountInvitation $1 is installed" || die "$2: $(tail -5 "$W/log")"
  if [ "$1" = on ]; then
    for p in namespacedmutatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation-address; do
      await 120 "$2: $p is ready" true sh -c "kubectl -n $NS get $p -o jsonpath='{.status.conditionStatus.ready}'"
    done
  fi
  check_roll "$2" "$IMAGE" "" 20
  check_ctrl_log "$2"
}
# upgrade_values: writes il-off.yaml and il-on.yaml in $W for the upgrade and checks that both name this tree's image. START_RELEASED is empty for them on
# purpose: with it gen_il_values names the released image, and the upgrade would keep the old controller. Returns 1 when a file names another image.
upgrade_values() {
  local f
  START_RELEASED="" AI_ON=0 gen_il_values > "$W/il-off.yaml"; START_RELEASED="" AI_ON=1 gen_il_values > "$W/il-on.yaml"
  for f in il-off il-on; do
    [ "$(python3 -I -c 'import yaml,sys; i=yaml.safe_load(open(sys.argv[1]))["image"]; print("%s:%s" % (i["repository"], i["tag"]))' "$W/$f.yaml")" = "$IMAGE" ] || return 1
  done
}
# upg_vars: the people of the upgrade arm: access requests (AR_*), invitations (U*) and their addresses. upg_people lists name and address of everyone,
# strangers included; no two may share either (an account made for one would make the other UsernameTaken).
upg_vars() {
  AR_DONE=e2e-upg-done AR_OPEN=e2e-upg-open AR_NEW=e2e-upg-new UA=e2e-upg-ada UO=e2e-upg-wait UOFF=e2e-upg-off UC=e2e-upg-carry UF=e2e-upg-failed UN=e2e-upg-none
  UAM=upg-ada@e2e.example.com UOM=upg-wait@e2e.example.com UCM=upg-carry@e2e.example.com UFM=$UF@e2e.example.com UNM=upg-none@e2e.example.com UOFFM=off@e2e.example.com UOFFDM=off-d@e2e.example.com
}
upg_people() {
  printf '%s\t%s\n' "$AR_DONE" "$AR_DONE@e2e.example.com" "$AR_OPEN" "$AR_OPEN@e2e.example.com" "$AR_NEW" "$AR_NEW@e2e.example.com" "$UA" "$UAM" "$UO" "$UOM" "$UC" "$UCM" "$UF" "$UFM" "$UN" "$UNM" \
    "$UOFF" "$UOFFM" "$UOFF-d" "$UOFFDM" e2e-str-upg-a str-upg-a@e2e.example.com e2e-str-upg-b str-upg-b@e2e.example.com
}
# readme_cmd [file]: the shell block that follows "This lists the invitations the controller still has to finish" in the README. Returns 1 when there is none.
readme_cmd() {
  python3 -I - "${1:-$ROOT/README.md}" <<'PYEOF'
import re, sys
t = open(sys.argv[1]).read()
i = t.find("This lists the invitations the controller still has to finish")
if i < 0: sys.exit(1)
m = re.search(r"```(?:sh|bash)?\n(.*?)\n```", t[i:], re.S)
if not m or not m.group(1).strip(): sys.exit(1)
print(m.group(1))
PYEOF
}
# readme_names: the names the README's own command lists (the command is taken from the README text, not written here), sorted, comma separated. A command
# that is not found, does not run or prints a line that is not namespace, name, phase is a failure (it prints ERR), never an empty list.
readme_names() {
  local cmd out
  cmd=$(readme_cmd) || { echo ERR; return 1; }
  out=$(bash -o pipefail -c "$cmd" 2>/dev/null) || { echo ERR; return 1; }
  [ -z "$out" ] || [ "$(awk -F'\t' 'NF != 3' <<<"$out" | wc -l | tr -d ' ')" = 0 ] || { echo ERR; return 1; }
  awk -F'\t' '{print $2}' <<<"$out" | grep . | sort | paste -sd, - || true
}
arm_upgrade_off() {
  START_RELEASED=1; LEAK_NAME=e2e-upg-ada; LEAK_MIN_STATUSES=2; LEAK_MIN_IDS=2; LEAK_MIN_MSGS=2; LEAK_MIN_ADDRS=5
  : "${IMAGE:?the controller image built from this tree}"
  local AR_DONE AR_OPEN AR_NEW UA UO UOFF UC UF UN UAM UOM UCM UFM UNM UOFFM UOFFDM
  upg_vars
  setup_stack; control_arm; smoke_stop && return 0
  local rows name img iid rc rdy ONLOG UAID UOID UCID UFID UAPW out i B0 BC UCPW

  step "U1. the stack is up and release $UPGRADE_FROM of identity-lifecycle is what runs"
  expect "$(helm -n krateo-system list -o json | jq -r '[.[] | select(.name == "il" or .name == "il-crds") | .name + "=" + .chart] | sort | join(",")')" \
    "il-crds=identity-lifecycle-crds-$UPGRADE_FROM,il=identity-lifecycle-$UPGRADE_FROM" "helm holds the published charts at $UPGRADE_FROM"
  ctrl_ready && pass "the released controller's rollout is complete" || fail "the released controller did not roll out"
  rows=$(ctrl_pods); expect "$(grep -c . <<<"$rows")" 1 "one released controller pod runs"
  IFS=$'\t' read -r name img iid rc rdy <<<"$rows"
  expect "$img" "$REL_REPO:$REL_TAG" "the pod runs the image the released chart names ($REL_REPO:$REL_TAG)"
  expect "$rdy/$rc" "true/0" "the released controller is Ready with 0 restarts"
  OLD_IID=$iid; echo "      info: the released pod's image id: $OLD_IID"
  [ -n "$OLD_IID" ] && pass "the released pod reports an image id (the control for 'the id changed' below)" || fail "the released pod reports no image id"
  echo "      info: error-like lines in the released controller's log: $(ctrl_log | log_bad)"
  printf 'ok line\nError: forbidden: User cannot list\nno matches for kind "X" in version "v1"\n' | log_bad | grep -qx 2 && pass "control: the log scan finds the two error lines among three sample lines" || fail "control: the log scan is blind"
  # What the chart owns, normalised: the chart's own version, the image and the checksums are meant to change.
  mansnap() { helm get manifest "$1" -n krateo-system | manifest_content; kubectl -n krateo-system get role,rolebinding,clusterrole,clusterrolebinding -o name 2>/dev/null | grep -i 'identity-lifecycle'; }
  mansnap il > "$W/before.txt"
  [ "$(wc -l < "$W/before.txt")" -gt 100 ] && pass "the release's manifest was read ($(wc -l < "$W/before.txt") lines)" || die "the released manifest is too short to compare"
  # The invitation CRD is in every release from 0.21.0 on; the start versions before it have none.
  if from_ge 0.21.0; then WANT_NOTFOUND=0 WORD="has the"; else WANT_NOTFOUND=1 WORD="has no"; fi
  expect "$(kubectl get crd accountinvitations.identity.krateo.io -o name 2>&1 | grep -c NotFound)" "$WANT_NOTFOUND" "release $UPGRADE_FROM $WORD AccountInvitation CRD"

  step "U2. before the upgrade, on release $UPGRADE_FROM: one request completed up to the signed-in person, one still open"
  ar_to_mail "$AR_DONE"; ar_to_signed_in "$AR_DONE"
  ar_to_mail "$AR_OPEN"
  holds 20 "the open request stays EmailQueued while nobody signs in" EmailQueued ar_phase "$AR_OPEN"
  ar_snap pre0 "$AR_DONE" "$AR_OPEN"; sleep 20; ar_snap pre "$AR_DONE" "$AR_OPEN"
  ar_same pre0 pre "control: two snapshots 20 s apart on the released controller" "$AR_DONE" "$AR_OPEN"
  diff -q "$W/ar-pre-$AR_DONE.strict" "$W/ar-pre-$AR_OPEN.strict" >/dev/null && fail "control: the comparison cannot tell the finished request from the open one" || pass "control: the comparison tells the finished request from the open one"
  expect "$(ar_phase "$AR_DONE")/$(ar_phase "$AR_OPEN")" "Onboarded/EmailQueued" "before the upgrade: the first request is Onboarded, the second EmailQueued"
  expect "$(mails "$AR_DONE@e2e.example.com")/$(mails "$AR_OPEN@e2e.example.com")" "1/1" "before the upgrade: one mail each"

  step "U3. the upgrade: the CRD chart of this tree, then its chart and the image built from it, accountInvitation off"
  upgrade_values || die "the values of the upgrade do not name this tree's image: the upgrade would keep the released controller"
  pass "the values of the upgrade (feature off and on) name this tree's image ($IMAGE)"
  collect before-upgrade
  helm upgrade il-crds "$W/identity-lifecycle-crds" -n krateo-system --wait > "$W/log" 2>&1 && pass "the CRD chart of this tree is installed over release $UPGRADE_FROM's" || die "crds upgrade: $(tail -5 "$W/log")"
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-off.yaml" > "$W/log" 2>&1 && pass "the chart of this tree is installed over it, accountInvitation off" || die "chart upgrade: $(tail -5 "$W/log")"
  mansnap il > "$W/after.txt"
  diff "$W/before.txt" "$W/after.txt" > "$W/diff.txt"; local rc=$?
  [ "$rc" -le 1 ] || die "diff failed"
  read -r KNOWN UNEXPLAINED <<<"$(split_known_diff "$W/diff.txt")"
  if [ "$rc" = 0 ]; then pass "nothing but the version, the image and the checksums changed in what the chart owns"
  elif [ "$UNEXPLAINED" = 0 ] && [ "$KNOWN" -gt 0 ]; then
    pass "nothing of the invitation feature changed in what the chart owns; the only other change is the known difference from other merged work (below)"
    echo "      info: known difference from other merged work, not this feature: the access-request controller's IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS is now rendered with its default (VERIFY_EMAIL,UPDATE_PASSWORD), the GroupMembership controller has a label and the verb patch, IDENTITY_LIFECYCLE_GLOBAL_RECONCILE_RATE is rendered with its default (30), and the pod has 60 s to stop:"; grep '^[<>]' "$W/diff.txt" | sed 's/^/        /'
  else fail "the upgrade changed more than the version, the image and the known difference ($UNEXPLAINED line(s) unexplained)"; head -30 "$W/diff.txt" | redact; fi
  expect "$(kubectl get crd accountinvitations.identity.krateo.io -o name 2>/dev/null)" "customresourcedefinition.apiextensions.k8s.io/accountinvitations.identity.krateo.io" "the AccountInvitation CRD is the one new thing"
  expect "$(kubectl -n "$NS" get namespacedvalidatingpolicies,namespacedmutatingpolicies -o name 2>/dev/null | grep -c account-invitation)" 0 "no invitation policy exists"
  expect "$(kubectl -n "$NS" get role,rolebinding,configmap -o name 2>/dev/null | grep -c -E 'account-invitation|invitation-groups')" 0 "no invitation role, binding or ConfigMap exists"
  expect "$(kubectl get clusterrole -o name 2>/dev/null | grep -c 'accountinvitations')" 0 "no invitation ClusterRole exists"
  expect "$(kubectl get clusterrole,role -A -o json | jq '[.items[] | select(.metadata.name | test("identity-lifecycle")) | .rules[]? | select((.resources // []) | any(test("accountinvitations")))] | length')" 0 "no identity-lifecycle rule names accountinvitations"
  # The control: the same reading does see the feature when it is on, so a zero above cannot be a blind reading.
  helm template il "$W/identity-lifecycle" -n krateo-system -f "$W/il-off.yaml" --set accessRequest.authn.usernameCheckCRDVerified=true --set accessRequest.authn.usernameReserve.crdVerified=true --set accountInvitation.enabled=true --set 'accountInvitation.allowedGroups={/a}' > "$W/on.yaml" 2>"$W/on.err"
  n=$(grep -c 'account-invitation' "$W/on.yaml"); [ "$n" -ge 1 ] && pass "control: the render with the feature on holds invitation objects ($n lines)" || { fail "control: the feature-on render holds no invitation object: $(head -c 300 "$W/on.err")"; }
  helm get manifest il -n krateo-system | manifest_content > "$W/live.txt"
  [ "$(grep -c 'account-invitation' "$W/live.txt")" = 0 ] && pass "the installed manifest has no invitation object" || fail "the installed manifest holds invitation objects"
  check_roll "after the upgrade, feature off" "$IMAGE" "$OLD_IID" 60
  check_ctrl_log "after the upgrade, feature off"
  expect "$(ctrl_log | grep -c 'AccountInvitation controller enabled')" 0 "the controller does not start the invitation controller (the feature is off)"
  ar_snap post-upgrade "$AR_DONE" "$AR_OPEN"
  ar_same pre post-upgrade "after the upgrade" "$AR_DONE" "$AR_OPEN"
  ar_to_signed_in "$AR_OPEN"
  expect "$(ar_phase "$AR_DONE")/$(ar_phase "$AR_OPEN")" "Onboarded/Onboarded" "both earlier requests are Onboarded: the open one finished under the new controller"
  ar_to_mail "$AR_NEW"; ar_to_signed_in "$AR_NEW"
  ar_snap post2 "$AR_DONE" "$AR_OPEN" "$AR_NEW"

  step "U4. with the feature off, an AccountInvitation made anyway (information from the chart and the code: no policy, no role, no controller acts on it)"
  kubectl -n "$NS" get role,rolebinding -o name 2>/dev/null | grep -i 'invitation' >/dev/null && fail "an invitation role exists with the feature off" || pass "no invitation role or binding exists in $NS"
  refused "a decider is refused: the chart grants the right to invite only when the feature is on" 'forbidden' invite "$UOFF-d" "$UOFFDM"
  refused "the CRD itself still holds: metadata.name must be the username" 'metadata.name must be the username' invite_mismatch "$UOFF" "$UOFFM"
  note_addr "$UOFFM"
  out=$(gen_invitation "$UOFF" "$UOFFM" | kubectl create -f - 2>&1) && pass "a cluster administrator's invitation is admitted by the CRD alone" || fail "the invitation was refused: $(redact <<<"$out" | head -c 300)"
  expect "$(ij "$UOFF" '.metadata.annotations["access.krateo.io/invited-by"] // "none"')" none "nothing stamps the inviting person (the stamping policy exists only with the feature on)"
  holds 40 "nothing writes a status for 40 s (no controller acts on it)" none phase "$UOFF"
  expect "$(fins "$UOFF")" 0 "no finalizer is put on it"
  expect "$(mails "$UOFFM")/$(kcusers "$UOFF")" "0/0" "no mail was sent and no account was made"
  echo "      info: with the feature off an AccountInvitation can be created by anyone the cluster's own RBAC lets (an administrator); it is stored as it was written, unstamped, unvalidated against the groups, and left alone."
  echo "      info: the object $UOFF is kept for the next step: what the controller does with it once the feature is switched on"

  step "U5. the feature is switched on over the same release (this tree's image)"
  collect before-on
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-on.yaml" > "$W/log" 2>&1 && pass "the chart with accountInvitation on is installed over the one with it off" || die "switching on: $(tail -5 "$W/log")"
  for p in namespacedmutatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation-address; do
    await 120 "$p is ready" true sh -c "kubectl -n $NS get $p -o jsonpath='{.status.conditionStatus.ready}'"
  done
  check_roll "feature on" "$IMAGE" "" 30
  check_ctrl_log "feature on"
  ONLOG=$(ctrl_log); grep -q 'AccountInvitation controller enabled' <<<"$ONLOG" && pass "the controller started the invitation controller" || fail "the controller's log does not say the invitation controller is enabled"
  await 120 "$UOFF, made while the feature was off, is picked up and refused as not attributed" Failed/NotAttributed pr "$UOFF"
  holds 30 "and it stays so" Failed/NotAttributed pr "$UOFF"
  expect "$(px_count kc "$UOFF")/$(px_count authn "$UOFF")" "0/0" "no request mentions it at Keycloak or at authn (recorded by the proxy)"
  expect "$(mails "$UOFFM")/$(kcusers "$UOFF")/$(fins "$UOFF")" "0/0/0" "it made no account, sent no mail and holds no finalizer"
  snap_live; kubectl -n "$NS" delete accountinvitation "$UOFF" --wait=false >/dev/null 2>&1; await 30 "it can be deleted at once" gone inv_state "$UOFF"
  out=$(invite "$UA" "$UAM" "[\"$ALLOWED\"]") && pass "an administrator's invitation is admitted ($UA, group $ALLOWED; the chart's own role lets a decider invite)" || die "the invitation is refused: $(redact <<<"$out" | head -c 300)"
  expect "$(ij "$UA" '.metadata.annotations["access.krateo.io/invited-by"]')" e2e-admin "the policy stamped the inviting person"
  await 150 "$UA reaches MailSent" MailSent phase "$UA" || { diagnose; leak_search; exit 1; }
  UAID=$(kcuid "$UA"); [ -n "$UAID" ] && [ "$UAID" != ERR ] && pass "the account exists in Keycloak" || die "no account for $UA"
  expect "$(kcgroups "$UAID")" "$ALLOWED" "the account is in the invited group"
  await 60 "the mail arrives, exactly one" 1 mails "$UAM"
  UAPW=$(pw_for "$UA")
  set_password_from_mail "$UAM" "$UAPW" && pass "the person set the password through the link in the mail" || fail "the action pages did not complete"
  signin "$UA" "$UAPW"; expect "$SIGNIN" ok "the person signs in through Keycloak and authn"
  await 30 "authn wrote the credential" signed-in clientconfig "$UA"
  groups_in_token "$UA" "the groups are in the token at the first sign-in (the invited group, and no other Keycloak group)"
  await 150 "the invitation reaches SignedIn" SignedIn phase "$UA"
  expect "$(rready "$UA")" True "Ready is True once signed in"
  await 60 "the finalizer is off after the first sign-in" 0 fins "$UA"
  out=$(invite "$UO" "$UOM" "[\"$ALLOWED\"]") && pass "a second invitation ($UO) is admitted; it is left waiting" || die "the invitation $UO is refused: $(redact <<<"$out" | head -c 300)"
  await 150 "$UO reaches MailSent" MailSent phase "$UO" || { diagnose; leak_search; exit 1; }
  UOID=$(kcuid "$UO"); [ -n "$UOID" ] && [ "$UOID" != ERR ] && pass "its account exists in Keycloak" || die "no account for $UO"
  await 60 "its mail arrives, exactly one" 1 mails "$UOM"
  expect "$(fins "$UO")" 1 "it holds the finalizer (the control for the next step)"
  out=$(invite "$UC" "$UCM" "[\"$ALLOWED\"]") && pass "a third invitation ($UC) is admitted; it stays open across the switching" || die "the invitation $UC is refused: $(redact <<<"$out" | head -c 300)"
  await 150 "$UC reaches MailSent" MailSent phase "$UC" || { diagnose; leak_search; exit 1; }
  UCID=$(kcuid "$UC"); [ -n "$UCID" ] && [ "$UCID" != ERR ] && pass "its account exists in Keycloak" || die "no account for $UC"
  await 60 "its mail arrives, exactly one" 1 mails "$UCM"
  # a Failed invitation whose account exists (it holds the finalizer) and a Failed one without an account (it does not): what the README's list must and must not name
  # With an account, a group that is missing only makes the invitation wait (Creating/GroupNotFound); it fails for good when the group is not allowed any more.
  # So $UF is invited into $SUB, which is protected afterwards ($ALLOWED above it, the group of the others, stays allowed), and then the list is put back.
  out=$(invite "$UF" "$UFM" "[\"$SUB\"]") && pass "an invitation into $SUB ($UF) is admitted" || die "the invitation $UF is refused: $(redact <<<"$out" | head -c 300)"
  await 150 "$UF reaches MailSent" MailSent phase "$UF" || { diagnose; leak_search; exit 1; }
  UFID=$(kcuid "$UF"); [ -n "$UFID" ] && [ "$UFID" != ERR ] || die "no account for $UF"
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-on.yaml" --set-json "accountInvitation.protectedGroups=[\"$PROT\",\"$SUB\"]" > "$W/log" 2>&1 && pass "$SUB is protected now" || die "protecting $SUB: $(tail -5 "$W/log")"
  ctrl_ready
  await 200 "$UF fails: its group is not allowed any more" Failed/GroupNotAllowed pr "$UF" || { diagnose; leak_search; exit 1; }
  expect "$(fins "$UF")/$(kc_state "$UFID")/$(kcget "$UFID" .enabled)" "1/exists/false" "$UF: Failed, still holds the finalizer, its account exists and is disabled"
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-on.yaml" > "$W/log" 2>&1 && pass "the chart's lists are put back" || die "restore: $(tail -5 "$W/log")"
  ctrl_ready
  expect "$(pr "$UO") $(pr "$UC")" "MailSent/Available MailSent/Available" "control: the two waiting invitations are not touched by it"
  out=$(invite "$UN" "$UNM" "[\"$GHOST\"]") && pass "an invitation into a group that does not exist is admitted ($UN)" || die "the invitation $UN is refused: $(redact <<<"$out" | head -c 300)"
  await 150 "$UN fails (the group is not in the realm)" Failed phase "$UN" || { diagnose; leak_search; exit 1; }
  expect "$(fins "$UN")/$(kcusers "$UN")" "0/0" "$UN: Failed, no finalizer, no account"
  stranger_make upg
  ar_snap on "$AR_DONE" "$AR_OPEN" "$AR_NEW"
  ar_same post2 on "with the feature on" "$AR_DONE" "$AR_OPEN" "$AR_NEW"
  collect after-on

  step "U6. the feature is switched off while $UO and $UC wait in MailSent: nothing moves, and a decider cannot touch them"
  snap_live
  B0=$(open_state "$UO" "$UOID" "$UOM"); BC=$(open_state "$UC" "$UCID" "$UCM")
  readme_cmd >/dev/null && pass "the README has the listing command (taken from its text, run as written)" || { fail "the README has no listing command after 'This lists the invitations the controller still has to finish'"; }
  WANT3="$UC,$UF,$UO"; WANT2="$UC,$UF"; SORTED3=$(tr ',' '\n' <<<"$WANT3" | sort | paste -sd, -); SORTED2=$(tr ',' '\n' <<<"$WANT2" | sort | paste -sd, -)
  expect "$(readme_names)" "$SORTED3" "the README's list, before the switch: exactly the invitations that hold the finalizer ($UO and $UC waiting, $UF failed with its account); not $UA (signed in) and not $UN (failed, no account)"
  case "$B0" in MailSent/*/fin=1/enabled=true/mails=1) pass "before: $UO is MailSent, holds its finalizer, its account is enabled and one mail was sent";; *) fail "before: $UO is '$B0'";; esac
  case "$BC" in MailSent/*/fin=1/enabled=true/mails=1) pass "before: $UC is the same";; *) fail "before: $UC is '$BC'";; esac
  feature_switch off "feature off"
  expect "$(readme_names)" "$SORTED3" "the README's list, after the switch off: the same three"
  expect "$(ctrl_log | grep -c 'AccountInvitation controller enabled')" 0 "the controller no longer starts the invitation controller (control: the log of the pod before did say so)"
  expect "$(kubectl -n "$NS" get namespacedvalidatingpolicies,namespacedmutatingpolicies -o name 2>/dev/null | grep -c account-invitation)/$(kubectl -n "$NS" get role -o name 2>/dev/null | grep -c invitation)" "0/0" "no invitation policy and no invitation role is left"
  holds 45 "$UO: phase, finalizer, account (enabled) and mail count are unchanged for 45 s" "$B0" open_state "$UO" "$UOID" "$UOM"
  holds 10 "$UC: the same" "$BC" open_state "$UC" "$UCID" "$UCM"
  expect "$(kubectl auth can-i delete accountinvitations -n "$NS" --as e2e-admin --as-group admins 2>&1 | head -1)" no "a decider may not delete an invitation now (can-i)"
  refused "a decider's delete is refused" 'forbidden' kubectl -n "$NS" --as e2e-admin --as-group admins delete accountinvitation "$UO" --wait=false
  expect "$(inv_state "$UO")" present "control: the refused delete left the object"
  snap_live; kubectl -n "$NS" delete accountinvitation "$UO" --wait=false >/dev/null 2>&1 && pass "a cluster administrator's delete is accepted"  || fail "the administrator's delete was refused"
  expect "$(readme_names)" "$SORTED3" "the README's list, after the delete: still the same three ($UO waits Terminating)"
  DEL_WANT="present/del=true/fin=1/acct=exists/enabled=true/mails=1"
  holds 40 "after the delete: deletionTimestamp set, the object still there with its finalizer, the account unchanged and no new mail (40 s)" "$DEL_WANT" del_state "$UO" "$UOID" "$UOM"
  holds 6 "$UC (not deleted) is still as it was" "$BC" open_state "$UC" "$UCID" "$UCM"

  step "U6b. the feature is switched on again: the pending deletion finishes, and only that account goes"
  feature_switch on "feature on again"
  await 200 "$UO is gone (the finalizer was taken off)" gone inv_state "$UO"
  wd_account "$UOID" "$UO" "$UO"
  expect "$(readme_names)" "$SORTED2" "the README's list, after the withdrawal finished: $UC and $UF only"
  stranger_check upg "after the switching and the withdrawal"
  await 90 "exactly one audit record user.delete for $UO" 1 audit_count "$UO" '^user\.delete$'
  sleep 20; expect "$(audit_count "$UO" '^user\.delete$')" 1 "and still exactly one 20 s later"
  expect "$(open_state "$UC" "$UCID" "$UCM")" "$BC" "$UC, open beside it, is untouched by that withdrawal"

  step "U6c. off and on again with no deletion in between: $UC carries on, the person signs in, nobody gets a second mail"
  collect before-carry
  feature_switch off "feature off (second time)"
  holds 20 "$UC is unchanged while the feature is off" "$BC" open_state "$UC" "$UCID" "$UCM"
  feature_switch on "feature on (second time)"
  holds 60 "$UC is unchanged after switching on: still MailSent, one mail, no second one because of the switching" "$BC" open_state "$UC" "$UCID" "$UCM"
  UCPW=$(pw_for "$UC")
  set_password_from_mail "$UCM" "$UCPW" && pass "the person set the password through the link of the first mail" || fail "$UC: the action pages did not complete"
  signin "$UC" "$UCPW"; expect "$SIGNIN" ok "the person signs in through Keycloak and authn"
  await 30 "authn wrote the credential" signed-in clientconfig "$UC"
  groups_in_token "$UC" "the groups are in the token at the first sign-in"
  await 150 "$UC reaches SignedIn" SignedIn phase "$UC"
  await 60 "its finalizer is off" 0 fins "$UC"
  expect "$(mails "$UCM")" 1 "still exactly one mail to the person, after all the switching"
  ar_snap final "$AR_DONE" "$AR_OPEN" "$AR_NEW"
  ar_same on final "after all the switching" "$AR_DONE" "$AR_OPEN" "$AR_NEW"
  expect "$(readme_names)" "$UF" "the README's list at the end: only $UF (Failed, its account exists)"
  withdraw "$UF"; await 200 "$UF is deleted" gone inv_state "$UF"; wd_account "$UFID" "$UF" "$UF (deleting it deletes the account it made)"
  withdraw "$UN"; await 60 "$UN is deleted" gone inv_state "$UN"
  expect "$(readme_names)" "" "the README's list is empty at the very end (a read that fails would say ERR, not empty)"

  leak_search
}

# realm_inventory <rendered realm>: every object the realm chart renders is either applied by this harness (through the admin API, where a controller would
# have done it) or listed here as left out, with the reason. A kind or a client that is neither ends the set-up: the realm under test must not silently
# lack something the chart renders. Prints one line per kind; returns 1 on a kind or client nobody has accounted for.
realm_inventory() {
  python3 -I - "$1" "${PORTAL_CLIENT_ID:-krateo-portal}" <<'PYEOF'
import collections, sys, yaml
APPLIED = {
    "KeycloakRealm": "created from the chart's spec (password policy, brute force, sessions, themes, events, attributes)",
    "KeycloakGroup": "created", "KeycloakUserProfile": "applied",
    "KeycloakClient": "created, except the clients listed below",
    "KeycloakServiceAccountRoleMapping": "applied", "KeycloakClientDefaultClientScope": "applied",
    "KeycloakAuthenticationFlow": "created", "KeycloakAuthenticationExecution": "created in the chart's flows, or adopted in Keycloak's own flows (the reset flow)",
    "KeycloakRequiredAction": "applied", "KeycloakClientFlowBinding": "applied", "KeycloakRealmFlowBinding": "applied",
    "OIDCConfig": "applied as authn's own OIDCConfig (the allowed groups and the step-up come from it)",
}
LEFT = {
    "ExternalSecret": "makes the identity-lifecycle client's secret with External Secrets Operator, which this cluster does not run; the harness sets a secret of its own",
    "Password": "the generator for that secret",
    "KeycloakClientScope": "the scope of the IDE client for MCP agents, which no test here uses",
    "KeycloakClientScopeProtocolMapper": "the mappers of that scope",
    "KeycloakClientOptionalClientScope": "gives that scope to the IDE client",
}
LEFT_CLIENTS = {"krateo-ide": "the client of MCP agents; nothing here signs in with it"}
APPLIED_CLIENTS = {"identity-lifecycle", sys.argv[2], "krateo-email-actions"}
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
count = collections.Counter(d["kind"] for d in docs)
bad = 0
for k in sorted(count):
    if k in APPLIED: print("  applied   %-48s x%-3d %s" % (k, count[k], APPLIED[k]))
    elif k in LEFT: print("  left out  %-48s x%-3d %s" % (k, count[k], LEFT[k]))
    elif k.endswith("Configuration"): print("  left out  %-48s x%-3d the connection settings of the controllers that would apply the objects; there are none here" % (k, count[k]))
    else: print("  UNKNOWN   %-48s x%-3d nothing applies it and nothing says why not" % (k, count[k])); bad += 1
for d in docs:
    if d["kind"] != "KeycloakClient": continue
    c = d["spec"]["clientId"]
    if c in APPLIED_CLIENTS: print("  applied   client %s" % c)
    elif c in LEFT_CLIENTS: print("  left out  client %-40s %s" % (c, LEFT_CLIENTS[c]))
    else: print("  UNKNOWN   client %s: nothing applies it and nothing says why not" % c); bad += 1
sys.exit(1 if bad else 0)
PYEOF
}

# stepup_plan <rendered realm>: the realm chart's authentication objects as one operation per line (tab separated): the flows, then each execution or
# sub-flow with its requirement and configuration in the chart's order, the executions the chart sets in Keycloak's own flows (adopt: found there, not
# created), the required actions, the clients' flow bindings and the realm's. The chart's objects are for keycloak-config-kog; this harness has no such
# controllers, so the same settings are written through the admin API.
stepup_plan() {
  python3 -I - "$1" <<'PYEOF'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
def row(*f): print("\t".join(str(x) for x in f))
mine = {d["spec"]["alias"] for d in docs if d["kind"] == "KeycloakAuthenticationFlow"}
while True:   # the sub-flows of the chart's flows, at any depth
    more = {d["spec"]["alias"] for d in docs if d["kind"] == "KeycloakAuthenticationExecution" and d["spec"].get("subFlow") and d["spec"]["flowAlias"] in mine} - mine
    if not more: break
    mine |= more
for d in docs:
    if d["kind"] == "KeycloakAuthenticationFlow": row("flow", d["spec"]["alias"], d["spec"].get("description", ""))
adopt = []
for d in docs:
    if d["kind"] != "KeycloakAuthenticationExecution": continue
    s = d["spec"]; req = s.get("requirement", "DISABLED"); cfg = json.dumps(s.get("config", {}), separators=(",", ":"))
    if s["flowAlias"] not in mine:
        adopt.append(("adopt", s["flowAlias"], "sub" if s.get("subFlow") else "exec", s["alias"] if s.get("subFlow") else s["provider"], req, s.get("configAlias", "-"), cfg))
    elif s.get("subFlow"): row("sub", s["flowAlias"], s["alias"], s.get("description", ""), req)
    else: row("exec", s["flowAlias"], s["provider"], req, s.get("configAlias", "-"), cfg)
for a in adopt: row(*a)
for d in docs:
    s = d["spec"]
    if d["kind"] == "KeycloakRequiredAction":
        row("action", s["alias"], s.get("name", s["alias"]), s.get("providerId", s["alias"]), str(s.get("enabled", True)).lower(), str(s.get("defaultAction", False)).lower(), s.get("priority", 0))
for d in docs:
    if d["kind"] == "KeycloakClientFlowBinding": row("bind", d["spec"]["clientId"], d["spec"]["type"], d["spec"]["flowAlias"])
for d in docs:
    if d["kind"] == "KeycloakRealmFlowBinding": row("rbind", d["spec"]["type"], d["spec"]["flowAlias"])
PYEOF
}
# flow_expect <rendered realm> <flow alias>: what Keycloak must list for that flow, one line per entry, in order: level, requirement, the provider (or
# flow:<alias> for a sub-flow), and the configuration as sorted JSON (- for none). The chart's own order (its priorities) decides the order.
flow_expect() {
  python3 -I - "$1" "$2" <<'PYEOF'
import json, sys, yaml
docs = [d["spec"] for d in yaml.safe_load_all(open(sys.argv[1])) if d and d["kind"] == "KeycloakAuthenticationExecution"]
def walk(alias, level):
    kids = sorted([s for s in docs if s["flowAlias"] == alias], key=lambda s: s.get("priority", 0))
    for s in kids:
        if s.get("subFlow"):
            print("%d\t%s\tflow:%s\t-" % (level, s.get("requirement", "DISABLED"), s["alias"])); walk(s["alias"], level + 1)
        else:
            print("%d\t%s\t%s\t%s" % (level, s.get("requirement", "DISABLED"), s["provider"], json.dumps(s["config"], sort_keys=True, separators=(",", ":")) if s.get("config") else "-"))
walk(sys.argv[2], 0)
PYEOF
}
# flow_actual <flow alias>: the same lines, read from Keycloak (a configuration is fetched by its id). Returns 1 when a read fails.
flow_actual() {
  local ex lv rq pv c cid
  ex=$(A "$KC/admin/realms/$REALM/authentication/flows/$(jq -rn --arg s "$1" '$s | @uri')/executions") || return 1
  jq -e 'type == "array"' <<<"$ex" >/dev/null || return 1
  while IFS=$'\t' read -r lv rq pv cid; do
    if [ "$cid" = - ]; then c=-; else c=$(A "$KC/admin/realms/$REALM/authentication/config/$cid" | jq -S -c '.config') || return 1; fi
    printf '%s\t%s\t%s\t%s\n' "$lv" "$rq" "$pv" "$c"
  done < <(jq -r '.[] | [(.level | tostring), .requirement, (if .authenticationFlow then "flow:" + .displayName else .providerId end), (.authenticationConfig // "-")] | @tsv' <<<"$ex")
}
# realm_readback: reads the realm back from Keycloak and compares it with the chart's render, one check each: the password policy, the brute-force settings,
# the sessions, the realm's browser flow, every flow the chart makes (entry by entry, with the configurations), the executions set in Keycloak's own flows
# (the reset flow), and every required action. Only what the render sets is compared. A read that fails is a failure, never a pass.
realm_readback() {
  local rj kj plan="$W/readback-plan.tsv" op a b c d e f x
  rj=$(chart_docs KeycloakRealm | jq -c .) && kj=$(A "$KC/admin/realms/$REALM") && jq -e 'type == "object"' <<<"$kj" >/dev/null || { fail "read back: the realm could not be read from Keycloak"; return 1; }
  rb_group() { # rb_group <label> <key>...: the keys the render sets, as Keycloak holds them
    local l=$1 ks; shift
    ks=$(jq -c --argjson all "$(printf '%s\n' "$@" | jq -R . | jq -sc .)" '. as $r | [$all[] | select(. as $k | $r | has($k))]' <<<"$rj")
    if [ "$ks" = "[]" ]; then echo "      info: the render sets no $l; nothing to compare"; return 0; fi
    expect "$(jq -S -c --argjson ks "$ks" 'with_entries(select(.key as $k | ($ks | index($k)) != null))' <<<"$kj")" "$(jq -S -c --argjson ks "$ks" 'with_entries(select(.key as $k | ($ks | index($k)) != null))' <<<"$rj")" "read back: the realm's $l are the render's ($ks)"
  }
  rb_group "password policy" passwordPolicy
  rb_group "brute-force settings" bruteForceProtected failureFactor waitIncrementSeconds maxFailureWaitSeconds permanentLockout minimumQuickLoginWaitSeconds quickLoginCheckMilliSeconds maxDeltaTimeSeconds maxTemporaryLockouts
  rb_group "session settings" accessTokenLifespan ssoSessionIdleTimeout ssoSessionMaxLifespan
  stepup_plan "$REALM_RENDERED" > "$plan" || { fail "read back: the plan could not be read from the render"; return 1; }
  while IFS=$'\t' read -r op a b c d e f; do
    case $op in
      rbind) [ "$a" = browser ] && expect "$(jq -r '.browserFlow' <<<"$kj")" "$b" "read back: the realm's browser flow is the render's ($b)";;
      flow) x=$(flow_actual "$a") || { fail "read back: the flow $a could not be read"; continue; }
            expect "$x" "$(flow_expect "$REALM_RENDERED" "$a")" "read back: the flow $a lists the render's entries in order, with their requirements and configurations ($(grep -c . <<<"$x") entries)";;
      adopt) x=$(flow_actual "$a") || { fail "read back: the flow $a could not be read"; continue; }
             local want=$d cfg=-; [ "$f" != "{}" ] && cfg=$(jq -S -c . <<<"$f")
             [ "$b" = sub ] && x=$(awk -F'\t' -v k="flow:$c" '$3 == k {print $2 "\t" $4}' <<<"$x") || x=$(awk -F'\t' -v k="$c" '$3 == k {print $2 "\t" $4}' <<<"$x")
             expect "$x" "$(printf '%s\t%s' "$want" "$cfg")" "read back: $b $c in Keycloak's flow '$a' is $want$([ "$cfg" = - ] || echo " with the render's configuration")";;
      action) x=$(A "$KC/admin/realms/$REALM/authentication/required-actions/$(jq -rn --arg s "$a" '$s | @uri')" | jq -r '[.enabled, .defaultAction] | @tsv') || { fail "read back: the required action $a could not be read"; continue; }
              expect "$x" "$(printf '%s\t%s' "$d" "$e")" "read back: the required action $a is enabled=$d, default=$e";;
    esac
  done < "$plan"
}
# stepup_apply: writes that plan into the realm. A failed call ends the set-up with what Keycloak said.
stepup_apply() {
  local op a b c d e f id plan="$W/stepup-plan.tsv" n=0 ex
  stepup_plan "$REALM_RENDERED" > "$plan" || die "the step-up plan could not be read from the realm chart's render"
  kc_post() { A_FAIL=--fail-with-body A -X POST "$KC/admin/realms/$REALM/$1" -d "$2" -o "$W/stepup-err" || { echo "      Keycloak said: $(head -c 300 "$W/stepup-err")"; return 1; }; }
  last_exec() { A "$KC/admin/realms/$REALM/authentication/flows/$1/executions" | jq -c '[.[] | select(.level == 0)] | last'; }
  set_req() { # set_req <flow alias> <requirement>: of the execution added last in that flow
    local x; x=$(last_exec "$1") && [ "$x" != null ] || return 1
    A -X PUT "$KC/admin/realms/$REALM/authentication/flows/$1/executions" -d "$(jq -c --arg r "$2" '.requirement = $r' <<<"$x")" -o /dev/null && printf %s "$(jq -r .id <<<"$x")" > "$W/stepup-last-id"
  }
  while IFS=$'\t' read -r op a b c d e f; do
    n=$((n+1))
    case $op in
      flow) kc_post authentication/flows "$(jq -nc --arg a "$a" --arg d "$b" '{alias: $a, description: $d, providerId: "basic-flow", topLevel: true, builtIn: false}')" || die "step-up flow $a";;
      sub) kc_post "authentication/flows/$a/executions/flow" "$(jq -nc --arg a "$b" --arg d "$c" '{alias: $a, type: "basic-flow", description: $d, provider: "registration-page-form"}')" \
             && set_req "$a" "$d" || die "step-up sub-flow $b in $a";;
      exec) kc_post "authentication/flows/$a/executions/execution" "$(jq -nc --arg p "$b" '{provider: $p}')" && set_req "$a" "$c" || die "step-up execution $b in $a"
            if [ "$d" != - ]; then id=$(cat "$W/stepup-last-id"); kc_post "authentication/executions/$id/config" "$(jq -nc --arg al "$d" --argjson cf "$e" '{alias: $al, config: $cf}')" || die "step-up configuration $d"; fi;;
      adopt) id=$(A "$KC/admin/realms/$REALM/authentication/flows/$(jq -rn --arg s "$a" '$s | @uri')/executions" | jq -c --arg b "$b" --arg k "$c" '[.[] | select(if $b == "sub" then (.authenticationFlow == true and .displayName == $k) else (.providerId == $k) end)][0] // empty') \
               && [ -n "$id" ] || die "the realm's own flow '$a' has no $b $c to adopt"
             A -X PUT "$KC/admin/realms/$REALM/authentication/flows/$(jq -rn --arg s "$a" '$s | @uri')/executions" -d "$(jq -c --arg r "$d" '.requirement = $r' <<<"$id")" -o /dev/null || die "requirement of $b $c in flow '$a'"
             if [ "$e" != - ]; then
               ex=$(jq -r '.authenticationConfig // empty' <<<"$id")
               if [ -n "$ex" ]; then A -X PUT "$KC/admin/realms/$REALM/authentication/config/$ex" -d "$(jq -nc --arg i "$ex" --arg al "$e" --argjson cf "$f" '{id: $i, alias: $al, config: $cf}')" -o /dev/null || die "configuration $e of $c"
               else kc_post "authentication/executions/$(jq -r .id <<<"$id")/config" "$(jq -nc --arg al "$e" --argjson cf "$f" '{alias: $al, config: $cf}')" || die "configuration $e of $c"; fi
             fi;;
      rbind) [ "$a" = browser ] || die "a realm flow binding of type $a is not supported by this harness"
             A "$KC/admin/realms/$REALM" | jq -c --arg f "$b" '.browserFlow = $f' > "$W/stepup-realm.json" && A -X PUT "$KC/admin/realms/$REALM" -d @"$W/stepup-realm.json" -o /dev/null || die "the realm's browser flow";;
      action) A -X PUT "$KC/admin/realms/$REALM/authentication/required-actions/$a" -d "$(jq -nc --arg a "$a" --arg n "$b" --arg p "$c" --argjson en "$d" --argjson df "$e" '{alias: $a, name: $n, providerId: $p, enabled: $en, defaultAction: $df}')" -o /dev/null || die "required action $a";;
      bind) id=$(A "$KC/admin/realms/$REALM/authentication/flows" | jq -r --arg a "$c" '[.[] | select(.alias == $a)][0].id // empty'); [ -n "$id" ] || die "step-up flow $c not found"
            ex=$(A "$KC/admin/realms/$REALM/clients?clientId=$a" | jq -r '.[0].id // empty'); [ -n "$ex" ] || die "client $a not found"
            A "$KC/admin/realms/$REALM/clients/$ex" | jq -c --arg t "$b" --arg f "$id" '.authenticationFlowBindingOverrides = ((.authenticationFlowBindingOverrides // {}) + {($t): $f})' > "$W/stepup-client.json" \
              && A -X PUT "$KC/admin/realms/$REALM/clients/$ex" -d @"$W/stepup-client.json" -o /dev/null || die "binding of $a to $c";;
    esac
  done < "$plan"
  [ "$n" -ge 5 ] && pass "the realm chart's step-up ladder is applied to Keycloak ($n operations: flows, executions, required action, the client's binding)" || die "the step-up plan holds $n operations"
  # read back: the portal client's browser flow is the ladder, and its level-2 sub-flow holds the code form
  local fid; fid=$(A "$KC/admin/realms/$REALM/clients?clientId=$(jq -r .clientId "$W/portal.json")" | jq -r '.[0].authenticationFlowBindingOverrides.browser // empty')
  expect "$(A "$KC/admin/realms/$REALM/authentication/flows" | jq -r --arg i "$fid" '[.[] | select(.id == $i)][0].alias // "none"')" "$(awk -F'\t' '$1=="bind"{print $4}' "$plan")" "read back: the portal client's browser flow is the chart's ladder"
  expect "$(A "$KC/admin/realms/$REALM" | jq -r '.attributes["acr.loa.map"] // "none"' | jq -c . 2>/dev/null)" "$(chart_docs KeycloakRealm | jq -c '.attributes["acr.loa.map"] | fromjson')" "read back: the realm's acr map is the chart's"
}
# =====================================================================================================================
setup_stack() {
  LIVE_SNAP=1
IMAGE="${IMAGE:?the controller image under test}"; : "${REALM_RENDERED:?}" "${AUTHN_CHARTS:?}" "${AUTHN_IMAGE_DIGEST:?}"

step "1. the mail sink, the audit sink and Keycloak"
kubectl create ns mail >/dev/null 2>&1; kubectl create ns obs >/dev/null 2>&1; kubectl create ns idp >/dev/null 2>&1
gen_mail | kubectl -n mail apply -f - >/dev/null
gen_obs | kubectl -n obs apply -f - >/dev/null
kubectl -n idp create secret generic kc-admin --from-literal=password="$ADMINPW" >/dev/null
gen_idp_a | kubectl -n idp apply -f - >/dev/null
for d in mail/mailpit obs/otel idp/keycloak; do
  kubectl -n "${d%/*}" rollout status "deploy/${d#*/}" --timeout=900s >/dev/null && pass "${d#*/} is up" || die "${d#*/} did not come up"
done
kubectl -n idp create configmap kcproxy --from-file=proxy.py="$ROOT/hack/e2e-proxy.py" >/dev/null
gen_idp_b | kubectl -n idp apply -f - >/dev/null
kubectl -n idp rollout status deploy/kcproxy --timeout=300s >/dev/null && pass "the recording proxy is up" || die "the proxy did not come up"
pf mail svc/mailpit 18025 8025; pf idp svc/keycloak 18180 8080; pf idp svc/kcproxy 18300 9000
await 60 "the mail sink answers" 200 sh -c "curl -s -o /dev/null -w '%{http_code}' $MP/api/v1/info"
await 60 "Keycloak answers" 200 sh -c "curl -s -o /dev/null -w '%{http_code}' --connect-to $KCH:127.0.0.1:18180 $KC/realms/master"

step "2. the realm chart's realm, groups and clients (from REALM_RENDERED); the groups this test needs; SMTP to the sink"
REALM_JSON=$(python3 -I - "$REALM_RENDERED" <<'PY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
realms = [d for d in docs if d.get("kind") == "KeycloakRealm"]
assert len(realms) == 1, "want one KeycloakRealm"
spec = dict(realms[0]["spec"]); spec.pop("configurationRef", None)
spec["smtpServer"] = {"host": "mailpit.mail.svc.cluster.local", "port": "1025", "from": "noreply@example.com",
                      "fromDisplayName": "E2E", "ssl": "false", "starttls": "false", "auth": "false"}
print(json.dumps(spec))
PY
) || die "the realm chart's KeycloakRealm"
REALM=$(jq -r .realm <<<"$REALM_JSON")
RGROUPS=$(chart_docs KeycloakGroup | jq -r .name)
grep -qx "${ALLOWED#/}" <<<"$RGROUPS" && pass "the realm chart renders group $ALLOWED, the one invitations may go into" || die "no group $ALLOWED in the realm chart: set ALLOWED_GROUP"
echo "      the realm chart's objects and what this harness does with each:"; realm_inventory "$REALM_RENDERED" && pass "every kind and client the realm chart renders is applied or deliberately left out (listed above, with the reason)" || die "the realm chart renders something this harness neither applies nor leaves out on purpose (see UNKNOWN above)"
# What the render is: a hardened realm (password policy, brute-force limits, session limits) and the realm's own browser flow with levels, or neither.
REALM_HARDENED=0; REALM_FLOW_ON=0
[ "$(jq -r '(.passwordPolicy // "") != "" and (.bruteForceProtected // false) == true and (.accessTokenLifespan // 0) > 0' <<<"$REALM_JSON")" = true ] && REALM_HARDENED=1
grep -q '^kind: KeycloakRealmFlowBinding$' "$REALM_RENDERED" && REALM_FLOW_ON=1
if [ -n "${REALM_FLOW:-}" ]; then expect "$REALM_FLOW_ON" "$REALM_FLOW" "REALM_FLOW=$REALM_FLOW agrees with the render (the realm's own browser flow is bound in it: $REALM_FLOW_ON)"; fi
[ "$REALM_HARDENED" = 0 ] || ARM_LABEL="$ARM_LABEL+hardened-realm$([ "$REALM_FLOW_ON" = 1 ] && echo "+realmflow" || echo "-norealmflow")"
echo "      the realm under test: hardened=$REALM_HARDENED, realm flow with levels=$REALM_FLOW_ON"
A -X POST "$KC/admin/realms" -d "$REALM_JSON" && pass "realm $REALM created as the chart renders it, mail to the sink" || die "realm"
for g in $RGROUPS; do A -X POST "$KC/admin/realms/$REALM/groups" -d "{\"name\":\"$g\"}" || fail "group $g"; done
chart_docs KeycloakUserProfile | jq 'del(.configurationRef, .realm)' > "$W/uprofile.json"
A -X PUT "$KC/admin/realms/$REALM/users/profile" -d @"$W/uprofile.json" -o /dev/null && pass "the chart's user profile is applied" || die "user profile"
mkgroup() { # mkgroup <path>: a group, or a subgroup of an existing one
  local parent=${1%/*} name=${1##*/} pid
  if [ -z "$parent" ]; then A -X POST "$KC/admin/realms/$REALM/groups" -d "{\"name\":\"$name\"}"
  else pid=$(kcgroupid "$parent"); [ -n "$pid" ] && A -X POST "$KC/admin/realms/$REALM/groups/$pid/children" -d "{\"name\":\"$name\"}"; fi
}
for g in "$SUB" "$PROT" "$OUTSIDE" "$OTHER" "$ALLOWED/admins"; do mkgroup "$g" && pass "group $g exists in the realm" || fail "group $g"; done
[ -n "$(kcgroupid "$SUB")" ] && [ -z "$(kcgroupid "$GHOST")" ] && pass "control: group $GHOST does not exist in the realm (while $SUB, made just before, is found)" || fail "$GHOST exists, or the group lookup does not work"
chart_docs KeycloakClient identity-lifecycle | jq -c . > "$W/ilc-raw.json"
ILC_SECRET_NAME=$(jq -r .clientSecretRef.name "$W/ilc-raw.json"); ILC_SECRET_KEY=$(jq -r .clientSecretRef.key "$W/ilc-raw.json")
jq --arg cs "$CS" 'del(.configurationRef, .realm, .clientSecretRef) + {secret: $cs}' "$W/ilc-raw.json" > "$W/ilc-client.json"
A -X POST "$KC/admin/realms/$REALM/clients" -d @"$W/ilc-client.json" -o /dev/null && pass "the chart's identity-lifecycle client is created" || die "identity-lifecycle client"
chart_docs KeycloakServiceAccountRoleMapping identity-lifecycle > "$W/ilc-roles.json" 2>/dev/null || die "the realm chart renders no role mapping for identity-lifecycle"
CID=$(A "$KC/admin/realms/$REALM/clients?clientId=identity-lifecycle" | jq -r '.[0].id'); SA=$(A "$KC/admin/realms/$REALM/clients/$CID/service-account-user" | jq -r .id)
RMID=$(A "$KC/admin/realms/$REALM/clients?clientId=$(jq -r .roleClientId "$W/ilc-roles.json")" | jq -r '.[0].id')
ROLES=$(for r in $(jq -r '.roles[]' "$W/ilc-roles.json"); do A "$KC/admin/realms/$REALM/clients/$RMID/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/$REALM/users/$SA/role-mappings/clients/$RMID" -d "$ROLES" && pass "the client holds the chart's realm-management roles" || die "client roles"
# Keycloak 26.8.2 and later answer 401 on the admin API unless a service client has the client scope kc-admin-api: the realm chart gives it to the
# controller's client as a default client scope, and the test takes it from the chart's render, never by hand.
ADMIN_SCOPE=kc-admin-api
add_default_scope() { # add_default_scope <client uuid> <scope name>
  local sid; sid=$(A "$KC/admin/realms/$REALM/client-scopes" | jq -r --arg n "$2" '[.[] | select(.name == $n)][0].id // empty')
  [ -n "$sid" ] || { echo "      the realm has no client scope $2"; return 1; }
  A -X PUT "$KC/admin/realms/$REALM/clients/$1/default-client-scopes/$sid" -o /dev/null
}
chart_docs KeycloakClientDefaultClientScope identity-lifecycle > "$W/ilc-scopes.json" 2>/dev/null || die "the realm chart renders no default client scope for identity-lifecycle (Keycloak 26.8.2 and later refuse the admin API without $ADMIN_SCOPE)"
for sc in $(jq -r .clientScope "$W/ilc-scopes.json"); do add_default_scope "$CID" "$sc" && pass "the chart's default client scope $sc is given to the identity-lifecycle client" || die "client scope $sc"; done
expect "$(A "$KC/admin/realms/$REALM/clients/$CID/default-client-scopes" | jq -r --arg n "$ADMIN_SCOPE" '[.[].name] | index($n) != null')" true "the identity-lifecycle client has the client scope $ADMIN_SCOPE"
WANT_ROLES=$(jq -nc --arg r "default-roles-$REALM" --arg c "$(jq -r .roleClientId "$W/ilc-roles.json")" --slurpfile m "$W/ilc-roles.json" '{realm: [$r], clients: {($c): ($m[0].roles | sort)}}')
GOT_ROLES=$(A "$KC/admin/realms/$REALM/users/$SA/role-mappings" | jq -c '{realm: ([(.realmMappings // [])[].name] | sort), clients: ((.clientMappings // {}) | with_entries(.value = ([.value.mappings[].name] | sort)))}')
expect "$(jq -S -c . <<<"$GOT_ROLES")" "$(jq -S -c . <<<"$WANT_ROLES")" "the client holds exactly the chart's roles and no more (the realm's default role only, plus the chart's realm-management roles)"
PORTAL_CLIENT_ID=${PORTAL_CLIENT_ID:-krateo-portal}
chart_docs KeycloakClient "$PORTAL_CLIENT_ID" | jq 'del(.configurationRef, .realm)' > "$W/portal.json" || die "no portal client in the realm chart"
A -X POST "$KC/admin/realms/$REALM/clients" -d @"$W/portal.json" -o /dev/null && pass "the realm chart's portal client is created" || die "portal client"
REDIR=$(jq -r '.redirectUris[0]' "$W/portal.json")
# The realm chart's step-up ladder, when its render holds one (stepUpLadder.enabled): the flow, its binding to the portal client, the acr map (in the realm).
STEPUP=""; grep -q '^kind: KeycloakAuthenticationFlow$' "$REALM_RENDERED" && STEPUP=1
[ -z "$STEPUP" ] || stepup_apply
# the e-mail landing client of the chart (the client the set-password links name), made the way the portal client is
chart_docs KeycloakClient krateo-email-actions | jq 'del(.configurationRef, .realm)' > "$W/emailclient.json" && A -X POST "$KC/admin/realms/$REALM/clients" -d @"$W/emailclient.json" -o /dev/null && pass "the chart's e-mail landing client is created" || die "e-mail landing client"
EMAIL_CID=$(jq -r '.clientId' "$W/emailclient.json"); EMAIL_RURI=$(jq -r '.redirectUris[0] // empty' "$W/emailclient.json")
[ -n "$EMAIL_CID" ] && [ -n "$EMAIL_RURI" ] && pass "the landing client of the chart is $EMAIL_CID and its first redirect address is read from the render" || die "the chart's landing client has no client id or no redirect address"
[ "$EMAIL_RURI" != "$REDIR" ] && pass "the landing address is not the sign-in callback of the portal client" || die "the landing address of the chart is the sign-in callback"
realm_readback
# The KOG's own client: the only writer of memberships.
A -X POST "$KC/admin/realms/$REALM/clients" -d "$(jq -nc --arg s "$KOGSEC" '{clientId:"e2e-kog",protocol:"openid-connect",publicClient:false,serviceAccountsEnabled:true,standardFlowEnabled:false,directAccessGrantsEnabled:false,secret:$s,attributes:{"access.token.lifespan":"10800"}}')" -o /dev/null \
  && pass "the KOG's own client is created" || die "the KOG's client"
KOG_SA=$(A "$KC/admin/realms/$REALM/clients/$(A "$KC/admin/realms/$REALM/clients?clientId=e2e-kog" | jq -r '.[0].id')/service-account-user" | jq -r .id)
KOG_ROLES=$(for r in manage-users view-users query-users query-groups view-realm; do A "$KC/admin/realms/$REALM/clients/$RMID/roles/$r"; done | jq -s -c .)
A -X POST "$KC/admin/realms/$REALM/users/$KOG_SA/role-mappings/clients/$RMID" -d "$KOG_ROLES" && pass "the KOG's client holds manage-users, view-users, query-users, query-groups, view-realm" || die "KOG roles"
KOG_CID=$(A "$KC/admin/realms/$REALM/clients?clientId=e2e-kog" | jq -r '.[0].id')
add_default_scope "$KOG_CID" "$ADMIN_SCOPE" && pass "the KOG's client has the client scope $ADMIN_SCOPE too" || die "the KOG's client scope"
selfcheck "the KOG's own client, straight to Keycloak" e2e-kog "$KOGSEC" "http://keycloak.idp.svc.cluster.local:8080"

step "3. Kyverno $KYVERNO_CHART_VERSION, the charts of this tree, authn $AUTHN_VERSION, the KOG"
kubectl create ns krateo-system >/dev/null 2>&1
net helm pull kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" --destination "$W" > "$W/log" 2>&1 \
  && helm install kyverno "$W/kyverno-$KYVERNO_CHART_VERSION.tgz" -n kyverno --create-namespace --wait --timeout 10m >> "$W/log" 2>&1 \
  && pass "kyverno installed" || die "kyverno: $(tail -5 "$W/log")"
for c in identity-lifecycle-crds identity-lifecycle; do cp -R "$ROOT/helm/$c" "$W/$c"; sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$W/$c/Chart.yaml" "$W/$c/values.yaml"; done
printf %s "$CS" | kubectl -n krateo-system create secret generic "$ILC_SECRET_NAME" --from-file="$ILC_SECRET_KEY"=/dev/stdin >/dev/null
IL_CRDS="$W/identity-lifecycle-crds"
if [ -n "${START_RELEASED:-}" ]; then
  # The upgrade arm starts from an earlier release: its CRDs and its chart, from the registry, anonymously.
  RELD="$W/released"
  for c in identity-lifecycle identity-lifecycle-crds; do net helm pull "oci://ghcr.io/krateo-platformops/charts/$c" --version "$UPGRADE_FROM" --untar --untardir "$RELD" > "$W/log" 2>&1 || die "cannot pull $c $UPGRADE_FROM: $(tail -3 "$W/log")"; done
  read -r REL_REPO REL_TAG <<<"$(released_image "$RELD/identity-lifecycle")"
  [ -n "$REL_REPO" ] && [ -n "$REL_TAG" ] && pass "release $UPGRADE_FROM runs the image $REL_REPO:$REL_TAG (read from its chart)" || die "release $UPGRADE_FROM names no image"
  IL_CRDS="$RELD/identity-lifecycle-crds"
fi
helm install il-crds "$IL_CRDS" -n krateo-system --wait > "$W/log" 2>&1 && pass "identity-lifecycle-crds installed" || die "crds: $(tail -5 "$W/log")"
helm install authn-crds "$AUTHN_CHARTS/authn-crds.tgz" -n krateo-system --wait > "$W/log" 2>&1 && pass "authn-crds installed" || die "authn-crds: $(tail -5 "$W/log")"
openssl genrsa 2048 2>/dev/null | kubectl -n krateo-system create secret generic authn-jwt-signing-key --from-file=private.pem=/dev/stdin >/dev/null && pass "authn's signing key (generated in the pipe)" || die "signing key"
gen_authn_values > "$W/authn-values.yaml"
helm install authn "$AUTHN_CHARTS/authn.tgz" -n krateo-system -f "$W/authn-values.yaml" --set "image.tag=$AUTHN_VERSION@$AUTHN_IMAGE_DIGEST" --wait --timeout 10m > "$W/log" 2>&1 \
  && pass "authn $AUTHN_VERSION installed" || die "authn: $(tail -5 "$W/log")"
pf krateo-system svc/authn 18192 8082; pf krateo-system svc/authn-internal 18190 8090
await 60 "authn answers" 200 sh -c "curl -s -o /dev/null -w '%{http_code}' $AUTHNP/strategies"
# The KOG: snowplow, oasgen, keycloak-config-kog (the membership kind only), with a token of its own client.
KOG_TOKEN=$(printf %s "$KOGSEC" | kubectl -n idp run kog-token --rm -i --quiet --restart=Never --image=curlimages/curl:8.11.1 --command -- \
  sh -c "read -r s; curl -sf http://$KCH/realms/$REALM/protocol/openid-connect/token -d grant_type=client_credentials -d client_id=e2e-kog --data-urlencode \"client_secret=\$s\"" | jq -r '.access_token // empty')
[ -n "$KOG_TOKEN" ] && pass "the KOG's bearer token (minted in the cluster, never printed)" || die "the KOG's token"
note_secret "$KOG_TOKEN"
printf %s "$KOG_TOKEN" | kubectl -n krateo-system create secret generic keycloak-admin-token --from-file=token=/dev/stdin >/dev/null \
  && printf %s "$KOG_TOKEN" | kubectl -n krateo-system create secret generic keycloak-admin-endpoint --from-literal=server-url="http://$KCH" --from-file=token=/dev/stdin >/dev/null \
  && pass "the KOG's Secrets" || die "KOG secrets"
unset KOG_TOKEN
KOGW="$W/kog"; mkdir -p "$KOGW"; P=oci://ghcr.io/krateo-platformops/charts
for c in "$P/oasgen-provider-crds --version $OASGEN_VERSION" "$P/oasgen-provider --version $OASGEN_VERSION" "$P/snowplow-crds --version $SNOWPLOW_VERSION" "$P/snowplow --version $SNOWPLOW_VERSION" \
  "oci://ghcr.io/krateo-blueprints/charts/keycloak-config-kog --version $KOG_VERSION"; do
  net helm pull $c --destination "$KOGW" > "$W/log" 2>&1 || die "pull $c: $(tail -3 "$W/log")"
done
helm install snowplow-crds "$KOGW/snowplow-crds-$SNOWPLOW_VERSION.tgz" -n krateo-system --wait > "$W/log" 2>&1 || die "snowplow-crds"
helm install snowplow "$KOGW/snowplow-$SNOWPLOW_VERSION.tgz" -n krateo-system --set service.type=ClusterIP --set resources.limits.cpu=2 --set resources.limits.memory=2Gi \
  --set resources.requests.cpu=500m --set resources.requests.memory=512Mi > "$W/log" 2>&1 || die "snowplow"
kubectl -n krateo-system rollout status deploy/snowplow --timeout=900s >/dev/null && pass "snowplow is up" || die "snowplow"
gen_oasgen_values > "$KOGW/oasgen-values.yaml"
helm install oasgen-provider-crds "$KOGW/oasgen-provider-crds-$OASGEN_VERSION.tgz" -n krateo-system --wait > "$W/log" 2>&1 || die "oasgen crds"
helm install oasgen-provider "$KOGW/oasgen-provider-$OASGEN_VERSION.tgz" -n krateo-system -f "$KOGW/oasgen-values.yaml" --wait --timeout 10m > "$W/log" 2>&1 || die "oasgen"
only_membership() { helm show values "$1" | python3 -I -c "
import sys, yaml
v = yaml.safe_load(sys.stdin)
print(' '.join('--set restDefinitions.%s.enabled=false' % k for k in v['restDefinitions'] if k != 'usergroupmembership'))"; }
# shellcheck disable=SC2046
helm install keycloak-config-kog "$KOGW/keycloak-config-kog-$KOG_VERSION.tgz" -n krateo-system $(only_membership "$KOGW/keycloak-config-kog-$KOG_VERSION.tgz") \
  --set keycloak.baseUrl="http://$KCH" --set auth.externalSecret.enabled=false --set "admission.allowedNamespaces={$NS}" > "$W/log" 2>&1 \
  && pass "keycloak-config-kog installed (membership kind only)" || die "KOG chart: $(tail -5 "$W/log")"
await 180 "every RestDefinition is Ready (and there is at least one)" 0 sh -c "kubectl -n krateo-system get restdefinition -o json | jq -r 'if (.items | length) == 0 then \"none\" else ([.items[] | select(([.status.conditions[]? | select(.type==\"Ready\")][0].status) != \"True\")] | length | tostring) end'"
gen_kog_config | kubectl apply -f - >/dev/null
[ -n "$ILC_SECRET_NAME" ] && [ "$ILC_SECRET_NAME" != null ] && [ -n "$ILC_SECRET_KEY" ] && [ "$ILC_SECRET_KEY" != null ] || die "the realm chart's identity-lifecycle client names no secret: name '$ILC_SECRET_NAME', key '$ILC_SECRET_KEY'"
proxy_selfcheck
if [ -z "${START_RELEASED:-}" ]; then
gen_il_values > "$W/il-values.yaml"
helm install il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" --wait --timeout 5m > "$W/log" 2>&1 && pass "identity-lifecycle installed with accountInvitation.enabled" || die "chart: $(tail -8 "$W/log") -- values lines 12-18 (no secret values): $(sed -n 12,18p "$W/il-values.yaml" | cut -c1-160)"
expect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "$IMAGE" "the controller runs the image under test"
for p in namespacedmutatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation-address; do
  await 120 "$p is ready" true sh -c "kubectl -n $NS get $p -o jsonpath='{.status.conditionStatus.ready}'"
done
gen_mapping_a | kubectl -n "$NS" apply -f - >/dev/null
else
  # Release $UPGRADE_FROM, with the values of this arm cut down to what its schema accepts, and its own image; the feature does not exist in it.
  AI_ON=0 gen_il_values > "$W/il-values.yaml"
  "$ROOT/hack/values-for-schema.sh" "$W/il-values.yaml" "$RELD/identity-lifecycle/values.schema.json" > "$W/il-values-released.yaml" 2>/dev/null \
    && pass "the values fit the schema of release $UPGRADE_FROM" || die "the values do not fit release $UPGRADE_FROM"
  helm install il "$RELD/identity-lifecycle" -n krateo-system -f "$W/il-values-released.yaml" --wait --timeout 5m > "$W/log" 2>&1 \
    && pass "release $UPGRADE_FROM installed and Ready" || die "released chart: $(tail -8 "$W/log")"
  expect "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath='{.spec.template.spec.containers[0].image}')" "$REL_REPO:$REL_TAG" "the controller runs the released image"
  await 180 "the access request policies are ready (and there are some)" true sh -c "kubectl -n $NS get namespacedvalidatingpolicies,namespacedmutatingpolicies -o json | jq -r '(.items | length) > 0 and ([.items[] | .status.conditionStatus.ready] | all(. == true))'"
fi
gen_mapping_b | kubectl apply -f - >/dev/null
[ $? -eq 0 ] && pass "authn's OIDCConfig keycloak" || die "OIDCConfig"

}

control_arm() {
# =====================================================================================================================
step "4. CONTROL arm (no controller needed): a person made through Keycloak's admin API, the same mail, a password, a sign-in, then a disabled account"
CTL=e2e-control; CTLMAIL=control@e2e.example.com
A -X POST "$KC/admin/realms/$REALM/users" -d "{\"username\":\"$CTL\",\"email\":\"$CTLMAIL\",\"firstName\":\"E2E\",\"lastName\":\"Control\",\"enabled\":true}" -o /dev/null && pass "control: account created directly" || die "control account"
CTLID=$(kcuid "$CTL"); [ -n "$CTLID" ] && [ "$CTLID" != ERR ] || die "control account not found"
A -X PUT "$KC/admin/realms/$REALM/users/$CTLID/groups/$(kcgroupid "$ALLOWED")" && pass "control: joined $ALLOWED" || fail "control group"
A -X PUT "$KC/admin/realms/$REALM/users/$CTLID/execute-actions-email?lifespan=3600" -d '["VERIFY_EMAIL","UPDATE_PASSWORD"]' -o /dev/null && pass "control: Keycloak accepted the execute-actions mail" || fail "control mail request"
await 60 "control: the mail arrives in the test mailbox" 1 mails "$CTLMAIL"
CTLPW=$(pw_for "$CTL")
set_password_from_mail "$CTLMAIL" "$CTLPW" && pass "control: the person set a password through the link in the mail" || fail "control: the action pages did not complete"
expect "$(kcget "$CTLID" '[.emailVerified, (.requiredActions | length)] | @tsv')" "$(printf 'true\t0')" "control: email verified and no action left"
signin "$CTL" "wrong-$CTLPW"; expect "$SIGNIN" badcreds "control: a wrong password is told as badcreds (not disabled, not network)"
signin "$CTL" "$CTLPW"; expect "$SIGNIN" ok "control: the sign-in through Keycloak and authn works"
await 30 "control: authn wrote the credential Secret" signed-in clientconfig "$CTL"
kcenable "$CTLID" false && pass "control: the account is disabled directly" || die "control: disable"
expect "$(kcget "$CTLID" .enabled)" false "control: Keycloak says the account is disabled"
signin "$CTL" "$CTLPW"; expect "$SIGNIN" disabled "control: the sign-in is refused because the account is disabled"
KC_LOCAL_PORT=18199 signin "$CTL" "$CTLPW"; expect "$SIGNIN" network "control: with Keycloak unreachable the helper says network, not disabled"
kcenable "$CTLID" true

}

canary() {
# =====================================================================================================================
step "5. the controller handles AccountInvitation at all (one early check)"
ADA=e2e-ada; ADAMAIL=ada@e2e.example.com
OUTP=$(invite "$ADA" "$ADAMAIL" "[\"$ALLOWED\"]") && pass "the invitation is admitted ($ADA, group $ALLOWED)" || { fail "the invitation is refused: $(redact <<<"$OUTP" | head -c 300)"; die "nothing else can run"; }
expect "$(ij "$ADA" '.metadata.annotations["access.krateo.io/invited-by"]')" e2e-admin "the admission policy stamps the inviting person"
for ((i = 0; i < CANARY_WAIT; i += 3)); do [ "$(phase "$ADA")" != none ] && [ "$(phase "$ADA")" != ERR ] && break; sleep 3; done
if [ "$(phase "$ADA")" = none ] || [ "$(phase "$ADA")" = ERR ]; then
  fail "the controller in this image does not act on AccountInvitation: no status after ${CANARY_WAIT}s (phase '$(phase "$ADA")')"
  for a in "the journey" "withdrawals" "name taken" "groups" "mail failure" "resend" "restarts" "no finalizer without an account" "namespace deletion" "the leak search"; do
    skip "$a: needs a controller that handles AccountInvitation"; done
  diagnose; return 1
fi
pass "the controller wrote a status on the first invitation (phase $(phase "$ADA"))"

}

core_rows() {
# =====================================================================================================================
step "6. the core journey: invite -> mail -> password from the mail -> sign in -> SignedIn"
await 150 "the invitation reaches MailSent" MailSent phase "$ADA"
ADAID=$(kcuid "$ADA"); [ -n "$ADAID" ] && [ "$ADAID" != ERR ] && pass "the account exists in Keycloak" || die "no account for $ADA"
expect "$(ij "$ADA" .status.keycloakUserId)" "$ADAID" "status.keycloakUserId is the account's id"
expect "$(kcget "$ADAID" '[.enabled, .email, .firstName, .lastName] | @tsv')" "$(printf 'true\t%s\tE2E\t%s' "$ADAMAIL" "$ADA")" "the account is enabled and carries the invitation's address and names"
expect "$(kcgroups "$ADAID")" "$ALLOWED" "the account is in the invited group"
await 60 "a GroupMembership for the person is Member" 1 sh -c "kubectl -n $NS get groupmembership -o json | jq '[.items[] | select(.spec.username == \"$ADA\" and .status.phase == \"Member\")] | length'"
await 60 "the mail arrives in the test mailbox, exactly one" 1 mails "$ADAMAIL"
holds 20 "still exactly one mail" 1 mails "$ADAMAIL"
expect "$(rready "$ADA")" True "Ready is True (a missing condition would count as not ready)"
ADASUBJ=$(mail_subject "$ADAMAIL"); ADABODY=$(mail_text "$ADAMAIL")
expect "$ADASUBJ" "Finish setting up your Krateo account" "the mail's subject is that of Krateo's e-mail theme (Keycloak's own would be 'Update Your Account')"
case "$ADABODY" in *"Account: $ADA"*) pass "the mail's text names the account ('Account: <name>', from Krateo's theme)";; *) fail "the mail's text has no 'Account: $ADA' line (first 200 characters: $(printf %s "$ADABODY" | head -c 200 | redact))";; esac
expect "$(ij "$ADA" '(.status.mailSentAt // "") != ""')" true "status.mailSentAt is set"
FIN=identity.krateo.io/account-invitation
expect "$(ij "$ADA" '(.metadata.finalizers // []) | join(",")')" "$FIN" "the invitation holds the finalizer $FIN once its account exists (the control for the checks below)"
ADAPW=$(pw_for "$ADA")
ADALINK=$(mail_link "$ADAMAIL"); ADACL=$(link_claims "$ADALINK")
echo "      info: the claims of the action token: $(jq -r 'keys | join(",")' <<<"$ADACL")"
expect "$(jq -r '.azp // empty' <<<"$ADACL")" "$EMAIL_CID" "the action token is issued for that client (claim azp)"
expect "$(jq -r '.reduri // empty' <<<"$ADACL")" "$EMAIL_RURI" "the action token carries the address of accessRequest.email.redirectUri (claim reduri)"
set_password_from_mail "$ADAMAIL" "$ADAPW" && pass "the person set the password through the link in the mail" || fail "the action pages did not complete"
landing_check "the first journey" "$EMAIL_RURI"
expect "$(kcget "$ADAID" '[.emailVerified, (.requiredActions | length)] | @tsv')" "$(printf 'true\t0')" "email verified, no action left"
holds 40 "setting a password is not a sign-in: the phase stays MailSent (a poll or two later)" MailSent phase "$ADA"
expect "$(clientconfig "$ADA")" never "authn holds no credential for the person yet"
signin "$ADA" "$ADAPW"; expect "$SIGNIN" ok "the person signs in through Keycloak and authn"
await 30 "authn wrote the credential" signed-in clientconfig "$ADA"
groups_in_token "$ADA" "the groups are in the token at the FIRST sign-in (authn's credential names the invited group, and no other Keycloak group)"
await 150 "the invitation reaches SignedIn (the controller looks every minute)" SignedIn phase "$ADA"
expect "$(rready "$ADA")" True "Ready is True once signed in"
expect "$(ij "$ADA" '(.status.signedInAt // "") != ""')" true "status.signedInAt is set"
await 60 "the finalizer is OFF after the first sign-in" 0 fins "$ADA"
expect "$(ge_ids "$ADA")" "$ADAID" "the person's GroupMembership carries the account's id (spec.expectedUserId = status.keycloakUserId)"
ge_check "after the core journey"
# The audit trail joins by uid from the invitation to the GroupMembership it made, and on to the record of the GroupMembership controller.
ADAUID=$(ij "$ADA" .metadata.uid)
GMU=$(gm_uids "$ADAUID")
[ -n "$GMU" ] && pass "the invitation made GroupMemberships (found by the invitation's uid)" || fail "no GroupMembership carries the invitation's uid"
await 60 "the join records with the invitation as cause name exactly its GroupMemberships (uid and kind GroupMembership)" "$(for u in $GMU; do echo "$u GroupMembership"; done | sort | paste -sd, -)" request_rows "$ADAUID"
for u in $GMU; do
  expect "$(audit_rows "$u" membership.join | grep -c ' KeycloakUserGroupMembership$' || true)" 1 "the GroupMembership $u has one record of its own that names the object the KOG joins with (the chain closes: invitation, GroupMembership, KOG object)"
done

# =====================================================================================================================
step "6c. the landing address: with both values empty (measured, not assumed), and with the sign-in callback as the address (Keycloak refuses it)"
il_values_with() { helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" "$@" > "$W/log" 2>&1 && ctrl_ready; }
# (i) both empty: the mail names no client and no address; what the last page offers is what Keycloak does by itself
il_values_with --set-string accessRequest.email.clientId= --set-string accessRequest.email.redirectUri= && pass "the chart is set with accessRequest.email.clientId and redirectUri both empty" || die "helm upgrade (empty): $(tail -5 "$W/log" | redact)"
LE=e2e-landempty; LEMAIL=landempty@e2e.example.com
invite "$LE" "$LEMAIL" "[\"$ALLOWED\"]" >/dev/null && pass "an invitation for $LE is admitted" || fail "the invitation for $LE was refused"
await 150 "the invitation reaches MailSent" MailSent phase "$LE"; await 60 "the mail arrives" 1 mails "$LEMAIL"
LELINK=$(mail_link "$LEMAIL"); LECL=$(link_claims "$LELINK")
expect "$(sed -nE 's/.*[?&]client_id=([^&]*).*/\1/p' <<<"$LELINK")" "" "with both empty the link in the mail names no client"
expect "$(jq -r '.reduri // empty' <<<"$LECL")" "" "with both empty the action token carries no redirect address"
set_password_from_mail "$LEMAIL" "$(pw_for "$LE")" && pass "the person set the password through the link (both empty)" || fail "the action pages did not complete (both empty)"
LEL=$(landing_links)
echo "      info: both empty: the last page is '$(grep -oE '<title>[^<]*' "$BD" | head -1 | cut -c8-80)' and leads to $(grep -c . <<<"$LEL") address(es): $(tr '\n' ' ' <<<"$LEL" | cut -c1-300)"
expect "$(grep -c -E "^${REDIR%%\?*}([?#].*)?\$" <<<"$LEL")" 0 "both empty: the last page does not offer the sign-in callback either"
withdraw "$LE"; await 150 "the invitation is gone" gone inv_state "$LE"
# (ii) the sign-in callback as the address, with the landing client: the callback is not one of that client's addresses, so Keycloak refuses the mail
il_values_with --set-string "accessRequest.email.redirectUri=$REDIR" && pass "the chart is set with the sign-in callback as accessRequest.email.redirectUri (and the landing client)" || die "helm upgrade (callback): $(tail -5 "$W/log" | redact)"
LC=e2e-landcb; LCMAIL=landcb@e2e.example.com
invite "$LC" "$LCMAIL" "[\"$ALLOWED\"]" >/dev/null && pass "an invitation for $LC is admitted"
await 150 "the invitation is Creating with reason MailFailed (Keycloak refused the address)" Creating/MailFailed pr "$LC"
echo "      info: what the invitation says: $(rmsg "$LC" | redact)"
expect "$(rready "$LC")" False "Ready is False while Keycloak refuses the landing address"
expect "$(rmsg "$LC" | grep -c -E '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+')" 0 "the message holds no address"
expect "$([ -n "$(rmsg "$LC")" ] && echo said || echo silent)" said "the message says something"
expect "$(mails "$LCMAIL")" 0 "no mail was sent"
il_values_with && pass "the chart's landing values are restored" || die "restore: $(tail -5 "$W/log" | redact)"
withdraw "$LC"; await 150 "the invitation is gone" gone inv_state "$LC"

# =====================================================================================================================
step "6b. authn admits only the groups of its own list: a person invited into a group that is not on it is refused at sign-in, and the invitation stays MailSent"
NL=e2e-notlisted; NLMAIL=notlisted@e2e.example.com
AUTHN_LIST=$(kubectl -n krateo-system get oidcconfigs.oidc.authn.krateo.io keycloak -o json | jq -c '.spec.allowedGroups // []')
expect "$(jq -r --arg a "${ALLOWED#/}" --arg s "${SUB##*/}" '((index($a) != null) and (index($s) == null)) | tostring' <<<"$AUTHN_LIST")" true "authn's list ($AUTHN_LIST) holds ${ALLOWED#/} and not ${SUB##*/} (the claim holds a group's own name, not its path)"
invite "$NL" "$NLMAIL" "[\"$SUB\"]" >/dev/null && pass "an invitation into $SUB (allowed for invitations, not on authn's list) is admitted" || fail "$NL refused"
await 150 "$NL reaches MailSent" MailSent phase "$NL"; await 60 "its mail arrives" 1 mails "$NLMAIL"
NLID=$(kcuid "$NL"); NLPW=$(pw_for "$NL")
set_password_from_mail "$NLMAIL" "$NLPW" && pass "the person set the password" || fail "$NL: the action pages did not complete"
signin "$NL" "$NLPW"
case "$SIGNIN" in authn:4*) pass "authn refuses the person ($SIGNIN): Keycloak let them in, the group is not on authn's list";; *) fail "the sign-in of a person outside authn's list ended as '$SIGNIN' (want a 4xx from authn)";; esac
expect "$(clientconfig "$NL")" never "authn holds no credential for the person"
holds 90 "the invitation stays MailSent (the controller looked more than once)" MailSent phase "$NL"
expect "$(kcget "$NLID" .enabled)" true "the account is untouched: enabled"
expect "$(kcgroups "$NLID")" "$SUB" "and in the invited group"
withdraw "$NL"; await 150 "the invitation is deleted" gone inv_state "$NL"; wd_account "$NLID" "$NL" "$NL (never signed in)"

# =====================================================================================================================
step "7. withdraw before the first sign-in: the account is deleted, its session and refresh token are refused, memberships gone, finalizer gone"
BOB=e2e-bob; BOBMAIL=bob@e2e.example.com
OUTP=$(invite "$BOB" "$BOBMAIL" "[\"$ALLOWED\", \"$SUB\"]") && pass "the invitation for $BOB is admitted" || die "invite $BOB: $OUTP"
await 150 "$BOB reaches MailSent" MailSent phase "$BOB"
BOBID=$(kcuid "$BOB"); BOBPW=$(pw_for "$BOB")
await 60 "the mail to $BOB arrives" 1 mails "$BOBMAIL"
set_password_from_mail "$BOBMAIL" "$BOBPW" && pass "$BOB set the password" || fail "$BOB's action pages did not complete"
expect "$(kc_login "$BOB" "$BOBPW")" ok "$BOB logs in to Keycloak (a session; no code is given to authn: not a sign-in)"
expect "$(kc_sso "$BOB")" code "control: before the withdrawal the person's cookie alone gets a code from Keycloak"
BOBTOK=$(kc_tokens "$BOB")
if [ "$BOBTOK" = 200 ]; then expect "$(kc_refresh "$BOB")" 200 "control: before the withdrawal the refresh token works"; else skip "refresh token control" "the token endpoint answered $BOBTOK to the code (a client that needs a secret?): only the cookie session is checked"; fi
expect "$(clientconfig "$BOB")" never "authn holds no credential for $BOB"
expect "$(kcgroups "$BOBID" | tr ',' '\n' | sort | paste -sd, -)" "$(printf '%s\n%s' "$ALLOWED" "$SUB" | sort | paste -sd, -)" "before: $BOB is in both groups"
[ "$(kcsessions "$BOBID")" -ge 1 ] 2>/dev/null && pass "before: $BOB has a Keycloak session ($(kcsessions "$BOBID"))" || fail "before: no session for $BOB (the control for 'sessions ended')"
[ "$(kubectl -n "$NS" get groupmembership -o json | jq "[.items[] | select(.spec.username == \"$BOB\")] | length")" -ge 1 ] && pass "before: GroupMembership objects exist for $BOB" || fail "before: no GroupMembership for $BOB"
expect "$(fins "$BOB")" 1 "before: the finalizer is there"
expect "$(kcusers "$BOB")" 1 "control: the lookup by name finds the account before the withdrawal"
BOB_MAILS=$(mails "$BOBMAIL")
BOBUID=$(ij "$BOB" .metadata.uid); BOBGMU=$(gm_uids "$BOBUID")
stranger_make bob
withdraw "$BOB"
watch_withdrawal "$BOB" "$BOBID" 150
await 30 "the invitation is gone (finalizer taken off)" gone inv_state "$BOB"
wd_account "$BOBID" "$BOB" "$BOB"
stranger_check bob "$BOB"
expect "$(kc_sso "$BOB")" login "the old session (cookie) gives no code any more: the person must log in again"
if [ "$BOBTOK" = 200 ]; then expect "$(kc_refresh "$BOB")" 400 "the old refresh token is refused"; fi
await 60 "no GroupMembership of $BOB is left" 0 sh -c "kubectl -n $NS get groupmembership -o json | jq '[.items[] | select(.spec.username == \"$BOB\")] | length'"
await 60 "the withdrawal left one membership.withdraw record for each GroupMembership it deleted, with the invitation as cause (uid and kind GroupMembership)" "$(for u in $BOBGMU; do echo "$u GroupMembership"; done | sort | paste -sd, -)" withdraw_rows "$BOBUID"
expect "$(preview_rows "$BOBUID")" "membership.request preview=false incomplete=false,membership.withdraw preview=false incomplete=false" "the records of the group memberships say that the namespace is not the preview sandbox, and name no gap"
signin "$BOB" "$BOBPW"; expect "$SIGNIN" badcreds "sign-in is refused: the account does not exist (reason: $SIGNIN)"
expect "$(clientconfig "$BOB")" never "authn still holds no credential for $BOB"
expect "$(mails "$BOBMAIL")" "$BOB_MAILS" "withdrawing sent no mail"

# =====================================================================================================================
step "7b. an old mail link is useless after the withdrawal; an address in an open invitation; the same name again"
DAN=e2e-dan; DANMAIL=dan@e2e.example.com
invite "$DAN" "$DANMAIL" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation for $DAN is admitted"
await 150 "$DAN reaches MailSent" MailSent phase "$DAN"; await 60 "the mail to $DAN arrives" 1 mails "$DANMAIL"
DANID=$(kcuid "$DAN"); DANLINK=$(mail_link "$DANMAIL"); [ -n "$DANLINK" ] && pass "the link of the mail is kept (never printed)" || fail "no link"
expect "$(link_form "$DANLINK")" form "control: before the withdrawal the link leads to the password form"
refused "an address that is in an open invitation is refused" 'EmailAlreadyUsed' invite e2e-erin "$DANMAIL" "[\"$ALLOWED\"]"
stranger_make dan
withdraw "$DAN"; watch_withdrawal "$DAN" "$DANID" 150; await 30 "the invitation is gone" gone inv_state "$DAN"
wd_account "$DANID" "$DAN" "$DAN"
stranger_check dan "$DAN"
expect "$(link_form "$DANLINK")" noform "after the withdrawal the OLD link leads to no password form"
# Row d, strict: the same username again, with the address corrected, goes all the way to SignedIn; the account is a new one.
DAN2MAIL=dan-corrected@e2e.example.com
invite "$DAN" "$DAN2MAIL" "[\"$ALLOWED\"]" >/dev/null && pass "the same username is invited again with a corrected address" || fail "the second invitation for $DAN was refused"
await 150 "the second invitation reaches MailSent" MailSent phase "$DAN"; await 60 "the mail to the corrected address arrives" 1 mails "$DAN2MAIL"
DAN2ID=$(kcuid "$DAN"); [ -n "$DAN2ID" ] && [ "$DAN2ID" != "$DANID" ] && pass "the new account has another id than the deleted one" || fail "new id '$DAN2ID' against old '$DANID'"
DANPW=$(pw_for "$DAN"); set_password_from_mail "$DAN2MAIL" "$DANPW" && pass "the person set the password" || fail "the action pages of the second invitation"
signin "$DAN" "$DANPW"; expect "$SIGNIN" ok "the person signs in"
await 150 "the second invitation reaches SignedIn" SignedIn phase "$DAN"
await 90 "exactly one audit record user.delete for $DAN (the first account's)" 1 audit_count "$DAN" '^user\.delete$'
withdraw "$DAN"; await 150 "the finished invitation can be deleted" gone inv_state "$DAN"
expect "$(kc_state "$DAN2ID")" exists "and the account of someone who signed in is kept"

# =====================================================================================================================
step "8. withdraw AFTER the first sign-in changes nothing about the account"
expect "$(fins "$ADA")" 0 "the finalizer is already off, so deleting changes nothing"
A_BEFORE="$(acct_hash "$ADAID") $(kcgroups "$ADAID") $(kcsessions "$ADAID") $(memberships "$ADA")"
withdraw "$ADA"
await 120 "the invitation is gone" gone inv_state "$ADA"
sleep 20
expect "$(kcget "$ADAID" .enabled)" true "the account is still enabled"
expect "$(acct_hash "$ADAID") $(kcgroups "$ADAID") $(kcsessions "$ADAID") $(memberships "$ADA")" "$A_BEFORE" "account, groups, sessions and memberships are exactly as before the deletion"
signin "$ADA" "$ADAPW"; expect "$SIGNIN" ok "the person can still sign in"
expect "$(clientconfig "$ADA")" signed-in "authn's credential is untouched"

# =====================================================================================================================
step "8b. withdraw while the person is signing in: only the outcomes the contract allows"
FAY=e2e-fay; FAYMAIL=fay@e2e.example.com
invite "$FAY" "$FAYMAIL" "[\"$ALLOWED\"]" >/dev/null; await 150 "$FAY reaches MailSent" MailSent phase "$FAY"; await 60 "the mail to $FAY arrives" 1 mails "$FAYMAIL"
FAYID=$(kcuid "$FAY"); FAYPW=$(pw_for "$FAY"); set_password_from_mail "$FAYMAIL" "$FAYPW" && pass "$FAY set the password" || fail "$FAY's action pages"
STOP_AT_CODE=1 signin "$FAY" "$FAYPW"; expect "$SIGNIN" code "Keycloak signed $FAY in and gave a code (not yet shown to authn)"
( curl -s -o /dev/null -w '%{http_code}' -H "X-Auth-Code: $CODE" -H "X-Code-Verifier: $VER" "$AUTHNP/oidc/login?name=keycloak" > "$W/race.st" ) & RACEPID=$!
withdraw "$FAY"
wait "$RACEPID"
await 150 "the invitation is gone" gone inv_state "$FAY"
case "$(kc_state "$FAYID")" in gone) FEN=gone;; exists) FEN=$(kcget "$FAYID" .enabled);; *) FEN=ERR;; esac
FCC=$(clientconfig "$FAY")
case "$FEN/$FCC" in
  true/signed-in)  pass "outcome: the sign-in came first; the account stays enabled (authn answered $(cat "$W/race.st"))";;
  gone/never)      pass "outcome: the withdrawal won; the account is gone and authn holds no credential (authn answered $(cat "$W/race.st"))";;
  false/signed-in) pass "outcome: the person signed in during the withdrawal; the account stays, disabled (authn answered $(cat "$W/race.st"))"
                   expect "$(kubectl -n "$NS" get events -o json | jq -r --arg n "$FAY" '[.items[] | select(.involvedObject.name == $n and .reason == "SignedInDuringWithdrawal")] | length')" 1 "and the event SignedInDuringWithdrawal says so";;
  *)               fail "outcome the contract does not allow: enabled=$FEN credential=$FCC (authn answered $(cat "$W/race.st"))";;
esac

retention_rows
}

# The period of the invitations (accountInvitation.retention.after). The shortest one is a day and it counts from the creation, which nobody can
# write, so no invitation gets past it here: what the controller does then (the unit tests have it) is done by the script with the controller's identity,
# and what the controller makes of such a deletion is looked at.
ret_due() { ij "$1" 'if .status.retention.dueAt then (.status.retention.dueAt | fromdateiso8601) - (.metadata.creationTimestamp | fromdateiso8601) else "none" end'; }
ret_link() { ij "$1" 'if .status.retention.linkValidUntil then (.status.retention.linkValidUntil | fromdateiso8601) - (.status.mailSentAt | fromdateiso8601) else "none" end'; }
ret_may() { kubectl auth can-i delete accountinvitations.identity.krateo.io -n "$NS" --as "$SAC" 2>/dev/null || true; }
ret_account() { echo "$(acct_hash "$1") $(kcgroups "$1") $(memberships "$2")"; }   # ret_account <user id> <username>
# ret_delete <name>: what a deletion of the retention writes and asks for: the start in the status, then the deletion. It does not say what goes with the
# invitation (status.retention.deletes), so the withdrawal has to find out from the real account whether it is in use.
ret_delete() {
  kubectl -n "$NS" get accountinvitation "$1" -o json | jq 'del(.metadata.managedFields) | .status.retention.startedAt = (now | floor | todateiso8601)' \
    | kubectl -n "$NS" --as "$SAC" replace --subresource=status -f - >/dev/null 2>"$W/log" \
    && kubectl -n "$NS" --as "$SAC" delete accountinvitation "$1" --wait=false >/dev/null 2>"$W/log"
}
retention_rows() {
# =====================================================================================================================
step "8c. the period of the invitations: the date, the link, and what the controller's own deletion leaves: a used account stays, an unused one goes"
RU=e2e-ret-used RN=e2e-ret-unused RP=e2e-ret-password RC=e2e-ret-usedx   # RC: a person with nearly the same name
for p in "$RU" "$RN" "$RP" "$RC"; do
  invite "$p" "$p@e2e.example.com" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation for $p is admitted" || fail "the invitation for $p is refused"
done
for p in "$RU" "$RN" "$RP" "$RC"; do await 150 "$p reaches MailSent" MailSent phase "$p"; await 60 "the mail to $p arrives" 1 mails "$p@e2e.example.com"; done
RUID=$(kcuid "$RU") RNID=$(kcuid "$RN") RPID=$(kcuid "$RP")
RUPW=$(pw_for "$RU"); set_password_from_mail "$RU@e2e.example.com" "$RUPW" && pass "$RU set the password" || fail "$RU's action pages"
set_password_from_mail "$RP@e2e.example.com" "$(pw_for "$RP")" && pass "$RP set a password and has not signed in" || fail "$RP's action pages"
signin "$RU" "$RUPW"; expect "$SIGNIN" ok "$RU signs in"; await 150 "$RU reaches SignedIn" SignedIn phase "$RU"
expect "$(ret_due "$RU")/$(ret_due "$RN")/$(ret_may)" none/none/no "with the period off no invitation has a date, and the controller may not delete one"
helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" --set accountInvitation.retention.after=720h > "$W/log" 2>&1 \
  && pass "the period is set to 30 days" || die "helm upgrade: $(tail -5 "$W/log")"
ctrl_ready; expect "$(ret_may)" yes "the controller may delete invitations now"
for p in "$RU" "$RN" "$RP" "$RC"; do await 120 "$p: the date is 30 days after its creation" 2592000 ret_due "$p"; done
expect "$(ret_link "$RU")/$(ret_link "$RN")" none/259200 "the link of $RN is valid for 72 hours from its mail, and $RU has none any more"
LINK_BEFORE=$(ij "$RC" .status.retention.linkValidUntil); ask_again accountinvitation "$RC" v1
await 300 "another mail goes to $RC" 2 mails "$RC@e2e.example.com"; await 60 "$RC is mailed again" MailSent/v1 ij "$RC" '"\(.status.phase)/\(.status.lastResend)"'
restart_ctrl && pass "the controller restarted (it looks at once)" || fail "the controller did not come back"
await 120 "$RC: the new link is valid for 72 hours from the new mail" 259200 ret_link "$RC"
[ "$(ij "$RC" .status.retention.linkValidUntil)" != "$LINK_BEFORE" ] && pass "$RC: that is another time than before" || fail "$RC: the time of the link did not change"
expect "$(ret_due "$RC")" 2592000 "$RC: the date did not move"
RCID=$(kcuid "$RC"); await 90 "$RC is in its group again" "$ALLOWED" kcgroups "$RCID"
RU_BEFORE=$(ret_account "$RUID" "$RU") RP_BEFORE=$(ret_account "$RPID" "$RP") RC_BEFORE=$(ret_account "$RCID" "$RC")
for p in "$RU" "$RN" "$RP"; do ret_delete "$p" && pass "$p: the controller's identity deletes the invitation" || fail "$p: $(redact < "$W/log" | head -c 300)"; done
for p in "$RU" "$RN" "$RP"; do await 240 "$p: the invitation is gone" gone inv_state "$p"; done
expect "$(ret_account "$RUID" "$RU")" "$RU_BEFORE" "$RU: the account, its group and its membership are as they were"
signin "$RU" "$RUPW"; expect "$SIGNIN" ok "$RU can still sign in"
wd_account "$RNID" "$RN" "$RN"
expect "$(ret_account "$RPID" "$RP")" "$RP_BEFORE" "$RP, whose account has a password: the account, its group and its membership are as they were"
expect "$(inv_state "$RC")" present "$RC: the invitation is there"
expect "$(ret_account "$RCID" "$RC")" "$RC_BEFORE" "$RC: the account, its group and its membership are as they were"
invite "$RU" "$RU-2@e2e.example.com" "[\"$ALLOWED\"]" >/dev/null && pass "the used invitation is created again" || fail "creating $RU again is refused"
await 150 "it fails: the username is taken" Failed/UsernameTaken pr "$RU"; expect "$(mails "$RU-2@e2e.example.com")/$(kcusers "$RU")" 0/1 "no mail, and still the one account"
helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" > "$W/log" 2>&1 && pass "the period is off again" || die "restore: $(tail -5 "$W/log")"
ctrl_ready; await 120 "$RC shows no date any more" none ret_due "$RC"
for p in "$RU" "$RC"; do withdraw "$p"; done
for p in "$RU" "$RC"; do await 200 "$p is withdrawn" gone inv_state "$p"; done
}

# gp_dropped <user id>: yes when the proxy recorded Keycloak's complete answer to the mail request of this account as dropped; no when not; ERR when unreadable
gp_dropped() { # gp_dropped <user id>: yes when the proxy recorded Keycloak's complete answer to the mail request of this account as dropped
  local o; o=$(px_status kc) || { echo ERR; return 1; }
  [ "$(grep -cE -- "PUT /admin/realms/$REALM/users/$1/execute-actions-email[^ ]* [0-9]+ dropped" <<<"$o" || true)" -ge 1 ] && echo yes || echo no
}

prep() { # prep <name> <groups json> <with-account yes|no|other>: the controller is down; the object, the account (with the invitation's UID, or with ANOTHER one for "other") and the finalizer exist
  local o; o=$(invite "$1" "$1@e2e.example.com" "$2") || { echo "      the invitation $1 was refused: $(redact <<<"$o" | head -c 300)"; return 1; }
  if [ "$3" = yes ] || [ "$3" = other ]; then
    local uid; uid=$(ij "$1" .metadata.uid); [ "$3" = other ] && uid=00000000-0000-4000-8000-000000000001
    A_FAIL=--fail-with-body A -X POST "$KC/admin/realms/$REALM/users" -d "{\"username\":\"$1\",\"email\":\"$1@e2e.example.com\",\"firstName\":\"E2E\",\"lastName\":\"x\",\"enabled\":true,\"attributes\":{\"krateo-access-request-uid\":[\"$uid\"]}}" -o "$W/prep-err" || { echo "      the account for $1 could not be made: $(head -c 300 "$W/prep-err" | redact)"; return 1; }
  fi
  ctrl_update "$1" '.metadata.finalizers = [$f]' --arg f "$FINALIZER"
}
rowprep() { # rowprep <name> <groups json> <mode> <pass text>: the controller down and the row's objects made; if that fails, the row alone fails and the controller comes back
  if ctrl_scale 0 && prep "$1" "$2" "$3"; then pass "$4"; return 0; fi
  fail "preparing $1 failed (see the line above); the row is skipped, the controller is brought back"
  ctrl_scale 1 >/dev/null 2>&1; withdraw "$1"; return 1
}
# ge_ids <username>: the distinct spec.expectedUserId values of the person's GroupMemberships ("none" for a membership that has none), comma separated.
ge_ids() { kubectl -n "$NS" get groupmembership -o json | jq -r --arg u "$1" '[.items[] | select(.spec.username == $u) | (.spec.expectedUserId // "none")] | unique | join(",")'; }
# ge_calc <invitations json> <groupmemberships json>: "<memberships of an existing invitation> <of them without the invitation's own account id>". A membership
# is the invitation's when its username is the invitation's name; it must carry exactly status.keycloakUserId (an empty one is a mismatch, never a pass).
ge_calc() {
  jq -rn --argjson i "$1" --argjson g "$2" '[$g.items[] | . as $m | ($i.items[] | select(.metadata.name == $m.spec.username)) as $v
    | (($m.spec.expectedUserId // "") != "" and $m.spec.expectedUserId == ($v.status.keycloakUserId // "-"))] | "\(length) \(map(select(. | not)) | length)"'
}
ge_all() { local i g; i=$(kubectl -n "$NS" get accountinvitation -o json) && g=$(kubectl -n "$NS" get groupmembership -o json) || { echo ERR; return 1; }; ge_calc "$i" "$g"; }
# ge_check <label>: every GroupMembership of an invitation that exists carries its invitation's account id, and at least one was looked at
ge_check() {
  local n bad; read -r n bad <<<"$(ge_all)"
  if [ "${n:-ERR}" = ERR ] || ! [ "$n" -ge 1 ] 2>/dev/null; then fail "$1: no GroupMembership of an invitation was found to look at (got '$n')"; return 0; fi
  expect "$bad" 0 "$1: each of the $n GroupMemberships of an invitation has spec.expectedUserId equal to its invitation's status.keycloakUserId, none without it"
}
# --- the id of the account in the memberships (failures arm): the controller is held after the id is stored and before any membership exists
# uid_start <name> <stranger yes|no> <label>: the controller is stopped; the invitation, its account (with its UID) and the finalizer exist, status.keycloakUserId is
# stored (the state of a controller that stopped right after it stored the id) and there is no GroupMembership. The account is then renamed in Keycloak; with
# "yes" a stranger takes the old name (another address, a real group of their own); the controller starts. UID_ID is the account's id, UID_OLD its new name.
uid_start() {
  local n=$1 st=$2 l=$3 gid o
  UID_ID=""; UID_OLD=$n-old; UID_STR=""
  A "$KC/admin/realms/$REALM" | jq '.editUsernameAllowed = true' > "$W/realm-put.json" && A -X PUT "$KC/admin/realms/$REALM" -d @"$W/realm-put.json" -o /dev/null
  ctrl_scale 0 && prep "$n" "[\"$ALLOWED\"]" yes || { fail "$l: the preparation failed (see above)"; ctrl_scale 1 >/dev/null 2>&1; withdraw "$n"; return 1; }
  UID_ID=$(kcuid "$n"); { [ -n "$UID_ID" ] && [ "$UID_ID" != ERR ]; } || { fail "$l: no account"; ctrl_scale 1 >/dev/null 2>&1; return 1; }
  o=$(kubectl -n "$NS" get accountinvitation "$n" -o json | jq --arg i "$UID_ID" 'del(.metadata.managedFields) | .status.phase = "Creating" | .status.keycloakUserId = $i' | kubectl -n "$NS" --as "$SAC" replace --subresource=status -f - 2>&1) \
    || { fail "$l: the id could not be stored in the status: $(redact <<<"$o" | head -c 300)"; ctrl_scale 1 >/dev/null 2>&1; return 1; }
  expect "$(ij "$n" '.status.keycloakUserId')/$(memberships "$n")" "$UID_ID/0" "$l: the id is stored and no GroupMembership exists yet (the controller is stopped)"
  A "$KC/admin/realms/$REALM/users/$UID_ID" | jq --arg n "$UID_OLD" '.username = $n' > "$W/user-put.json" && A -X PUT "$KC/admin/realms/$REALM/users/$UID_ID" -d @"$W/user-put.json" -o /dev/null
  expect "$(kcget "$UID_ID" .username)" "$UID_OLD" "$l: the person's account is renamed in Keycloak to $UID_OLD"
  if [ "$st" = yes ]; then
    A_FAIL=--fail-with-body A -X POST "$KC/admin/realms/$REALM/users" -d "{\"username\":\"$n\",\"email\":\"other-$n@e2e.example.com\",\"firstName\":\"Str\",\"lastName\":\"anger\",\"enabled\":true}" -o "$W/uid-str-err" \
      || { fail "$l: the stranger could not be made: $(head -c 200 "$W/uid-str-err")"; ctrl_scale 1 >/dev/null 2>&1; return 1; }
    UID_STR=$(kcuid "$n"); gid=$(kcgroupid "$OTHER")
    { [ -n "$UID_STR" ] && [ "$UID_STR" != ERR ] && [ -n "$gid" ] && [ "$UID_STR" != "$UID_ID" ]; } || { fail "$l: the stranger or its group was not found"; ctrl_scale 1 >/dev/null 2>&1; return 1; }
    A -X PUT "$KC/admin/realms/$REALM/users/$UID_STR/groups/$gid" -o /dev/null || fail "$l: the stranger's group"
    UID_STR_BEFORE="$(acct_hash "$UID_STR") $(kcgroups "$UID_STR")"
    expect "$(kcgroups "$UID_STR")" "$OTHER" "$l: a stranger holds the name $n now, in a group of their own ($OTHER), with another address"
  fi
  ctrl_scale 1 || { fail "$l: the controller would not start"; return 1; }
}
uid_mismatch_text() { printf 'the account found for the username "%s" is not the one this invitation is for; the person was not added to group %s and no mail is sent. Withdraw the invitation, or restore the person'"'"'s own account' "$1" "$ALLOWED"; }
failure_rows() {
# =====================================================================================================================
step "9. name taken: an existing account is never adopted or touched; no finalizer; the name is free to try again"
TAKEN=e2e-taken; OWNER=owner@e2e.example.com
A -X POST "$KC/admin/realms/$REALM/users" -d "{\"username\":\"$TAKEN\",\"email\":\"$OWNER\",\"firstName\":\"Owner\",\"lastName\":\"Of-Name\",\"enabled\":true,\"attributes\":{\"note\":[\"mine\"]}}" -o /dev/null || die "pre-existing account"
TID=$(kcuid "$TAKEN"); T_BEFORE=$(acct_hash "$TID")
[ -n "$T_BEFORE" ] && pass "the existing account is recorded ($TID)" || die "cannot record the existing account"
invite "$TAKEN" "other-$OWNER" "[\"$ALLOWED\"]" >/dev/null && pass "an invitation for the taken name is admitted" || fail "invitation $TAKEN refused"
await 120 "the invitation fails with UsernameTaken" Failed/UsernameTaken pr "$TAKEN"
expect "$(fins "$TAKEN")" 0 "no finalizer: no account was created for it"
expect "$(kcusers "$TAKEN")" 1 "still exactly one account with that name"
expect "$(acct_hash "$TID")" "$T_BEFORE" "the existing account is untouched (same fields, enabled, no required action)"
expect "$(kcgroups "$TID")" "" "the existing account joined no group"
expect "$(mails "other-$OWNER")/$(mails "$OWNER")" "0/0" "no mail went to either address"
withdraw "$TAKEN"; await 20 "deleting it takes effect at once" gone inv_state "$TAKEN"
expect "$(acct_hash "$TID")" "$T_BEFORE" "after the delete the foreign account is still exactly as before (never changed, on create or on withdraw)"
invite "$TAKEN" "other-$OWNER" "[\"$ALLOWED\"]" >/dev/null && pass "a new invitation with the same name can be created right after" || fail "re-create refused"
await 120 "and it fails the same way" Failed/UsernameTaken pr "$TAKEN"; withdraw "$TAKEN"
CLAIMED=e2e-claimed
kubectl -n krateo-system create secret generic "$CLAIMED-clientconfig" --from-literal=e2e=held >/dev/null && kubectl -n krateo-system annotate secret "$CLAIMED-clientconfig" authn.krateo.io/claim=e2e-identity >/dev/null && pass "authn holds the name $CLAIMED for another identity"
invite "$CLAIMED" "claimed@e2e.example.com" "[\"$ALLOWED\"]" >/dev/null
await 120 "a name claimed in authn fails with UsernameTaken" Failed/UsernameTaken pr "$CLAIMED"
expect "$(kcusers "$CLAIMED")" 0 "and no account was created for it"
expect "$(fins "$CLAIMED")" 0 "no finalizer"
withdraw "$CLAIMED"; kubectl -n krateo-system delete secret "$CLAIMED-clientconfig" >/dev/null

# =====================================================================================================================
step "10. groups: not in the realm, not allowed, protected, an administrators' group"
GN=e2e-nogroup
invite "$GN" "nogroup@e2e.example.com" "[\"$GHOST\"]" >/dev/null && pass "a group the policy allows but the realm lacks is admitted" || fail "$GN refused"
await 120 "the invitation fails with GroupNotFound" Failed/GroupNotFound pr "$GN"
expect "$(kcusers "$GN")" 0 "no account was created"
expect "$(fins "$GN")" 0 "no finalizer"
expect "$(mails "nogroup@e2e.example.com")" 0 "no mail"
expect "$(ij "$GN" '.status.keycloakUserId // ""')" "" "no user id in the status (the group is checked before the account is made)"
withdraw "$GN"; await 20 "deleting it takes effect at once" gone inv_state "$GN"
invite "$GN" "nogroup@e2e.example.com" "[\"$GHOST\"]" >/dev/null && pass "a new invitation with the same name is created at once" || fail "re-create of $GN refused"
await 120 "and it fails the same way" Failed/GroupNotFound pr "$GN"; withdraw "$GN"
refused "a group outside allowedGroups is refused" 'must be one of accountInvitation.allowedGroups' invite e2e-outside "outside@e2e.example.com" "[\"$OUTSIDE\"]"
refused "a group that only begins like an allowed one is refused" 'must be one of accountInvitation.allowedGroups' invite e2e-lookalike "look@e2e.example.com" "[\"${ALLOWED}x\"]"
refused "a protected group below an allowed one is refused" 'a group is protected' invite e2e-protected "prot@e2e.example.com" "[\"$PROT\"]"
refused "an administrators' group below an allowed one is refused" 'a group is protected' invite e2e-admins "adm@e2e.example.com" "[\"$ALLOWED/admins\"]"
refused "a good group together with a protected one is refused" 'a group is protected' invite e2e-mixed "mixed@e2e.example.com" "[\"$ALLOWED\", \"$PROT\"]"
for n in e2e-outside e2e-lookalike e2e-protected e2e-admins e2e-mixed; do expect "$(inv_state $n)" gone "$n was not created"; done
expect "$(kcusers e2e-protected)" 0 "and no account exists for a refused one"

# =====================================================================================================================
step "11. the mail server refuses, then recovers: MailFailed, the account replaced by itself after a wait that is kept through a touch and a restart, one mail to the account that exists then"
MF=e2e-mailfail; MFMAIL=mailfail@e2e.example.com
smtp_port 1 && pass "the realm's mail server now points at a closed port" || die "smtp_port 1"
invite "$MF" "$MFMAIL" "[\"$ALLOWED\"]" >/dev/null
await 150 "the invitation is Creating with reason MailFailed (phase stays Creating)" Creating/MailFailed pr "$MF"
MFID1=$(kcuid "$MF")
expect "$(rready "$MF")" False "Ready is False while the mail is refused"
expect "$(rmsg "$MF" | grep -c -E '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+')" 0 "the condition's message holds no address"
expect "$(rmsg "$MF" | grep -c "$MFID1")" 0 "the condition's message holds no user id"
# The state the wait is for. A function and not sh -c: sh is dash on the runners, which has no <<<.
second_mail_failed() {
  local o; o=$(kubectl -n "$NS" get accountinvitation "$1" -o json) &&
    jq -e '(.status.automaticReplacements // 0) >= 1 and .status.replacement.removed == true and .status.mailAttempt.outcome == "ServerError" and .status.resendEffect == "None" and .status.nextAttemptAt != null and ([.status.conditions[]? | select(.type == "Ready")][0].reason == "ReplacingAccount")' <<<"$o" >/dev/null && echo yes
}
await 420 "the account is replaced by itself and that mail fails too" yes second_mail_failed "$MF"
MFID2=$(kcuid "$MF"); expect "$(ij "$MF" .status.keycloakUserId)" "$MFID2" "the id stored is the new account's"
[ -n "$MFID2" ] && [ "$MFID2" != "$MFID1" ] && pass "it is another account than the first" || fail "the account was not replaced"
expect "$(kc_state "$MFID1")" gone "the first account is deleted"
NEXT=$(ij "$MF" '.status.nextAttemptAt // ""'); [ -n "$NEXT" ] && [ "$NEXT" != ERR ] && pass "status.nextAttemptAt is set ($(( $(epoch "$NEXT") - $(date +%s) )) s from now)" || fail "no status.nextAttemptAt after the server error"
ctrl_update "$MF" '.metadata.labels = ((.metadata.labels // {}) + {"e2e-touch": "1"})' && pass "the object is touched inside the wait (a label, by the controller's own identity)" || fail "touch refused"
restart_ctrl && pass "the controller restarted inside the wait" || fail "controller restart"
smtp_port 1025 && pass "the mail server is back; an attempt before nextAttemptAt would now succeed" || fail "smtp_port 1025"
LEFT=$(( $(epoch "$NEXT") - $(date +%s) - 3 ))
if [ "$LEFT" -ge 4 ]; then
  expect "$(ij "$MF" '.status.nextAttemptAt // ""')" "$NEXT" "status.nextAttemptAt is the same after the touch and the restart"
  holds "$LEFT" "no mail and no new account before nextAttemptAt (${LEFT}s watched)" "0/$MFID2" sh -c "echo \"\$(curl -sf '$MP/api/v1/search?query=to:%22$MFMAIL%22' | jq -r .messages_count)/\$(kubectl -n $NS get accountinvitation $MF -o jsonpath='{.status.keycloakUserId}')\""
else skip "nextAttemptAt kept and honoured: the restart took too long, ${LEFT}s of the wait are left"; fi
await 300 "the mail arrives after nextAttemptAt, exactly one" 1 mails "$MFMAIL"
holds 40 "still exactly one mail" 1 mails "$MFMAIL"
await 60 "the invitation is MailSent" MailSent phase "$MF"
expect "$(ij "$MF" .status.resendEffect)" Replace "status.resendEffect says that sending again replaces the account"
expect "$(ij "$MF" '[(.status.failures // 0), (.status.nextAttemptAt // ""), (.status.replacement // ""), (.status.mailAttempt // "")] | @tsv')" "$(printf '0\t\t\t')" "failures, nextAttemptAt and the records of the attempt are cleared by the success"
expect "$(kcusers "$MF")" 1 "one account"
[ "$(kcuid "$MF")" != "$MFID2" ] && pass "the mail went to another account than the one whose mail failed" || fail "the same account was mailed again"
ATT=$(( $(ij "$MF" '.status.automaticReplacements // 0') + 1 ))
await 40 "the audit records of the mail attempts equal the accounts made ($ATT)" "$ATT" audit_count "$MF" '^user\.actions_email$'
echo "      info: the audit actions of $MF: $(audit_recs "$MF" | sort | uniq -c | tr '\n' ';')"

# =====================================================================================================================
step "11b. Keycloak does not answer during the creation (the proxy drops the calls: this tests the controller's client, not a restarted Keycloak): IdentityProviderUnavailable, then one account and one mail"
IU=e2e-idpdown; IUMAIL=idpdown@e2e.example.com
px_rule '{"target":"kc","method":"","path":"^/","action":"down"}'
invite "$IU" "$IUMAIL" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation is admitted while Keycloak cannot be reached by the controller"
await 150 "the reason is IdentityProviderUnavailable, phase Creating" Creating/IdentityProviderUnavailable pr "$IU"
NA=$(ij "$IU" '.status.nextAttemptAt // ""'); [ -n "$NA" ] && [ "$NA" != ERR ] && pass "status.nextAttemptAt is set" || fail "no nextAttemptAt"
expect "$(rready "$IU")" False "Ready is False"
expect "$(kcusers "$IU")" 0 "no account exists (read straight from Keycloak, not through the proxy)"
px_clear
await 240 "Keycloak is reachable again: the invitation reaches MailSent" MailSent phase "$IU"
expect "$(kcusers "$IU")" 1 "exactly one account"; await 40 "exactly one mail" 1 mails "$IUMAIL"; holds 30 "and it stays one" 1 mails "$IUMAIL"

# =====================================================================================================================
step "11c. Keycloak is slow on POST /users (45 s): the controller gives up, the invitation is deleted, the account appears later and is deleted in the end"
SL=e2e-slow; SLMAIL=slow@e2e.example.com
px_rule '{"target":"kc","method":"POST","path":"/admin/realms/[^/]+/users$","action":"pause","ms":45000,"once":true}'
invite "$SL" "$SLMAIL" "[\"$ALLOWED\"]" >/dev/null
await 120 "the controller gives up: IdentityProviderUnavailable" Creating/IdentityProviderUnavailable pr "$SL"
expect "$(kcusers "$SL")" 0 "at the moment of the deletion the account does NOT exist yet (else the row tests nothing)"
withdraw "$SL"
await 90 "the account appears in Keycloak after the pause" 1 kcusers "$SL"
SLID=$(kcuid "$SL")
await 240 "the invitation is gone" gone inv_state "$SL"
wd_account "$SLID" "$SL" "in the end, $SL (the account was made after the controller gave up)"
px_clear

# =====================================================================================================================
step "11d. an invitation without the inviting person's stamp: NotAttributed, and no request at all to Keycloak or authn"
kubectl -n "$NS" get namespacedmutatingpolicy,namespacedvalidatingpolicy -o json | jq '{apiVersion:"v1",kind:"List",items:[.items[] | select(.metadata.name | test("account-invitation")) | del(.metadata.resourceVersion,.metadata.uid,.metadata.creationTimestamp,.metadata.generation,.metadata.managedFields,.status)]}' > "$W/policies.json"
[ "$(jq '.items | length' "$W/policies.json")" = 3 ] && pass "the three invitation policies are saved" || die "could not save the policies"
for n in $(jq -r '.items[] | .kind + "/" + .metadata.name' "$W/policies.json"); do kubectl -n "$NS" delete "$n" --ignore-not-found >/dev/null; done
NS_NAME=e2e-nostamp; note_addr "nostamp@e2e.example.com"
for _ in $(seq 1 20); do gen_nostamp | kubectl -n "$NS" create -f - >/dev/null 2>&1 && break; sleep 3
done
expect "$(inv_state "$NS_NAME")" present "the invitation without a stamp exists (the policies were away)"
await 120 "the invitation says NotAttributed" Failed/NotAttributed pr "$NS_NAME"
holds 40 "and it stays so" Failed/NotAttributed pr "$NS_NAME"
expect "$(px_count kc "$NS_NAME")" 0 "no request at all mentions it at Keycloak (recorded by the proxy)"
expect "$(px_count authn "$NS_NAME")" 0 "no request at all mentions it at authn (recorded by the proxy)"
[ "$(px_count kc "$ADA")" -ge 1 ] 2>/dev/null && pass "control: the same record does show the requests for a normal invitation ($ADA: $(px_count kc "$ADA") at Keycloak)" || fail "control: the proxy recorded nothing for $ADA at Keycloak"
[ "$(px_count authn "$ADA")" -ge 1 ] 2>/dev/null && pass "control: and at authn ($(px_count authn "$ADA"))" || fail "control: the proxy recorded nothing for $ADA at authn"
expect "$(kcusers "$NS_NAME")" 0 "and no account exists"
snap_live; kubectl -n "$NS" delete accountinvitation "$NS_NAME" --wait=false >/dev/null; await 60 "it can be deleted at once" gone inv_state "$NS_NAME"
kubectl -n "$NS" apply -f "$W/policies.json" >/dev/null && pass "the policies are restored"
for p in namespacedmutatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation namespacedvalidatingpolicy/identity-lifecycle-account-invitation-address; do
  await 120 "$p is ready again" true sh -c "kubectl -n $NS get $p -o jsonpath='{.status.conditionStatus.ready}'"
done

# =====================================================================================================================
step "12. send again through the annotation: the account is replaced, the link of the replaced account shows the error page; each value once, at most one a minute, not after the first sign-in"
RS=e2e-resend; RSMAIL=resend@e2e.example.com
invite "$RS" "$RSMAIL" "[\"$ALLOWED\"]" >/dev/null
await 150 "$RS reaches MailSent" MailSent phase "$RS"; await 60 "its first mail arrives" 1 mails "$RSMAIL"
SENT=$(epoch "$(ij "$RS" .status.mailSentAt)"); WAIT=$((SENT + 65 - $(date +%s))); [ "$WAIT" -gt 0 ] && sleep "$WAIT"
RSID1=$(kcuid "$RS"); RSL1=$(mail_link "$RSMAIL")
page_open "$RSL1" && pass "control: the first link leads to the password form, left open and not submitted" || fail "the first link does not reach the password form"
RSJAR=$PAGE_JAR RSACT=$PAGE_ACT
T0=$(date +%s)
kubectl -n "$NS" "${ADMIN[@]}" annotate accountinvitation "$RS" access.krateo.io/resend=v1 access.krateo.io/resend-confirmed=v1 --overwrite >/dev/null && pass "the resend annotation v1 is set by an administrator" || fail "annotate v1"
timeline "$RS" 600 "$RSMAIL" 2
await 120 "v1 sends a second mail" 2 mails "$RSMAIL"; T_POS=$(( $(date +%s) - T0 ))
expect "$(ij "$RS" .status.lastResend)" v1 "status.lastResend records v1"
RSID2=$(kcuid "$RS"); [ -n "$RSID2" ] && [ "$RSID2" != ERR ] && [ "$RSID2" != "$RSID1" ] && pass "the second mail is for another account" || fail "the account was not replaced"
expect "$(kc_state "$RSID1")" gone "the first account is deleted"
await 60 "in this order: the account disabled, then deleted, then the new one made, and only then its mail" yes replaced_in_order "$RS"
expect "$(kcusers "$RS")" 1 "one account has the name"
expect "$(memberships "$RS")/$(ge_ids "$RS")/$(kcgroups "$RSID2")" "1/$RSID2/$ALLOWED" "one membership, for the new account, in effect"
expect "$(link_form "$RSL1")" noform "the first link does not work any more"
PAGE_JAR=$RSJAR PAGE_ACT=$RSACT; page_submit "$(pw_for "$RS-left")"
expect "$(kcpasswords "$RSID2")" 0 "the password form left open from the first link sets nothing"
RSL2=$(mail_link "$RSMAIL")
kubectl -n "$NS" "${ADMIN[@]}" annotate accountinvitation "$RS" access.krateo.io/resend=v2 access.krateo.io/resend-confirmed=v2 --overwrite >/dev/null && pass "v2 is set within the minute"
await 600 "v2 is processed (lastResend v2)" v2 sh -c "kubectl -n $NS get accountinvitation $RS -o jsonpath='{.status.lastResend}'"
timeline "$RS" 600 "$RSMAIL" 3
await 240 "v2 sends a third mail" 3 mails "$RSMAIL"
expect "$(link_form "$RSL2")" noform "the second link does not work any more"
expect "$(link_form "$RSL1")" noform "nor the first"
GAPS=$(mail_times "$RSMAIL" | awk 'NR>1 {print $1-p} {p=$1}' | sort -n | head -1)
[ -n "$GAPS" ] && [ "$GAPS" -ge 58 ] && pass "at most one mail a minute: the shortest gap between this person's mails is ${GAPS}s" || fail "two mails ${GAPS:-?}s apart (mail times unreadable or under a minute)"
N2=$(mails "$RSMAIL"); expect "$N2" 3 "after v2 the person holds three mails"
holds 70 "no further mail without a new value (each value once)" "$N2" mails "$RSMAIL"
restart_ctrl && pass "the controller restarted" || fail "controller restart"
holds 60 "after the restart the same value sends nothing again" "$N2" mails "$RSMAIL"
RSPW=$(pw_for "$RS")
set_password_from_mail "$RSMAIL" "$RSPW" && signin "$RS" "$RSPW"; expect "$SIGNIN" ok "the newest link sets the password and the person signs in"
expect "$(kcpasswords "$(kcuid "$RS")")" 1 "one password"
expect "$(mails "$ADAMAIL")" 1 "control: the person who signed in holds exactly one mail so far"
LATE=e2e-late; LMAIL=late@e2e.example.com
invite "$LATE" "$LMAIL" "[\"$ALLOWED\"]" >/dev/null
await 150 "$LATE reaches MailSent" MailSent phase "$LATE"; LPW=$(pw_for "$LATE")
await 60 "its mail arrives" 1 mails "$LMAIL"
set_password_from_mail "$LMAIL" "$LPW" && signin "$LATE" "$LPW"; expect "$SIGNIN" ok "$LATE signs in"
await 150 "$LATE reaches SignedIn" SignedIn phase "$LATE"
kubectl -n "$NS" "${ADMIN[@]}" annotate accountinvitation "$LATE" access.krateo.io/resend=v1 access.krateo.io/resend-confirmed=v1 --overwrite >/dev/null 2>&1
HOLD=$((T_POS + 30))
holds "$HOLD" "no mail after the first sign-in, though the same annotation sent one before (${HOLD}s, longer than the ${T_POS}s it took then)" 1 mails "$LMAIL"
expect "$(ij "$LATE" '.status.lastResend // ""')" "" "the resend after the first sign-in is not recorded as processed"

# =====================================================================================================================
step "13. the controller restarted between steps: one account, one membership per group, never two mails for one account"
RT=e2e-restart; RTMAIL=restart@e2e.example.com
smtp_port 1 || die "smtp_port 1"
invite "$RT" "$RTMAIL" "[\"$ALLOWED\", \"$SUB\"]" >/dev/null
restart_ctrl && pass "the controller restarted right after the create"
await 150 "the invitation is Creating/MailFailed" Creating/MailFailed pr "$RT"
restart_ctrl && pass "the controller restarted again, with the account existing and no mail sent"
smtp_port 1025 || die "smtp_port 1025"
RTV=0
for _ in $(seq 1 120); do
  [ "$(mails "$RTMAIL")" -ge 1 ] 2>/dev/null && break
  if [ "$(reason "$RT")" = MailOutcomeUnknown ] && [ "$RTV" = 0 ]; then
    RTV=1; echo "      info: a restart left the outcome of a mail unknown: asked again by the annotation"
    kubectl -n "$NS" "${ADMIN[@]}" annotate accountinvitation "$RT" access.krateo.io/resend=v1 access.krateo.io/resend-confirmed=v1 --overwrite >/dev/null
  fi
  sleep 3
done
[ "$(mails "$RTMAIL")" -ge 1 ] 2>/dev/null && pass "a mail arrives (never 0)" || fail "no mail"
restart_ctrl && pass "the controller restarted a third time, right after the mail"
sleep 45
expect "$(mails "$RTMAIL")" 1 "exactly one mail"
RTID=$(kcuid "$RT"); expect "$(kcusers "$RT")" 1 "exactly one account"
expect "$(ij "$RT" .status.keycloakUserId)" "$RTID" "and it is the one the status names"
expect "$(memberships "$RT")" 2 "exactly one GroupMembership per group (two groups, two memberships)"
expect "$(ge_ids "$RT")" "$RTID" "and both carry the id of that account"
expect "$(kcgroups "$RTID" | tr ',' '\n' | sort | paste -sd, -)" "$(printf '%s\n%s' "$ALLOWED" "$SUB" | sort | paste -sd, -)" "and the account is in both groups"

# =====================================================================================================================
step "13b. the controller stopped after the account was made and before its id was stored (rows A, B, f)"
PA=e2e-rowa
stranger_make rowa
if rowprep "$PA" "[\"$ALLOWED\"]" yes "row A prepared: the account exists with the invitation's UID, the finalizer is set, no id in the status"; then
  PAID=$(kcuid "$PA")
  withdraw "$PA"; ctrl_scale 1
  await 150 "row A: the object goes away" gone inv_state "$PA"
  wd_account "$PAID" "$PA" "row A"
  stranger_check rowa "row A"
fi
PB=e2e-rowb
if rowprep "$PB" "[\"$GHOST\"]" yes "row B prepared: the account exists, its group does not"; then
  ctrl_scale 1
  for _ in $(seq 1 40); do [ "$(rmsg "$PB")" != "" ] && [ "$(rmsg "$PB")" != ERR ] && break; sleep 3; done
  echo "      info: row B ends as $(pr "$PB"): $(rmsg "$PB" | redact | head -c 200)"
  expect "$(rmsg "$PB" | grep -ci 'no account was created')" 0 "row B: the message does not say that no account was created"
  [ -n "$(rmsg "$PB")" ] && pass "row B: the message is not empty" || fail "row B: no message at all"
  PBID=$(kcuid "$PB")
  withdraw "$PB"; await 200 "row B: the invitation can be deleted" gone inv_state "$PB"
  wd_account "$PBID" "$PB" "row B (the account carried the invitation's UID)"
fi
PF=e2e-rowf
if rowprep "$PF" "[\"$ALLOWED\"]" no "row f prepared: the finalizer is set, no id, and no account exists"; then
  withdraw "$PF"; ctrl_scale 1; T0=$(date +%s)
  await 150 "row f: the object goes (the deletion waits on purpose to be sure no account was made)" gone inv_state "$PF"
  echo "      info: row f took $(( $(date +%s) - T0 )) s"
  expect "$(kcusers "$PF")" 0 "row f: no account exists afterwards"
fi
PG=e2e-rowg
if rowprep "$PG" "[\"$ALLOWED\"]" other "row g prepared: an account with the invitation's name carries ANOTHER invitation's UID; finalizer set, no id"; then
  PGID=$(kcuid "$PG"); PG_HASH=$(acct_hash "$PGID")
  withdraw "$PG"; ctrl_scale 1
  await 200 "row g: the object goes away" gone inv_state "$PG"
  expect "$(kc_state "$PGID")" exists "row g: an account that does not carry this invitation's UID is never deleted"
  expect "$(kcget "$PGID" .enabled)" true "row g: it is still enabled (an account that is not this invitation's is never touched)"
  expect "$(acct_hash "$PGID")" "$PG_HASH" "row g: and it is exactly as it was before the withdrawal"

fi

# =====================================================================================================================
step "13c. an account renamed in Keycloak, nobody signed in, then the invitation withdrawn: the account is disabled and KEPT; a different account with the old name is untouched"
RN=e2e-renamed; RNMAIL=renamed@e2e.example.com
invite "$RN" "$RNMAIL" "[\"$ALLOWED\"]" >/dev/null; await 150 "$RN reaches MailSent" MailSent phase "$RN"
RNID=$(kcuid "$RN")
A "$KC/admin/realms/$REALM" | jq '.editUsernameAllowed = true' > "$W/realm-put.json" && A -X PUT "$KC/admin/realms/$REALM" -d @"$W/realm-put.json" -o /dev/null && pass "the realm allows a rename"
A "$KC/admin/realms/$REALM/users/$RNID" | jq '.username = "e2e-renamed-new"' > "$W/user-put.json" && A -X PUT "$KC/admin/realms/$REALM/users/$RNID" -d @"$W/user-put.json" -o /dev/null
expect "$(kcget "$RNID" .username)" e2e-renamed-new "the account is renamed"
A -X POST "$KC/admin/realms/$REALM/users" -d "{\"username\":\"$RN\",\"email\":\"other-$RNMAIL\",\"firstName\":\"Other\",\"lastName\":\"Person\",\"enabled\":true}" -o /dev/null && pass "another account now has the old name"
RNOTHER=$(kcuid "$RN"); RN_HASH=$(acct_hash "$RNOTHER"); [ "$RNOTHER" != "$RNID" ] && [ -n "$RNOTHER" ] || die "the other account is not another account"
withdraw "$RN"; await 200 "the invitation is gone" gone inv_state "$RN"
expect "$(kc_state "$RNID")" exists "the renamed account is KEPT"
expect "$(kcget "$RNID" .enabled)" false "and it is disabled"
expect "$(kubectl -n "$NS" get events -o json | jq -r --arg n "$RN" '[.items[] | select(.involvedObject.name == $n and (.message // "" | test("because the account was renamed at the identity provider")))] | length > 0')" true "an event says why: because the account was renamed at the identity provider"
expect "$(acct_hash "$RNOTHER")" "$RN_HASH" "the other account with the old name is untouched"

# =====================================================================================================================
step "13d. an account renamed in Keycloak, the person signed in under the NEW name, then the invitation withdrawn: nothing is touched"
RS=e2e-rensign; RSMAIL=rensign@e2e.example.com; RSNEW=e2e-rensign-new
invite "$RS" "$RSMAIL" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation for $RS is admitted" || fail "$RS refused"
await 150 "$RS reaches MailSent" MailSent phase "$RS"; await 60 "the mail arrives" 1 mails "$RSMAIL"; RSID=$(kcuid "$RS")
A "$KC/admin/realms/$REALM/users/$RSID" | jq --arg n "$RSNEW" '.username = $n' > "$W/user-put.json" && A -X PUT "$KC/admin/realms/$REALM/users/$RSID" -d @"$W/user-put.json" -o /dev/null
expect "$(kcget "$RSID" .username)" "$RSNEW" "the account is renamed"
RSPW=$(pw_for "$RS"); set_password_from_mail "$RSMAIL" "$RSPW" && pass "the person set the password" || fail "the action pages"
signin "$RSNEW" "$RSPW"; expect "$SIGNIN" ok "the person signs in under the NEW name"
expect "$(clientconfig "$RSNEW")" signed-in "authn holds the credential under the new name"
echo "      info: after the sign-in under the new name, $RS is $(pr "$RS") (the controller's own poll may or may not have seen it yet)"
RS_BEFORE="$(acct_hash "$RSID") $(kcgroups "$RSID") $(memberships "$RS")"
withdraw "$RS"; await 200 "the invitation is gone" gone inv_state "$RS"; sleep 20
expect "$(kc_state "$RSID")" exists "the account still exists"
expect "$(kcget "$RSID" .enabled)" true "and it is still enabled"
expect "$(acct_hash "$RSID") $(kcgroups "$RSID") $(memberships "$RS")" "$RS_BEFORE" "account, groups and memberships are exactly as before the withdrawal"
signin "$RSNEW" "$RSPW"; expect "$SIGNIN" ok "the person can still sign in under the new name"

# =====================================================================================================================
step "14. the second check on groups: the allowed list narrows after admission, with the controller stopped"
GA=e2e-narrowed
kubectl -n krateo-system scale deploy/identity-lifecycle-controller --replicas=0 >/dev/null
await 90 "the controller is stopped" 0 sh -c "kubectl -n krateo-system get pods -l app.kubernetes.io/name=identity-lifecycle -o name | wc -l | tr -d ' '"
invite "$GA" "narrow@e2e.example.com" "[\"$SUB\"]" >/dev/null && pass "an invitation for $SUB is admitted while the list allows it"
helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" --set-json "accountInvitation.allowedGroups=[\"$OTHER\"]" > "$W/log" 2>&1 \
  && pass "the chart now allows only $OTHER" || die "helm upgrade: $(tail -5 "$W/log")"
kubectl -n krateo-system scale deploy/identity-lifecycle-controller --replicas=1 >/dev/null; ctrl_ready
await 150 "the controller refuses it with GroupNotAllowed" Failed/GroupNotAllowed pr "$GA"
expect "$(kcusers "$GA")" 0 "no account was created"; expect "$(fins "$GA")" 0 "no finalizer"; expect "$(mails narrow@e2e.example.com)" 0 "no mail"
withdraw "$GA"
helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" > "$W/log" 2>&1 && pass "the chart's list is restored" || die "restore: $(tail -5 "$W/log")"
kubectl -n krateo-system scale deploy/identity-lifecycle-controller --replicas=1 >/dev/null; ctrl_ready

}
# failure_rows_gap: rows 17 to 19, the moment between the last check and the creation of the account (the mode failures-gap runs only this).
# The proxy holds one call of the pass; the invitation is deleted, or replaced under the same name, before that call is answered.
gap_delete() { kubectl -n "$NS" "${ADMIN[@]}" delete accountinvitation "$1" --wait=false >/dev/null 2>&1; }   # at once: no snapshots first
gap_view() { echo "$(kcusers "$1")/$(px_count kc "POST /admin/realms/[^/]+/users user=$1\$")/$(mails "$2")"; }     # accounts/POSTs for one/mails
failure_rows_gap() {
step "17. an invitation deleted between the name check and the creation: no account is made"
GA=e2e-gap-gone GAM="gap-gone@e2e.example.com"
px_rule "{\"target\":\"authn\",\"method\":\"POST\",\"path\":\"^/usernames/check\",\"user\":\"$GA\",\"action\":\"pause\",\"ms\":8000,\"once\":true}"
invite "$GA" "$GAM" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation is admitted" || fail "$GA refused"
await 60 "authn is asked for the name, and its answer is held" 1 px_count authn "user=$GA\$"
gap_delete "$GA"; expect "$(inv_state "$GA")" gone "the invitation is deleted meanwhile (it has no finalizer yet)"
expect "$(gap_view "$GA" "$GAM")" "0/0/0" "and at that moment nothing has been created"
sleep 20   # the held answer arrives (8 s), and the pass goes on with it
expect "$(gap_view "$GA" "$GAM")" "0/0/0" "afterwards there is no account under the name, none was asked for, and no mail went out"
holds 60 "and it stays so" "0/0/0" gap_view "$GA" "$GAM"
px_clear
GAID=$(kcuid "$GA"); if [ -n "$GAID" ] && [ "$GAID" != ERR ]; then
  echo "      info: the account that nobody can close any more: enabled=$(kcget "$GAID" .enabled), created for an invitation that is gone"
  A -X DELETE "$KC/admin/realms/$REALM/users/$GAID" -o /dev/null
fi

step "18. an invitation replaced under the same name, with a corrected address, between the lookup and the creation: only the new one counts"
GR=e2e-gap-again GRW="gap-wrong@e2e.example.com" GRM="gap-right@e2e.example.com"
px_rule "{\"target\":\"kc\",\"method\":\"GET\",\"path\":\"/users[?]username=$GR&\",\"action\":\"pause\",\"ms\":12000,\"once\":true}"
invite "$GR" "$GRW" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation with the mistyped address is admitted" || fail "$GR refused"
GRU1=$(ij "$GR" .metadata.uid)
await 60 "Keycloak is asked for the name, and its answer is held" yes sh -c "[ \"\$(curl -sf '$PX/log?target=kc' | grep -c 'GET .*username=$GR&')\" -ge 1 ] && echo yes"
gap_delete "$GR"; expect "$(inv_state "$GR")" gone "it is deleted meanwhile (it has no finalizer yet)"
invite "$GR" "$GRM" "[\"$ALLOWED\"]" >/dev/null && pass "and created again at once with the corrected address" || fail "the corrected invitation is refused"
GRU2=$(ij "$GR" .metadata.uid); { [ -n "$GRU2" ] && [ "$GRU2" != "$GRU1" ] && [ "$GRU2" != ERR ]; } && pass "it is another object (another UID)" || fail "the second invitation has UID '$GRU2', the first had '$GRU1'"
expect "$(px_count kc "POST /admin/realms/[^/]+/users user=$GR\$")" 0 "and at that moment no account has been asked for"
await 200 "the corrected invitation reaches MailSent" MailSent phase "$GR"
GRID=$(kcuid "$GR")
expect "$(kcusers "$GR")" 1 "exactly one account has the name"
expect "$(kcget "$GRID" .email)" "$GRM" "it has the corrected address"
expect "$(kcget "$GRID" '.attributes["krateo-access-request-uid"][0] // "none"')" "$GRU2" "it carries the corrected invitation's UID"
expect "$(ij "$GR" .status.keycloakUserId)" "$GRID" "the invitation's status names this account"
expect "$(px_count kc "POST /admin/realms/[^/]+/users user=$GR\$")" 1 "exactly one account was asked for"
expect "$(kcgroups "$GRID")" "$ALLOWED" "it is in the invited group"
expect "$(ge_ids "$GR")" "$GRID" "and the membership carries its own id"
GRWID=$(A "$KC/admin/realms/$REALM/users?email=$GRW&exact=true" | jq -r '.[0].id // "none"' || echo ERR)
expect "$GRWID" none "no account has the mistyped address"
if [ "$GRWID" != none ] && [ "$GRWID" != ERR ]; then expect "$(kcgroups "$GRWID")" "" "and the account with the mistyped address is in no group"; fi
await 60 "the mail arrives at the corrected address, exactly one" 1 mails "$GRM"
holds 40 "and none at the mistyped one" 0 mails "$GRW"
px_clear
withdraw "$GR"; await 200 "the invitation can be withdrawn" gone inv_state "$GR"; wd_account "$GRID" "$GR" "$GR"

step "19. an invitation replaced under the same name, with a corrected group, while the first group is looked up: the first one's failure does not land on the new one"
GG=e2e-gap-group GGM="gap-group@e2e.example.com"
px_rule "{\"target\":\"kc\",\"method\":\"GET\",\"path\":\"/group-by-path$GHOST\$\",\"action\":\"pause\",\"ms\":12000,\"once\":true}"
GGN=$(px_count kc "GET .*/group-by-path$GHOST ")
invite "$GG" "$GGM" "[\"$GHOST\"]" >/dev/null && pass "the invitation into a group that does not exist is admitted" || fail "$GG refused"
GGU1=$(ij "$GG" .metadata.uid)
await 60 "Keycloak is asked for the group, and its answer is held" yes sh -c "[ \"\$(curl -sf '$PX/log?target=kc' | grep -cE 'GET .*/group-by-path$GHOST ')\" -gt $GGN ] && echo yes"
gap_delete "$GG"; expect "$(inv_state "$GG")" gone "it is deleted meanwhile (it has no finalizer yet)"
invite "$GG" "$GGM" "[\"$ALLOWED\"]" >/dev/null && pass "and created again at once with the corrected group" || fail "the corrected invitation is refused"
GGU2=$(ij "$GG" .metadata.uid); { [ -n "$GGU2" ] && [ "$GGU2" != "$GGU1" ] && [ "$GGU2" != ERR ]; } && pass "it is another object (another UID)" || fail "the second invitation has UID '$GGU2', the first had '$GGU1'"
await 200 "the corrected invitation reaches MailSent (it did not inherit GroupNotFound)" MailSent/Available pr "$GG"
GGID=$(kcuid "$GG")
expect "$(kcusers "$GG")/$(kcget "$GGID" '.attributes["krateo-access-request-uid"][0] // "none"')" "1/$GGU2" "exactly one account, with the corrected invitation's UID"
expect "$(kcgroups "$GGID")" "$ALLOWED" "it is in the corrected group"
await 60 "exactly one mail" 1 mails "$GGM"
px_clear
withdraw "$GG"; await 200 "the invitation can be withdrawn" gone inv_state "$GG"; [ -z "$GGID" ] || wd_account "$GGID" "$GG" "$GG"
}

# failure_rows_14b: row 14b alone (the mode failures-14b runs only this)
failure_rows_14b() {
# =====================================================================================================================
step "14b. The group rules hold until the first sign-in: a person whose group is no longer allowed (or is now protected) is stopped, unless authn says they signed in"
# One narrowing serves cases a, b, c, e and f; case d has its own (the group becomes protected while its parent stays allowed). The controller is held at
# zero replicas across every helm upgrade (the chart renders replicas 1: a post-renderer makes it 0), and that is checked, never assumed.
write_zero_replicas "$W/zero-replicas.sh"
GPN=e2e-gp; GPLIVE=""
gpmail() { echo "$1@e2e.example.com"; }
gpid() { cat "$W/gp-$1.id" 2>/dev/null; }
gp_make() { # gp_make <name> <groups json>: an invitation that reaches MailSent with its one mail; its account id goes to $W/gp-<name>.id
  local n=$1 m id; m=$(gpmail "$1")
  invite "$n" "$m" "$2" >/dev/null || { fail "the invitation $n was refused"; return 1; }
  await 150 "$n reaches MailSent" MailSent phase "$n" || return 1
  await 60 "$n's mail arrives, exactly one" 1 mails "$m" || return 1
  id=$(kcuid "$n"); { [ -n "$id" ] && [ "$id" != ERR ]; } || { fail "$n has no account"; return 1; }
  echo "$id" > "$W/gp-$n.id"
}
gp_session() { # gp_session <name>: the person sets the password and gets a Keycloak session and refresh token; authn never sees a sign-in
  local n=$1 pw; pw=$(pw_for "$n")
  set_password_from_mail "$(gpmail "$n")" "$pw" || { fail "$n: the action pages did not complete"; return 1; }
  [ "$(kc_login "$n" "$pw")" = ok ] || { fail "$n: no Keycloak session"; return 1; }
  [ "$(kc_sso "$n")" = code ] || { fail "$n: the session's cookie gets no code before the narrowing (the control is blind)"; return 1; }
  GPTOK=$(kc_tokens "$n"); [ "$GPTOK" != 200 ] || [ "$(kc_refresh "$n")" = 200 ] || { fail "$n: the refresh token does not work before the narrowing"; return 1; }
}
gp_failed() { # gp_failed <name> <label>: Failed/GroupNotAllowed with the contract's message, the account kept and disabled
  local n=$1 l=$2 id; id=$(gpid "$n")
  await 200 "$l: Failed/GroupNotAllowed" Failed/GroupNotAllowed pr "$n"
  expect "$(rmsg "$n" | grep -c 'is not allowed any more; the account is disabled')" 1 "$l: the message says the group is not allowed any more and the account is disabled ($(rmsg "$n" | redact | head -c 160))"
  expect "$(kc_state "$id")" exists "$l: the account is kept"
  expect "$(kcget "$id" .enabled)" false "$l: and it is disabled"
}
gp_session_ended() { # gp_session_ended <name> <label>: the cookie gets no code, the refresh token is refused (when the control had one)
  expect "$(kc_sso "$1")" login "$2: the old session (cookie) gives no code any more"
  if [ "${GPTOK:-}" = 200 ]; then expect "$(kc_refresh "$1")" 400 "$2: the old refresh token is refused"; fi
}
gp_base() { local n; for n in $GPLIVE; do mails "$(gpmail "$n")" > "$W/gp-$n.mails"; done; }
gp_view() { local n o=""; for n in $GPLIVE; do o="$o$(phase "$n"):$(kcget "$(gpid "$n")" .enabled):$(mails "$(gpmail "$n")") "; done; echo "$o"; }
gp_want() { local n o=""; for n in $GPLIVE; do o="${o}MailSent:true:$(cat "$W/gp-$n.mails") "; done; echo "$o"; }
narrow_held() { # narrow_held <env var> <word that must be in it> <helm args...>: upgrade with the controller rendered at zero replicas, then PROVE it is down
  local var=$1 word=$2 n; shift 2
  ctrl_scale 0 || { echo "      the controller would not stop"; return 1; }
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" --post-renderer "$W/zero-replicas.sh" "$@" > "$W/log" 2>&1 || { echo "      helm: $(tail -5 "$W/log" | redact)"; return 1; }
  for n in 1 2 3 4 5; do
    [ "$(kubectl -n krateo-system get deploy identity-lifecycle-controller -o jsonpath='{.spec.replicas}')" = 0 ] && [ -z "$(kubectl -n krateo-system get pods -l app.kubernetes.io/name=identity-lifecycle -o name 2>/dev/null)" ] || { echo "      after the upgrade the controller has replicas or a pod"; return 1; }
    sleep 3
  done
  kubectl -n krateo-system get deploy identity-lifecycle-controller -o json | jq -r --arg v "$var" '.spec.template.spec.containers[0].env[] | select(.name == $v) | .value' | grep -qF -- "$word" \
    || { echo "      the controller's $var does not hold $word after the upgrade"; return 1; }
}
gp_restore() { # list, proxy, mail server and controller back to the chart's
  px_clear; smtp_port 1025 >/dev/null
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" > "$W/log" 2>&1 || echo "      restore: $(tail -5 "$W/log" | redact)"
  ctrl_scale 1 >/dev/null 2>&1; ctrl_ready
}
stranger_make gpw
GPA=$GPN-a GPB=$GPN-b GPC=$GPN-c GPC2=$GPN-c2 GPE=$GPN-e GPF=$GPN-f GPD=$GPN-d GPG=$GPN-g GPH=$GPN-h GPHNEW=$GPN-h-new
OKA=0 OKB=0 OKC=0 OKC2=0 OKE=0 OKF=0 OKG=0 OKH=0
# --- preparation, controller up, the chart's own list
gp_make "$GPB" "[\"$ALLOWED\"]" && gp_session "$GPB" && { OKB=1; GPLIVE="$GPLIVE $GPB"; pass "case b prepared: password set, a Keycloak session exists, authn has seen no sign-in"; }
gp_make "$GPC" "[\"$ALLOWED\"]" && { OKC=1; GPLIVE="$GPLIVE $GPC"; GPCSENT=$(epoch "$(ij "$GPC" .status.mailSentAt)"); pass "case c prepared: one mail sent"; }
gp_make "$GPC2" "[\"$ALLOWED\"]" && { OKC2=1; GPC2SENT=$(epoch "$(ij "$GPC2" .status.mailSentAt)"); pass "the control for case c prepared: one mail sent"; }
if gp_make "$GPE" "[\"$ALLOWED\"]" && set_password_from_mail "$(gpmail "$GPE")" "$(pw_for "$GPE")"; then OKE=1; GPLIVE="$GPLIVE $GPE"; pass "case e prepared: the person has set the password"; else fail "case e preparation"; fi
gp_make "$GPF" "[\"$ALLOWED\"]" && { OKF=1; GPLIVE="$GPLIVE $GPF"; pass "case f prepared: one mail sent"; }
gp_make "$GPG" "[\"$ALLOWED\"]" && { OKG=1; GPLIVE="$GPLIVE $GPG"; pass "case g prepared: one mail sent"; }
# case h: the account is renamed at Keycloak and the person has set the password; the sign-in comes later, while the controller is stopped
if gp_make "$GPH" "[\"$ALLOWED\"]"; then
  A "$KC/admin/realms/$REALM" | jq '.editUsernameAllowed = true' > "$W/realm-put.json" && A -X PUT "$KC/admin/realms/$REALM" -d @"$W/realm-put.json" -o /dev/null
  A "$KC/admin/realms/$REALM/users/$(gpid "$GPH")" | jq --arg n "$GPHNEW" '.username = $n' > "$W/user-put.json" && A -X PUT "$KC/admin/realms/$REALM/users/$(gpid "$GPH")" -d @"$W/user-put.json" -o /dev/null
  if [ "$(kcget "$(gpid "$GPH")" .username)" = "$GPHNEW" ] && set_password_from_mail "$(gpmail "$GPH")" "$(pw_for "$GPH")"; then
    OKH=1; GPLIVE="$GPLIVE $GPH"; pass "case h prepared: the account is renamed at Keycloak and the person has set the password"
  else fail "case h: the rename or the action pages did not work"; fi
fi
# --- one stop of the controller with the list NOT narrowed: the control of case c (a pending resend sends exactly one more mail) and the sign-in of case h
GPH_T0=0
if [ "$OKC2" = 1 ] || [ "$OKH" = 1 ]; then
  if [ "$OKC2" = 1 ]; then WAIT=$((GPC2SENT + 70 - $(date +%s))); [ "$WAIT" -gt 0 ] && sleep "$WAIT"; fi
  if ctrl_scale 0; then
    if [ "$OKC2" = 1 ]; then kubectl -n "$NS" "${ADMIN[@]}" annotate accountinvitation "$GPC2" access.krateo.io/resend=v1 access.krateo.io/resend-confirmed=v1 --overwrite >/dev/null && pass "control for c: the resend annotation is set while the controller is stopped" || fail "control for c: annotate"; fi
    if [ "$OKH" = 1 ]; then
      signin "$GPHNEW" "$(pw_for "$GPH")"
      if [ "$SIGNIN" = ok ] && [ "$(clientconfig "$GPHNEW")" = signed-in ]; then
        GPH_BEFORE="$(acct_hash "$(gpid "$GPH")") $(kcgroups "$(gpid "$GPH")") $(memberships "$GPH")"; pass "case h: the person signed in at authn under the NEW name while the controller was stopped"
      else fail "case h: the sign-in under the new name ($SIGNIN)"; OKH=0; fi
    fi
    ctrl_scale 1; GPH_T0=$(date +%s)
    if [ "$OKC2" = 1 ]; then
      await 400 "control for c: with the list as it was, the pending resend sends exactly one more mail" 2 mails "$(gpmail "$GPC2")"
      holds 30 "control for c: and no third" 2 mails "$(gpmail "$GPC2")"
    fi
  else fail "the controller would not stop"; fi
fi
# --- case a: the mail server refuses, the account exists, the controller stops BEFORE the server is back
GPAID=""
if smtp_port 1; then
  if invite "$GPA" "$(gpmail "$GPA")" "[\"$ALLOWED\"]" >/dev/null; then
    for _ in $(seq 1 60); do GPAID=$(kcuid "$GPA"); [ -n "$GPAID" ] && [ "$GPAID" != ERR ] && break; sleep 3; done
    if [ -n "$GPAID" ] && [ "$GPAID" != ERR ]; then echo "$GPAID" > "$W/gp-$GPA.id"; OKA=1; pass "case a prepared: the account exists and no mail could be sent"; else fail "case a: no account was made"; fi
  else fail "case a: the invitation was refused"; fi
else fail "case a: the mail server could not be pointed at a closed port"; fi
if [ "$OKH" = 1 ] && [ "$GPH_T0" -gt 0 ]; then
  # the controller has to run long enough to look at authn once after the sign-in; until the list narrows it asks only under the invitation's name
  WAIT=$((GPH_T0 + 85 - $(date +%s))); [ "$WAIT" -gt 0 ] && sleep "$WAIT"
  expect "$(phase "$GPH")" MailSent "case h: after the controller has looked at authn, the invitation is still MailSent (it asks under its own name only; known and on purpose)"
fi
ctrl_scale 0 || fail "the controller would not stop"
[ "$OKA" != 1 ] || expect "$(phase "$GPA")" Creating "case a: the invitation has not reached MailSent (it is $(pr "$GPA"))"
# --- while the controller is stopped: the pending resend of c, the sign-in of e
if [ "$OKC" = 1 ]; then
  WAIT=$((GPCSENT + 70 - $(date +%s))); [ "$WAIT" -gt 0 ] && sleep "$WAIT"
  kubectl -n "$NS" "${ADMIN[@]}" annotate accountinvitation "$GPC" access.krateo.io/resend=v1 access.krateo.io/resend-confirmed=v1 --overwrite >/dev/null && pass "case c: the resend annotation is set while the group is still allowed and the controller is stopped, over a minute after the first mail" || { fail "case c: annotate"; OKC=0; }
fi
if [ "$OKE" = 1 ]; then
  signin "$GPE" "$(pw_for "$GPE")"; if [ "$SIGNIN" = ok ] && [ "$(clientconfig "$GPE")" = signed-in ]; then
    GPE_BEFORE="$(acct_hash "$(gpid "$GPE")") $(kcgroups "$(gpid "$GPE")") $(memberships "$GPE")"; pass "case e: the person signed in through authn while the controller was stopped"
  else fail "case e: the sign-in through authn ($SIGNIN)"; OKE=0; fi
fi
gp_base
# --- the narrowing, held, then the mail server back, authn silent, the controller started
if narrow_held IDENTITY_LIFECYCLE_AI_ALLOWED_GROUPS "$OTHER" --set-json "accountInvitation.allowedGroups=[\"$OTHER\"]"; then
  pass "the chart allows only $OTHER and the controller is still stopped (no replica, no pod, over 15 s)"
  smtp_port 1025 && pass "the mail server is back" || fail "smtp_port 1025"
  authn_heard "case f"
  px_rule '{"target":"authn","method":"","path":"^/","action":"down"}'
  # case g: the call that disables the account (PUT on the user, as the controller sends it) fails. Its shape is proven after the fact by the proxy's own record.
  [ "$OKG" != 1 ] || px_rule "{\"target\":\"kc\",\"method\":\"PUT\",\"path\":\"/admin/realms/[^/]+/users/$(gpid "$GPG")\$\",\"action\":\"down\"}"
  expect "$(authn_proxy_code)" down "authn does not answer through the proxy (the control for case f is not blind)"
  ctrl_scale 1 && pass "the controller started with the narrowed list while authn is silent"
  # case f: no answer from authn, nothing is decided
  holds 60 "case f: with authn silent every person stays MailSent, enabled, and no mail is sent" "$(gp_want)" gp_view
  px_clear_target authn
  expect "$(authn_proxy_code)" "$AUTHN_HEARD" "authn answers through the proxy again, as before"
  if [ "$OKG" = 1 ]; then
    # case g: authn answers, the group is no longer allowed, and disabling fails: the person stays MailSent, Ready False, IdentityProviderUnavailable
    await 120 "case g: disabling fails: MailSent with IdentityProviderUnavailable" MailSent/IdentityProviderUnavailable pr "$GPG"
    expect "$(rready "$GPG")" False "case g: Ready is False"
    expect "$(ij "$GPG" '.status.nextAttemptAt // ""')" "" "case g: status.nextAttemptAt stays empty (it belongs to Creating)"
    expect "$(kcget "$(gpid "$GPG")" .enabled)" true "case g: the account is still enabled"
    expect "$(mails "$(gpmail "$GPG")")" "$(cat "$W/gp-$GPG.mails")" "case g: no mail"
    [ "$(px_count kc "PUT /admin/realms/$REALM/users/$(gpid "$GPG")( |\$)")" -ge 1 ] 2>/dev/null && pass "case g: the proxy saw the controller's PUT on the account (the blocked call is the one the controller sends)" || fail "case g: the proxy saw no PUT on the account"
  fi
  px_clear
  # cases b, c, f and a are stopped; case e: the sign-in wins
  [ "$OKB" != 1 ] || { gp_failed "$GPB" "case b"; gp_session_ended "$GPB" "case b"; expect "$(mails "$(gpmail "$GPB")")" "$(cat "$W/gp-$GPB.mails")" "case b: no more mail"; }
  [ "$OKC" != 1 ] || { gp_failed "$GPC" "case c (a pending resend)"; holds 40 "case c: no mail, the pending resend is not honoured" "$(cat "$W/gp-$GPC.mails")" mails "$(gpmail "$GPC")"; }
  [ "$OKG" != 1 ] || { gp_failed "$GPG" "case g, once the outage is over (the queue's own backoff)"; expect "$(curl -sf "$PX/status?target=kc" | grep -c "PUT /admin/realms/$REALM/users/$(gpid "$GPG") 204")" 1 "case g: and Keycloak answered the disabling PUT with 204 once the rule was gone"; }
  [ "$OKF" != 1 ] || { gp_failed "$GPF" "case f, once authn answers"; expect "$(mails "$(gpmail "$GPF")")" "$(cat "$W/gp-$GPF.mails")" "case f: no mail was sent"; }
  if [ "$OKA" = 1 ]; then
    gp_failed "$GPA" "case a (before the mail)"
    holds 40 "case a: no mail, now that the mail server is back" 0 mails "$(gpmail "$GPA")"
  fi
  if [ "$OKE" = 1 ]; then
    await 200 "case e: the person's sign-in wins: SignedIn" SignedIn phase "$GPE"
    expect "$(kcget "$(gpid "$GPE")" .enabled)" true "case e: the account is enabled"
    expect "$(acct_hash "$(gpid "$GPE")") $(kcgroups "$(gpid "$GPE")") $(memberships "$GPE")" "$GPE_BEFORE" "case e: account, groups and memberships are unchanged"
    signin "$GPE" "$(pw_for "$GPE")"; expect "$SIGNIN" ok "case e: the person can still sign in"
  fi
  if [ "$OKH" = 1 ]; then
    # case h: the sign-in under the new name is found now that the controller asks under the account's present name too
    await 150 "case h: SignedIn" SignedIn phase "$GPH"
    expect "$(rready "$GPH")/$(reason "$GPH")" "True/Available" "case h: Ready True, Available"
    expect "$(ij "$GPH" '(.status.signedInAt // "") != ""')" true "case h: status.signedInAt is set"
    expect "$(fins "$GPH")" 0 "case h: the finalizer is gone"
    expect "$(kcget "$(gpid "$GPH")" .enabled)" true "case h: the account is enabled"
    expect "$(acct_hash "$(gpid "$GPH")") $(kcgroups "$(gpid "$GPH")") $(memberships "$GPH")" "$GPH_BEFORE" "case h: account, groups and memberships are unchanged"
    signin "$GPHNEW" "$(pw_for "$GPH")"; expect "$SIGNIN" ok "case h: the person can still sign in under the new name"
  fi
  stranger_check gpw "cases a, b, c, e, f, g"
else
  fail "the narrowing did not hold the controller down (see the line above): cases a, b, c, e and f are not judged"
fi
gp_restore
# --- case d: the group itself becomes protected, its parent stays allowed
if gp_make "$GPD" "[\"$SUB\"]" && gp_session "$GPD"; then
  GPLIVE=" $GPD"; gp_base; pass "case d prepared: $SUB is allowed through its parent, the person has a session, authn saw no sign-in"
  if narrow_held IDENTITY_LIFECYCLE_AI_PROTECTED_GROUPS "$SUB" --set-json "accountInvitation.protectedGroups=[\"$PROT\",\"$SUB\"]"; then
    pass "the group $SUB is now protected, its parent $ALLOWED still allowed, and the controller is still stopped"
    ctrl_scale 1 && pass "the controller started"
    gp_failed "$GPD" "case d (the group became protected)"; gp_session_ended "$GPD" "case d"
    expect "$(mails "$(gpmail "$GPD")")" "$(cat "$W/gp-$GPD.mails")" "case d: no more mail"
  else fail "case d: the protection did not hold the controller down (see the line above)"; fi
  gp_restore
else fail "case d preparation"; fi
# --- cases i, j, k, l: the answer to "send the mail" is lost (Keycloak sends it, the controller never hears), and an account deleted by hand.
# Such an invitation says MailOutcomeUnknown and is looked at on every poll, so a narrowing takes effect when the controller starts.
GPI=$GPN-i GPJ=$GPN-j GPK=$GPN-k GPL=$GPN-l
OKI=0 OKJ=0 OKK=0
GPLOST='{"target":"kc","method":"PUT","path":"/admin/realms/[^/]+/users/[^/]+/execute-actions-email","action":"drop"}'
gp_mailed() { local c; c=$(mails "$1") && [ "$c" -ge 1 ] 2>/dev/null && echo yes || echo no; }
gp_lost_make() { # gp_lost_make <name>...: invitations whose mail request is answered by nobody. Ends with the controller STOPPED, the rule gone, the baselines taken.
  local n id ok=1 f0=$FAILS
  px_rule "$GPLOST" || { fail "the rule that drops the answer to the mail request could not be set"; return 1; }
  for n in "$@"; do invite "$n" "$(gpmail "$n")" "[\"$ALLOWED\"]" >/dev/null || { fail "$n was refused"; ok=0; }; done
  [ "$ok" = 1 ] || { px_clear; return 1; }
  for n in "$@"; do
    id=""; for _ in $(seq 1 60); do id=$(kcuid "$n"); [ -n "$id" ] && [ "$id" != ERR ] && break; sleep 3; done
    if [ -z "$id" ] || [ "$id" = ERR ]; then fail "$n: no account was made"; ok=0; continue; fi
    echo "$id" > "$W/gp-$n.id"
    await 90 "$n: Keycloak answered the mail request and the proxy dropped the answer" yes gp_dropped "$id"
    await 60 "$n: the mail arrived all the same" yes gp_mailed "$(gpmail "$n")"
    await 90 "$n: the controller says it does not know what became of the mail" MailOutcomeUnknown reason "$n"
  done
  ctrl_scale 0 || { fail "the controller would not stop"; px_clear; return 1; }
  px_clear; sleep 3
  for n in "$@"; do
    mails "$(gpmail "$n")" > "$W/gp-$n.mails"
    expect "$(phase "$n")" Creating "$n: the invitation is Creating (reason $(reason "$n"): $(rmsg "$n" | redact | head -c 120))"
    expect "$(ij "$n" '.status.mailSentAt // ""')" "" "$n: status.mailSentAt is empty (the controller never heard the answer)"
    expect "$(kcget "$(gpid "$n")" .enabled)" true "$n: the account is enabled"
    expect "$(fins "$n")" 1 "$n: the finalizer is set"
  done
  [ "$ok" = 1 ] && [ "$FAILS" = "$f0" ]
}
gp_l_view() { echo "$(phase "$GPL")/$(rready "$GPL")/$(reason "$GPL")/$(kcget "$(gpid "$GPL")" .enabled)"; }
gp_unchanged_mails() { # gp_unchanged_mails <name> <label>
  expect "$(mails "$(gpmail "$1")")" "$(cat "$W/gp-$1.mails")" "$2: no more mail than before the narrowing"
}
stranger_make gpl
# --- preparation, controller up, the chart's own list: k is an ordinary invitation (MailSent), i and j lose the answer
if gp_make "$GPK" "[\"$ALLOWED\"]"; then OKK=1; mails "$(gpmail "$GPK")" > "$W/gp-$GPK.mails"; pass "case k prepared: one mail sent, the account exists"; fi
if gp_lost_make "$GPI" "$GPJ"; then OKI=1 OKJ=1; pass "cases i and j prepared: the mail was sent, the controller did not hear, the controller is stopped"; else fail "cases i and j: the preparation did not work"; fi
if [ "$OKI" = 1 ]; then
  GPIPW=$(pw_for "$GPI")
  if set_password_from_mail "$(gpmail "$GPI")" "$GPIPW"; then
    signin "$GPI" "$GPIPW"
    if [ "$SIGNIN" = ok ] && [ "$(clientconfig "$GPI")" = signed-in ]; then
      GPI_BEFORE="$(acct_hash "$(gpid "$GPI")") $(kcgroups "$(gpid "$GPI")") $(memberships "$GPI")"
      expect "$(phase "$GPI")" Creating "case i: the person signed in at authn while the controller was stopped; the invitation is still Creating"
    else fail "case i: the sign-in at authn ($SIGNIN)"; OKI=0; fi
  else fail "case i: the action pages did not complete"; OKI=0; fi
fi
if [ "$OKK" = 1 ]; then
  GPKID=$(gpid "$GPK"); A -X DELETE "$KC/admin/realms/$REALM/users/$GPKID" -o /dev/null
  expect "$(kc_state "$GPKID")" gone "case k: the account was deleted by hand in Keycloak after the mail (controller stopped)"
  expect "$(fins "$GPK")" 1 "case k: the invitation still holds its finalizer"
fi
if [ "$OKI" = 1 ] || [ "$OKJ" = 1 ] || [ "$OKK" = 1 ]; then
  if narrow_held IDENTITY_LIFECYCLE_AI_ALLOWED_GROUPS "$OTHER" --set-json "accountInvitation.allowedGroups=[\"$OTHER\"]"; then
    pass "cases i, j, k: the chart allows only $OTHER and the controller is still stopped"
    ctrl_scale 1 && pass "the controller started with the narrowed list; authn answers"
    if [ "$OKI" = 1 ]; then
      await 150 "case i: the person's sign-in wins: SignedIn" SignedIn phase "$GPI"
      expect "$(rready "$GPI")/$(reason "$GPI")" "True/Available" "case i: Ready True, Available"
      expect "$(ij "$GPI" '.status.mailSentAt // ""')" "" "case i: status.mailSentAt is still empty (the controller never sent a mail it knows of)"
      expect "$(fins "$GPI")" 0 "case i: the finalizer is gone"
      expect "$(kcget "$(gpid "$GPI")" .enabled)" true "case i: the account is enabled"
      expect "$(acct_hash "$(gpid "$GPI")") $(kcgroups "$(gpid "$GPI")") $(memberships "$GPI")" "$GPI_BEFORE" "case i: account, groups and memberships are unchanged"
      gp_unchanged_mails "$GPI" "case i"
      signin "$GPI" "$GPIPW"; expect "$SIGNIN" ok "case i: the person can still sign in"
    fi
    if [ "$OKJ" = 1 ]; then
      gp_failed "$GPJ" "case j (no sign-in)"
      gp_unchanged_mails "$GPJ" "case j"
      holds 30 "case j: and it stays so, no further mail" "$(cat "$W/gp-$GPJ.mails")" mails "$(gpmail "$GPJ")"
    fi
    if [ "$OKK" = 1 ]; then
      await 200 "case k: Failed/GroupNotAllowed" Failed/GroupNotAllowed pr "$GPK"
      expect "$(rmsg "$GPK" | grep -c "group $ALLOWED is not allowed any more; the account no longer exists")" 1 "case k: the message says the group is not allowed any more and the account no longer exists ($(rmsg "$GPK" | redact | head -c 160))"
      expect "$(ij "$GPK" '.status.keycloakUserId // ""')" "$GPKID" "case k: status.keycloakUserId stays"
      expect "$(fins "$GPK")" 1 "case k: the finalizer stays"
      expect "$(kcusers "$GPK")" 0 "case k: no new account was made under the name"
      expect "$(kc_state "$GPKID")" gone "case k: and the old one is still gone"
      gp_unchanged_mails "$GPK" "case k"
      withdraw "$GPK"; await 200 "case k: deleting the invitation finishes" gone inv_state "$GPK"
      expect "$(kcusers "$GPK")" 0 "case k: still no account under the name after the delete"
    fi
  else fail "cases i, j, k: the narrowing did not hold the controller down (see the line above)"; fi
  gp_restore
else fail "cases i, j, k: nothing could be prepared"; fi
# --- case l: the answer is lost, then the list narrows while authn is silent: nothing is decided; when authn answers, as j
if gp_lost_make "$GPL"; then
  pass "case l prepared: the mail was sent, the controller did not hear, the controller is stopped"
  if narrow_held IDENTITY_LIFECYCLE_AI_ALLOWED_GROUPS "$OTHER" --set-json "accountInvitation.allowedGroups=[\"$OTHER\"]"; then
    pass "case l: the chart allows only $OTHER and the controller is still stopped"
    authn_heard "case l"
    px_rule '{"target":"authn","method":"","path":"^/","action":"down"}'
    expect "$(authn_proxy_code)" down "case l: authn does not answer through the proxy"
    ctrl_scale 1 && pass "case l: the controller started with the narrowed list while authn is silent"
    await 120 "case l: the controller asks authn and gets no answer" Creating/False/NameCheckUnavailable/true gp_l_view
    holds 20 "case l: authn silent: still Creating, Ready False, NameCheckUnavailable, the account enabled" "Creating/False/NameCheckUnavailable/true" gp_l_view
    [ -n "$(ij "$GPL" '.status.nextAttemptAt // ""')" ] && pass "case l: status.nextAttemptAt is set (the invitation will be looked at again)" || fail "case l: status.nextAttemptAt is empty"
    gp_unchanged_mails "$GPL" "case l, while authn is silent"
    GPLNEXT=$(ij "$GPL" '.status.nextAttemptAt // ""'); px_clear_target authn
    expect "$(authn_proxy_code)" "$AUTHN_HEARD" "case l: authn answers again, as before"
    if [ -n "$GPLNEXT" ] && [ "$GPLNEXT" != ERR ]; then W2=$(( $(epoch "$GPLNEXT") + 60 - $(date +%s) )); [ "$W2" -lt 0 ] && W2=0; [ "$W2" -gt 1200 ] && W2=1200; else W2=0; fi
    echo "      info: case l: the next look is at $GPLNEXT; the wait for the outcome is up to $((W2 + 200)) s"
    await $((W2 + 200)) "case l: with authn answering, as j: Failed/GroupNotAllowed" Failed/GroupNotAllowed pr "$GPL"
    gp_failed "$GPL" "case l (authn answers again)"
    gp_unchanged_mails "$GPL" "case l"
  else fail "case l: the narrowing did not hold the controller down"; fi
  px_clear; gp_restore
else fail "case l: the preparation did not work"; fi
stranger_check gpl "cases i, j, k and l"
# --- clean up: deleting each failed invitation deletes the account it made
for n in "$GPA" "$GPB" "$GPC" "$GPC2" "$GPF" "$GPG" "$GPD" "$GPJ" "$GPL"; do
  [ -f "$W/gp-$n.id" ] || continue
  withdraw "$n"; await 200 "$n can be deleted" gone inv_state "$n"; wd_account "$(gpid "$n")" "$n" "$n (deleting the invitation deletes the account it made)"
done
for n in "$GPE" "$GPH" "$GPI"; do withdraw "$n"; await 120 "$n (signed in) can be deleted" gone inv_state "$n"; done

}
failure_rows_after_14b() {
# =====================================================================================================================
step "14c. a realm whose user profile does not keep the attribute krateo-access-request-uid: the account is disabled and kept, and the event says why"
RA=e2e-noattr; RAMAIL=noattr@e2e.example.com
jq 'del(.attributes[]? | select(.name == "krateo-access-request-uid"))' "$W/uprofile.json" > "$W/uprofile-noattr.json"
[ "$(jq '[.attributes[]? | select(.name == "krateo-access-request-uid")] | length' "$W/uprofile.json")" = 1 ] && pass "control: the chart's profile declares the attribute, and the reduced profile does not ($(jq '[.attributes[]? | select(.name == "krateo-access-request-uid")] | length' "$W/uprofile-noattr.json") left)" || skip "realm without the attribute" "the realm chart's user profile does not declare the attribute by name, so there is nothing to take away"
if A -X PUT "$KC/admin/realms/$REALM/users/profile" -d @"$W/uprofile-noattr.json" -o /dev/null; then
  invite "$RA" "$RAMAIL" "[\"$ALLOWED\"]" >/dev/null && pass "an invitation is admitted" || fail "$RA refused"
  await 150 "$RA reaches MailSent" MailSent phase "$RA" || echo "      info: $RA in a realm without the attribute ends as $(pr "$RA"), reason '$(reason "$RA")', message: $(rmsg "$RA" | redact | head -c 300); finalizers $(fins "$RA")"
  RAID=$(kcuid "$RA")
  if [ -z "$RAID" ] || [ "$RAID" = ERR ]; then
    fail "no account was made for $RA in the realm without the attribute (see the info line above)"
    withdraw "$RA"; await 200 "the invitation is gone" gone inv_state "$RA"
  elif [ "$(kcget "$RAID" '.attributes["krateo-access-request-uid"] // [] | length')" = 0 ]; then
    pass "control: the realm dropped the attribute, the account carries no UID"
    withdraw "$RA"; await 200 "the invitation is gone" gone inv_state "$RA"
    expect "$(kc_state "$RAID")" exists "the account is kept (it cannot be shown to be this invitation's)"
    expect "$(kcget "$RAID" .enabled)" false "and it is disabled"
    expect "$(kubectl -n "$NS" get events -o json | jq -r --arg n "$RA" '[.items[] | select(.involvedObject.name == $n and (.message // "" | test("krateo-access-request-uid")))] | length > 0')" true "an event says why: it names the attribute the realm does not keep"
  else
    skip "realm without the attribute" "this realm keeps the attribute although the profile does not declare it (unmanaged attributes are on)"
    withdraw "$RA"; await 200 "the invitation is gone" gone inv_state "$RA"
  fi
  [ -z "${RAID:-}" ] || A -X DELETE "$KC/admin/realms/$REALM/users/$RAID" -o /dev/null
  A -X PUT "$KC/admin/realms/$REALM/users/profile" -d @"$W/uprofile.json" -o /dev/null && pass "the chart's user profile is put back" || die "the user profile could not be restored"
else
  fail "the reduced user profile could not be applied"
fi

# =====================================================================================================================
step "14d. the account found for the name is not the invitation's when the group is joined: nobody is added, no mail goes out, the invitation says so and looks again every minute"
UB=e2e-uid-b UB2=e2e-uid-b2 UCN=e2e-uid-c UD=e2e-uid-d UD2=e2e-uid-d2 UX=e2e-uid-x
stranger_make uid
if uid_start "$UB" yes "row B"; then
  await 240 "row B: Creating with UserIDMismatch" Creating/UserIDMismatch pr "$UB"
  expect "$(rmsg "$UB")" "$(uid_mismatch_text "$UB")" "row B: the message is exactly the contract's"
  UBNA=$(ij "$UB" '.status.nextAttemptAt // ""'); UBD=$(( $(epoch "${UBNA:-1970-01-01T00:00:00Z}") - $(date +%s) ))
  { [ -n "$UBNA" ] && [ "$UBD" -ge -5 ] && [ "$UBD" -le 70 ]; } && pass "row B: status.nextAttemptAt is set, about a minute ahead (${UBD} s)" || fail "row B: status.nextAttemptAt is '$UBNA' ($UBD s from now), want about a minute ahead"
  expect "$(ij "$UB" '.status.failures // 0')" 0 "row B: status.failures is 0"
  expect "$(mails "$UB@e2e.example.com")" 0 "row B: no mail"
  expect "$(kcget "$UID_ID" .enabled)" true "row B: nothing is disabled (the person's account)"
  expect "$(kcget "$UID_STR" .enabled)" true "row B: nothing is disabled (the stranger's account)"
  expect "$(ge_ids "$UB")/$(memberships "$UB")" "$UID_ID/1" "row B: the GroupMembership exists and names the person's own account id, not the stranger's"
  expect "$(kcgroups "$UID_ID")" "" "row B: the person was not added to any group"
  expect "$(acct_hash "$UID_STR") $(kcgroups "$UID_STR")" "$UID_STR_BEFORE" "row B: the stranger's account and groups are unchanged"
  expect "$(memberships "$UB")" 1 "row B: and the stranger has no membership of this invitation's (one only: the invitation's, for the person's id)"
  holds 40 "row B: and it stays so, no mail" "Creating/UserIDMismatch/0" sh -c "echo \"\$(kubectl -n $NS get accountinvitation $UB -o json | jq -r '.status.phase + \"/\" + ([.status.conditions[]? | select(.type == \"Ready\")][0].reason) + \"/\"')\$(curl -sf '$MP/api/v1/search?query=to:%22$UB@e2e.example.com%22' | jq -r .messages_count)\""
  # B1: the name is given back
  A -X DELETE "$KC/admin/realms/$REALM/users/$UID_STR" -o /dev/null && pass "row B1: the stranger's account is deleted" || fail "row B1: deleting the stranger"
  A "$KC/admin/realms/$REALM/users/$UID_ID" | jq --arg n "$UB" '.username = $n' > "$W/user-put.json" && A -X PUT "$KC/admin/realms/$REALM/users/$UID_ID" -d @"$W/user-put.json" -o /dev/null
  expect "$(kcget "$UID_ID" .username)" "$UB" "row B1: the person's account has its name back"
  await 300 "row B1: it goes on by itself to MailSent" MailSent phase "$UB"
  await 60 "row B1: exactly one mail" 1 mails "$UB@e2e.example.com"
  expect "$(kcgroups "$UID_ID")" "$ALLOWED" "row B1: the group is joined"
  expect "$(rready "$UB")" True "row B1: Ready is True"
  expect "$(ge_ids "$UB")" "$UID_ID" "row B1: the membership still carries the person's id"
  withdraw "$UB"; await 200 "row B1: the invitation is deleted" gone inv_state "$UB"; wd_account "$UID_ID" "$UB" "row B1"
fi
# B2: the same start, withdrawn instead
if uid_start "$UB2" yes "row B2"; then
  await 240 "row B2: Creating with UserIDMismatch" Creating/UserIDMismatch pr "$UB2"
  UB2ID=$UID_ID; UB2STR=$UID_STR; UB2BEFORE=$UID_STR_BEFORE
  withdraw "$UB2"; await 240 "row B2: the invitation is gone" gone inv_state "$UB2"
  expect "$(kc_state "$UB2ID")/$(kcget "$UB2ID" .enabled)" "exists/false" "row B2: the renamed account is kept and disabled"
  await 90 "row B2: the invitation's memberships are gone" 0 memberships "$UB2"
  expect "$(acct_hash "$UB2STR") $(kcgroups "$UB2STR")" "$UB2BEFORE" "row B2: the stranger is completely unchanged (account, groups)"
  expect "$(kc_state "$UB2STR")/$(kcget "$UB2STR" .enabled)" "exists/true" "row B2: and still enabled"
  A -X DELETE "$KC/admin/realms/$REALM/users/$UB2ID" -o /dev/null; A -X DELETE "$KC/admin/realms/$REALM/users/$UB2STR" -o /dev/null
fi
stranger_check uid "rows B, B1 and B2"
# C: the account was renamed and nobody holds the old name
if uid_start "$UCN" no "row C"; then
  await 240 "row C: Creating, waiting for the group" Creating/Creating pr "$UCN"
  expect "$(rmsg "$UCN")" "waiting for group $ALLOWED to have the person as a member" "row C: the message says it waits for the group, as the contract does"
  expect "$(mails "$UCN@e2e.example.com")" 0 "row C: no mail"
  holds 30 "row C: and it stays so" "Creating/Creating/0" sh -c "echo \"\$(kubectl -n $NS get accountinvitation $UCN -o json | jq -r '.status.phase + \"/\" + ([.status.conditions[]? | select(.type == \"Ready\")][0].reason) + \"/\"')\$(curl -sf '$MP/api/v1/search?query=to:%22$UCN@e2e.example.com%22' | jq -r .messages_count)\""
  UCNID=$UID_ID
  withdraw "$UCN"; await 240 "row C: the invitation is gone" gone inv_state "$UCN"
  A -X DELETE "$KC/admin/realms/$REALM/users/$UCNID" -o /dev/null
fi

sh_ud_state() { echo "$(pr "$UD")/$(fins "$UD")/$(kcusers "$UD")/$(mails "$UDM2")"; }
step "14e. a person comes back after the account was deleted: the name stays held, the old membership is untouched; another username works"
UDM=d-first@e2e.example.com UDM2=d-again@e2e.example.com
invite "$UD" "$UDM" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation for $UD is admitted"
await 150 "$UD reaches MailSent" MailSent phase "$UD"; await 60 "its mail arrives" 1 mails "$UDM"
UDID=$(kcuid "$UD"); UDPW=$(pw_for "$UD")
set_password_from_mail "$UDM" "$UDPW" && pass "the person set the password" || fail "$UD: the action pages did not complete"
signin "$UD" "$UDPW"; expect "$SIGNIN" ok "the person signs in"
await 150 "$UD reaches SignedIn" SignedIn phase "$UD"
UDGM=$(kubectl -n "$NS" get groupmembership -o json | jq -r --arg u "$UD" '[.items[] | select(.spec.username == $u)][0].metadata.name // ""')
{ [ -n "$UDGM" ] && [ "$(ge_ids "$UD")" = "$UDID" ]; } && pass "the membership $UDGM carries the first account's id" || fail "no membership of $UD with the account's id (got '$(ge_ids "$UD")')"
UDSPEC=$(kubectl -n "$NS" get groupmembership "$UDGM" -o json | jq -c '{spec, uid: .metadata.uid}')
withdraw "$UD"; await 120 "the invitation is deleted (after the first sign-in nothing is touched)" gone inv_state "$UD"
expect "$(kubectl -n "$NS" get groupmembership "$UDGM" -o json | jq -c '{spec, uid: .metadata.uid}')" "$UDSPEC" "its GroupMembership stays as it was"
A -X DELETE "$KC/admin/realms/$REALM/users/$UDID" -o /dev/null; expect "$(kc_state "$UDID")" gone "the account is deleted in Keycloak"
# authn keeps a name that somebody has signed in with, also when Keycloak has nobody under it any more. That is right (records name people by it), and nothing is
# cleared away here: the way on is another username.
expect "$(clientconfig "$UD")" signed-in "authn still holds the name after the account is gone"
invite "$UD" "$UDM2" "[\"$ALLOWED\"]" >/dev/null && pass "the same name is invited again (another address)" || fail "the second invitation is refused at admission"
await 150 "it fails: the username is taken" Failed/UsernameTaken pr "$UD"
expect "$(rmsg "$UD")" "the username is taken; no account was created" "the message says so"
holds 40 "and it stays so: no finalizer, no account, no mail, and it never counts as signed in" "Failed/UsernameTaken/0/0/0" sh_ud_state
expect "$(kubectl -n "$NS" get groupmembership "$UDGM" -o json | jq -c '{spec, uid: .metadata.uid}')" "$UDSPEC" "the old GroupMembership is still as it was"
withdraw "$UD"; await 60 "that invitation can be deleted at once" gone inv_state "$UD"
invite "$UD2" "$UDM2" "[\"$ALLOWED\"]" >/dev/null && pass "the person is invited under another username ($UD2)" || fail "the invitation for $UD2 is refused"
await 150 "$UD2 reaches MailSent" MailSent phase "$UD2"; UD2ID=$(kcuid "$UD2")
expect "$(ge_ids "$UD2")/$(kcgroups "$UD2ID")" "$UD2ID/$ALLOWED" "the new account is in the group, with its own id in the membership"
withdraw "$UD2"; await 200 "$UD2 is withdrawn" gone inv_state "$UD2"; wd_account "$UD2ID" "$UD2" "$UD2 (nobody signed in)"

step "14f. a GroupMembership under the name the invitation would use, for another account's id, is never taken over; a cluster administrator deletes it and the invitation goes on"
# The object is made by hand: learn the name from a first invitation that is withdrawn again (its memberships go with it), then put it back with another id.
UXM="x-first@e2e.example.com"
invite "$UX" "$UXM" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation for $UX is admitted"
await 150 "$UX reaches MailSent" MailSent phase "$UX"; UXID=$(kcuid "$UX")
UXGM=$(kubectl -n "$NS" get groupmembership -o json | jq -r --arg u "$UX" '[.items[] | select(.spec.username == $u)][0].metadata.name // ""')
kubectl -n "$NS" get groupmembership "$UXGM" -o json | jq '{apiVersion, kind, metadata: {name: .metadata.name, namespace: .metadata.namespace}, spec: (.spec + {expectedUserId: "00000000-0000-4000-8000-0000000000aa"})}' > "$W/ux-gm.json"
withdraw "$UX"; await 200 "$UX is withdrawn" gone inv_state "$UX"; wd_account "$UXID" "$UX" "$UX (nobody signed in)"
await 60 "its GroupMembership is gone" 0 sh -c "kubectl -n $NS get groupmembership $UXGM --ignore-not-found -o name | wc -l | tr -d ' '"
if [ -n "$UXGM" ] && kubectl -n "$NS" create -f "$W/ux-gm.json" >/dev/null 2>"$W/log"; then
  pass "a GroupMembership of that name exists, for another account's id"
  UXSPEC=$(kubectl -n "$NS" get groupmembership "$UXGM" -o json | jq -c '{spec, uid: .metadata.uid}')
  UXM2="x-again@e2e.example.com"
  invite "$UX" "$UXM2" "[\"$ALLOWED\"]" >/dev/null && pass "$UX is invited again" || fail "the second invitation for $UX is refused"
  await 150 "the invitation is Creating" Creating/Creating pr "$UX"
  await 60 "and says what is in the way, in the contract's words" "GroupMembership $UXGM exists with another membership; it is not overwritten and no mail is sent. If the account it is for is gone, a cluster administrator deletes it and the invitation goes on" rmsg "$UX"
  expect "$(ij "$UX" '.status.nextAttemptAt // ""')" "" "no status.nextAttemptAt (it looks again every minute on its own)"
  expect "$(mails "$UXM2")" 0 "no mail"
  holds 70 "the GroupMembership is not overwritten, and the invitation stays Creating, for more than a minute" "$UXSPEC/Creating" sh -c "echo \"\$(kubectl -n $NS get groupmembership $UXGM -o json | jq -c '{spec, uid: .metadata.uid}')/\$(kubectl -n $NS get accountinvitation $UX -o json | jq -r .status.phase)\""
  refused "a decider who deletes that GroupMembership is refused" 'forbidden' kubectl -n "$NS" --as e2e-admin --as-group admins delete groupmembership "$UXGM"
  expect "$(kubectl -n "$NS" get groupmembership "$UXGM" -o name 2>/dev/null | wc -l | tr -d ' ')" 1 "control: the refused delete left the membership"
  kubectl -n "$NS" delete groupmembership "$UXGM" --wait=false >/dev/null 2>&1 && pass "a cluster administrator deletes it" || fail "the cluster administrator's delete failed"
  await 240 "the invitation goes on to MailSent (it looks again every minute)" MailSent phase "$UX"
  UXID2=$(kcuid "$UX")
  expect "$(ge_ids "$UX")/$(kcgroups "$UXID2")" "$UXID2/$ALLOWED" "the person is in the group, and the new membership has the account's own id"
  await 60 "exactly one mail" 1 mails "$UXM2"
  withdraw "$UX"; await 200 "$UX is withdrawn again" gone inv_state "$UX"; wd_account "$UXID2" "$UX" "$UX (the second account)"
else fail "the conflicting GroupMembership could not be made: $(redact < "$W/log" | head -c 300)"; fi

# =====================================================================================================================
step "15. deleting the namespace that holds an invitation whose account exists does not hang, and the account is deleted"
NSD=e2e-nsdel; NSDMAIL=nsdel@e2e.example.com
invite "$NSD" "$NSDMAIL" "[\"$ALLOWED\"]" >/dev/null
await 150 "$NSD reaches MailSent" MailSent phase "$NSD"; NSDID=$(kcuid "$NSD")
expect "$(fins "$NSD")" 1 "its account exists and the finalizer is on"
collect statuses
stranger_make nsd
snap_live; kubectl delete ns "$NS" --wait=false >/dev/null && pass "deleting namespace $NS"
gone_ns() { local o; if o=$(kubectl get ns "$NS" -o name 2>&1); then echo present; elif grep -q NotFound <<<"$o"; then echo gone; else echo ERR; fi; }
if ! await 420 "the namespace is gone within 420 s" gone gone_ns; then
  kubectl get ns "$NS" -o json 2>&1 | jq -c '.status.conditions' | redact | head -c 1500
  kubectl -n "$NS" get accountinvitations -o json 2>&1 | jq -c '.items[]? | {name: .metadata.name, finalizers: .metadata.finalizers}' | head -5
fi
wd_account "$NSDID" "$NSD" "$NSD (its namespace was deleted)"
stranger_check nsd "$NSD"

}

leak_search() {
# =====================================================================================================================
step "16. the leak search: output, controller logs, events, conditions, audit lines and metrics"
collect final
# The positive control: values the search must find, planted through the same collection path (a pod's log).
PLP="Planted-$(openssl rand -hex 6)Aa1!"; PLT="eyJhbGciOiJub25lIn0.$(openssl rand -hex 12).$(openssl rand -hex 12)"; PLA="planted.person@e2e.example.com"
PLL="http://$KCH/realms/$REALM/login-actions/action-token?key=$PLT&client_id=x"
printf '%s\n' "$PLP" "$PLT" "$PLL" > "$CSECRETS"
# the values reach the pod through its environment and are printed from there: a "&" in a link must not reach a shell as an operator
kubectl -n mail run e2e-planted --restart=Never --image="$READER_IMAGE" --env="PLP=$PLP" --env="PLL=$PLL" --env="PLT=$PLT" --env="PLA=$PLA" --command -- sh -c 'printf "%s\n" "password=$PLP" "link=$PLL" "header=Authorization: Bearer $PLT" "mail=$PLA"' >/dev/null 2>&1
await 90 "the planted pod has printed" Succeeded sh -c "kubectl -n mail get pod e2e-planted -o jsonpath='{.status.phase}'"
mkdir -p "$CTRLART/planted"; kubectl -n mail logs e2e-planted > "$CTRLART/planted/logs-planted.log" 2>&1
cp "$OUT" "$W/output-so-far.log"; mkdir -p "$ART/output"; cp "$W/output-so-far.log" "$ART/output/output.log"
ADDRS="$W/addresses"; sort -u "$ADDRLOG" | grep -v '^$' > "$ADDRS"
# hits <dir> <class>: how many files in the directory match; ERR when grep itself fails. Never prints a matching line.
hits() { local d=$1 c=$2 r n
  case $c in
    link)   grep -rlE 'login-actions/action-token|[?&]key=eyJ' "$d" > "$W/h.out" 2>/dev/null; r=$?;;
    secret) grep -rlF -f "$3" "$d" > "$W/h.out" 2>/dev/null; r=$?;;
    bearer) grep -rlE 'Bearer [A-Za-z0-9._~+/=-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.' "$d" > "$W/h.out" 2>/dev/null; r=$?;;
    addr)   grep -rhoE '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.com' "$d" 2>/dev/null | grep -v '^noreply@' > "$W/h.out"; r=${PIPESTATUS[0]};;
    addrs)  grep -rlF -f "$3" "$d" > "$W/h.out" 2>/dev/null; r=$?;;
  esac
  n=$(wc -l < "$W/h.out" | tr -d ' ')
  [ "$r" -le 1 ] && echo "$n" || echo ERR; }
echo "      searched: $(find "$ART" -type f | wc -l) files, $(find "$ART" -type f -exec cat {} + | wc -c | tr -d ' ') bytes; $(wc -l < "$SECRETS" | tr -d ' ') secret values; $(wc -l < "$ADDRS" | tr -d ' ') test addresses"
[ "$(wc -l < "$SECRETS")" -ge 10 ] && [ "$(wc -l < "$ADDRS")" -ge "${LEAK_MIN_ADDRS:-5}" ] && pass "the search has secrets and addresses to look for (a search for nothing finds nothing)" || fail "too few values to search for ($(wc -l < "$SECRETS" | tr -d ' ') secrets, want 10; $(wc -l < "$ADDRS" | tr -d ' ') addresses, want ${LEAK_MIN_ADDRS:-5})"
[ "$(cat "$ART"/*/logs-controller.log | grep -c "$LEAK_NAME")" -ge 1 ] && pass "the collected controller log is a live one (it names a test invitation)" || fail "the controller log holds no trace of the test (an empty collection)"
read -r SNAPN SNAPI <<<"$(snap_stats "$ART")"
[ "$SNAPN" != ERR ] && [ "$SNAPN" -ge "${LEAK_MIN_STATUSES:-5}" ] && pass "the conditions snapshots hold $SNAPN invitation statuses with a message (kept while the invitations lived)" || fail "the conditions snapshots hold $SNAPN statuses with a message, fewer than ${LEAK_MIN_STATUSES:-5}"
[ "$(cat "$ART"/*/events.json | grep -c 'e2e-')" -ge 1 ] && pass "the events snapshots name test objects" || fail "the events snapshots are empty"
[ "$(cat "$ART"/*/metrics.txt | grep -c '^krateo_')" -ge 1 ] && pass "the metrics snapshots hold the controller's counters" || fail "no metrics were read"
[ "$(cat "$ART"/*/audit.json | wc -l)" -ge 1 ] && pass "the audit sink received records ($(cat "$ART"/*/audit.json | wc -l) lines)" || fail "the audit sink holds nothing"
# The control first: every class must FIND its planted value, else the search is blind.
for c in link bearer addr; do n=$(hits "$CTRLART" $c); [ "$n" != ERR ] && [ "$n" -ge 1 ] && pass "control: the '$c' search finds the planted value" || fail "control: the '$c' search is blind ($n)"; done
n=$(hits "$CTRLART" secret "$CSECRETS"); [ "$n" != ERR ] && [ "$n" -ge 1 ] && pass "control: the secret-value search finds the planted password and token" || fail "control: the secret-value search is blind ($n)"
printf '%s\n' "$PLA" > "$W/planted-addr"; n=$(hits "$CTRLART" addrs "$W/planted-addr"); [ "$n" != ERR ] && [ "$n" -ge 1 ] && pass "control: the address search finds the planted address" || fail "control: the address search is blind ($n)"
# Then the real thing. Mail links, tokens, passwords, client secrets and bearer tokens: everywhere (output included).
for c in link bearer; do expect "$(hits "$ART" $c)" 0 "no mail link or token pattern ($c) anywhere in the output, logs, events, conditions, audit lines or metrics"; done
expect "$(hits "$ART" secret "$SECRETS")" 0 "none of the $(wc -l < "$SECRETS" | tr -d ' ') generated secret values (passwords, client secrets, admin and KOG tokens, mail links) appears anywhere"
# Addresses: not in logs, events, conditions or metrics (audit lines and the script's own output may name them).
NOADDR="$W/noaddr"; mkdir -p "$NOADDR"; for f in $(cd "$ART" && find . -type f \( -name 'logs-controller.log' -o -name events.json -o -name status.json -o -name metrics.txt -o -name messages.txt \)); do mkdir -p "$NOADDR/$(dirname "$f")"; cp "$ART/$f" "$NOADDR/$f"; done
expect "$(hits "$NOADDR" addr)" 0 "no e-mail address in the controller logs, events, conditions or metrics"
expect "$(hits "$NOADDR" addrs "$ADDRS")" 0 "none of the test people's own addresses in them either"
# User ids: not in the conditions' messages (the status carries the id in its own field; a message never does).
IDS="$W/ids"; MSGS="$W/msgs"; mkdir -p "$MSGS"; A "$KC/admin/realms/$REALM/users?max=500" | jq -r '.[].id' > "$IDS.kc"
find "$ART" -name status.json -exec cat {} + | jq -r '.[] | .status.keycloakUserId // empty' > "$IDS.snap"; sort -u "$IDS.kc" "$IDS.snap" | grep -v '^$' > "$IDS"
cat "$ART"/*/messages.txt | sort -u > "$MSGS/messages.txt"
[ "$SNAPI" != ERR ] && [ "$SNAPI" -ge "${LEAK_MIN_IDS:-3}" ] && [ "$(wc -l < "$MSGS/messages.txt")" -ge "${LEAK_MIN_MSGS:-3}" ] && pass "there are $SNAPI collected account ids ($(wc -l < "$IDS" | tr -d ' ') ids searched with the realm's) and $(wc -l < "$MSGS/messages.txt" | tr -d ' ') distinct condition messages to search" || fail "too few ids or messages to search (collected account ids: $SNAPI, distinct messages: $(wc -l < "$MSGS/messages.txt" | tr -d ' '))"
mkdir -p "$CTRLART/ids"; { echo "planted message with id $(head -1 "$IDS")"; } > "$CTRLART/ids/m.txt"
n=$(hits "$CTRLART/ids" addrs "$IDS"); [ "$n" != ERR ] && [ "$n" -ge 1 ] && pass "control: the id search finds a planted id in a message" || fail "control: the id search is blind ($n)"
expect "$(hits "$MSGS" addrs "$IDS")" 0 "no user id in any condition message"
echo "      info: audit files naming a test address: $(hits "$ART" addrs "$ADDRS") of $(find "$ART" -name audit.json | wc -l | tr -d ' ')"
DONE=1
}

smoke_stop() { [ -z "${CONTROL_ONLY:-}" ] || { echo "CONTROL_ONLY is set: stopping after the control arm (a smoke run, not the suite)"; DONE=1; return 0; }; return 1; }
arm_core() { LEAK_NAME=e2e-ada; setup_stack; control_arm; smoke_stop && return 0; canary || return 0; core_rows; collect statuses; leak_search; }
arm_failures() { LEAK_NAME=e2e-mailfail; setup_stack; control_arm; smoke_stop && return 0; canary || return 0; failure_rows; failure_rows_gap; failure_rows_14b; failure_rows_after_14b; leak_search; }
# failures-14b: set-up, the control arm, row 14b and the leak search ONLY. A partial run: its summary says so, and nobody takes it for the failures arm.
arm_failures_14b() { LEAK_NAME=e2e-gp-b; LEAK_MIN_STATUSES=3; LEAK_MIN_IDS=3; LEAK_MIN_MSGS=3; LEAK_MIN_ADDRS=5; setup_stack; control_arm; smoke_stop && return 0; canary || return 0; echo "PARTIAL RUN: only row 14b (and the control arm and the leak search) runs in this mode; the other rows of the failures arm do NOT run"; failure_rows_14b; leak_search; echo "PARTIAL RUN: only row 14b ran; this is NOT the failures arm"; }

# failures-gap: set-up, the control arm, rows 17 to 19 and the leak search ONLY.
arm_failures_gap() { LEAK_NAME=e2e-gap-again; LEAK_MIN_STATUSES=1; LEAK_MIN_IDS=1; LEAK_MIN_MSGS=1; LEAK_MIN_ADDRS=3; setup_stack; control_arm; smoke_stop && return 0; canary || return 0; echo "PARTIAL RUN: only rows 17 to 19 (and the control arm and the leak search) run in this mode; the other rows of the failures arm do NOT run"; failure_rows_gap; leak_search; echo "PARTIAL RUN: only rows 17 to 19 ran; this is NOT the failures arm"; }

ver_ge() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$2" ]; }
# reserved_state <name>: none | reserved | signed-in | ERR, from authn's own Secret (a reservation carries the claim and no strategy).
reserved_state() {
  local o; o=$(kubectl -n krateo-system get secret "$1-clientconfig" -o json 2>&1) || { grep -q NotFound <<<"$o" && echo none || echo ERR; return; }
  jq -r '.metadata.annotations as $a | if ($a["authn.krateo.io/strategy"] // "") != "" then "signed-in" elif (($a["authn.krateo.io/claim"] // "") != "" and ($a["authn.krateo.io/reserved-at"] // "") != "") then "reserved" else "other" end' <<<"$o"
}
arm_reservation() {
  step "R. name reservation with authn (needs authn >= 0.82.0, which answers signedIn; chart accessRequest.authn.usernameReserve.enabled)"
  if ! ver_ge "$AUTHN_VERSION" 0.82.0; then
    skip "name reservation: AUTHN_VERSION is $AUTHN_VERSION; it needs >= 0.82.0 (authn's check answers signedIn, its mapping has spec.usernameReserve)."
    DONE=1; return 0
  fi
  RESERVE=1 LEAK_NAME=e2e-ada; LEAK_MIN_IDS=4; LEAK_MIN_ADDRS=6; setup_stack; control_arm; smoke_stop && return 0
  # Order of the set-up: authn-crds, then authn, then the chart (which makes the controller's mapping with usernameReserve.allowed and
  # the switch). An older CRD would drop the field without a word, so the object is read back and the field must really be there.
  expect "$(kubectl -n krateo-system get deploy -o json | jq -r '[.items[] | select(.metadata.name | test("authn")) | .spec.template.spec.containers[].image] | map(select(test("authn:"))) | .[0] // "none" | sub("@.*"; "") | sub(".*:"; "")')" "$AUTHN_VERSION" "the running authn is the version asked for"
  expect "$(kubectl get crd serviceaccounts.serviceaccount.authn.krateo.io -o json | jq '[.spec.versions[] | select(.served) | .schema.openAPIV3Schema.properties.spec.properties.usernameReserve != null] | any')" true "authn-crds serves spec.usernameReserve"
  expect "$(kubectl -n krateo-system get serviceaccounts.serviceaccount.authn.krateo.io identity-lifecycle-controller -o jsonpath='{.spec.usernameReserve.allowed}' 2>&1)" true "the controller's mapping, read back from the cluster, really holds usernameReserve.allowed (not pruned)"
  [ "$FAILS" -eq 0 ] || die "the set-up for reservation is not what the rows need: stopping"
  canary || return 0
  local RV=e2e-resv RVMAIL=resv@e2e.example.com
  step "R1. reserved is not signed in: the phase stays MailSent until a real sign-in"
  await 150 "the invitation for the ADA canary reaches MailSent" MailSent phase "$ADA"
  invite "$RV" "$RVMAIL" "[\"$ALLOWED\"]" >/dev/null; await 150 "$RV reaches MailSent" MailSent phase "$RV"
  expect "$(reserved_state "$RV")" reserved "control: the name really is reserved at authn (a Secret with the claim and no strategy)"
  [ "$(px_count authn 'POST /usernames/reserve')" -ge 1 ] 2>/dev/null && pass "control: authn recorded the reserve call" || fail "no reserve call reached authn"
  await 60 "an audit record username.reserve exists for $RV" 1 audit_count "$RV" '^username\.reserve$'
  local RVPW; RVPW=$(pw_for "$RV"); await 60 "the mail arrives" 1 mails "$RVMAIL"; set_password_from_mail "$RVMAIL" "$RVPW" && pass "the password is set"
  holds 130 "with the name only reserved (two polls and more) the phase stays MailSent" MailSent phase "$RV"
  signin "$RV" "$RVPW"; expect "$SIGNIN" ok "the first real sign-in"
  expect "$(reserved_state "$RV")" signed-in "the reservation became a sign-in at authn"
  await 150 "the invitation reaches SignedIn" SignedIn phase "$RV"
  step "R2. a withdrawal releases the name"
  local RW=e2e-resw RWMAIL=resw@e2e.example.com RWID
  invite "$RW" "$RWMAIL" "[\"$ALLOWED\"]" >/dev/null; await 150 "$RW reaches MailSent" MailSent phase "$RW"; RWID=$(kcuid "$RW")
  expect "$(reserved_state "$RW")" reserved "control: the name was held before the withdrawal"
  withdraw "$RW"; await 200 "the invitation is gone" gone inv_state "$RW"
  expect "$(reserved_state "$RW")" none "the name is released at authn"
  [ "$(px_count authn 'POST /usernames/release')" -ge 1 ] 2>/dev/null && pass "authn recorded the release call" || fail "no release call reached authn"
  await 60 "an audit record username.release exists for $RW" 1 audit_count "$RW" '^username\.release$'
  wd_account "$RWID" "$RW" "$RW"
  step "R3. the name is refused by authn AFTER the account exists: the account is disabled, then the invitation is Failed"
  local RX=e2e-resx
  px_rule '{"target":"authn","method":"POST","path":"/usernames/reserve","action":"pause","ms":25000,"once":true}'
  invite "$RX" "resx@e2e.example.com" "[\"$ALLOWED\"]" >/dev/null
  await 120 "the account exists while the reserve call is held up" 1 kcusers "$RX"
  kubectl -n krateo-system create secret generic "$RX-clientconfig" --from-literal=e2e=held >/dev/null && kubectl -n krateo-system annotate secret "$RX-clientconfig" "authn.krateo.io/claim=[\"oidc\",\"https://other-idp.invalid/realms/x\",\"another-subject\"]" authn.krateo.io/strategy=oidc >/dev/null \
    && pass "another identity takes the name in the meantime"
  await 120 "the invitation is Failed with UsernameTaken" Failed/UsernameTaken pr "$RX"
  local RXID; RXID=$(kcuid "$RX")
  expect "$(kcget "$RXID" .enabled)" false "the account is disabled (it could otherwise be reached through 'forgot password')"
  expect "$(ij "$RX" .status.keycloakUserId)" "$RXID" "the status keeps the id (an account exists)"
  expect "$(fins "$RX")" 1 "the finalizer stays, because there is an account"
  expect "$(rmsg "$RX" | grep -c -e "$RXID" -e 'resx@' || true)" 0 "the message holds neither the user id nor the address"
  expect "$(mails resx@e2e.example.com)" 0 "no mail was sent"
  px_clear; withdraw "$RX"; await 200 "the invitation can be deleted" gone inv_state "$RX"; kubectl -n krateo-system delete secret "$RX-clientconfig" >/dev/null
  step "R4. authn does not allow the reservation or the release: the Ready message tells an operator what to do"
  local RY=e2e-resy RZ=e2e-resz MAP=serviceaccounts.serviceaccount.authn.krateo.io
  invite "$RY" "resy@e2e.example.com" "[\"$ALLOWED\"]" >/dev/null; await 150 "$RY reaches MailSent" MailSent phase "$RY"
  kubectl -n krateo-system patch "$MAP" identity-lifecycle-controller --type merge -p '{"spec":{"usernameReserve":{"allowed":false}}}' >/dev/null && pass "authn's mapping no longer allows reserving or releasing"
  withdraw "$RY"
  await 120 "the withdrawal says what an operator must do (the message names usernameReserve)" yes sh -c "kubectl -n $NS get accountinvitation $RY -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].message}' | grep -qi usernameReserve && echo yes"
  expect "$(inv_state "$RY")" present "the invitation is not gone while the release is refused"
  expect "$(rready "$RY")" False "Ready is False"
  echo "      info: $RY: $(pr "$RY"): $(rmsg "$RY" | redact | head -c 220)"
  invite "$RZ" "resz@e2e.example.com" "[\"$ALLOWED\"]" >/dev/null
  await 150 "a new invitation says NameReservationRefused (phase Creating)" Creating/NameReservationRefused pr "$RZ"
  echo "      info: $RZ: $(rmsg "$RZ" | redact | head -c 220)"
  expect "$(ij "$RZ" '.status.nextAttemptAt // "none" | if . == "none" then "none" else "set" end')" set "the next attempt is set (the maximum delay from now)"
  expect "$(rmsg "$RZ" | grep -c -e 'resz@' -e "$(kcuid "$RZ")" || true)" 0 "the message holds neither the user id nor the address"
  kubectl -n krateo-system patch "$MAP" identity-lifecycle-controller --type merge -p '{"spec":{"usernameReserve":{"allowed":true}}}' >/dev/null && pass "the mapping allows it again"
  await 400 "the withdrawal of $RY completes by itself" gone inv_state "$RY"
  withdraw "$RZ"; await 400 "$RZ can be deleted" gone inv_state "$RZ"
  step "R3b. a binding already names the person when the reservation is made: authn answers NameBound, the invitation says so and the account does not stay open"
  local RB=e2e-resb RBID
  px_rule '{"target":"authn","method":"POST","path":"/usernames/reserve","action":"pause","ms":25000,"once":true}'
  invite "$RB" "resb@e2e.example.com" "[\"$ALLOWED\"]" >/dev/null
  await 120 "the account exists while the reserve call is held up" 1 kcusers "$RB"
  kubectl -n "$NS" create rolebinding "of-$RB" --clusterrole=view --user="$RB" >/dev/null && pass "a RoleBinding names the user in the meantime"
  await 200 "the invitation is Failed with UsernameTaken" Failed/UsernameTaken pr "$RB"
  RBID=$(kcuid "$RB")
  expect "$(rmsg "$RB" | grep -c 'RoleBinding or ClusterRoleBinding')" 1 "the message says that a binding names it"
  expect "$(kcget "$RBID" .enabled)/$(mails resb@e2e.example.com)/$(reserved_state "$RB")" "false/0/none" "the account is disabled, no mail, no reservation"
  step "R4. send again with names reserved: the old account is deleted, the name released and reserved for the new account, which signs in"
  local R4=e2e-rsend R4MAIL=rsend@e2e.example.com ID1 CL1 AT1 T0
  again_invite "$R4" "$R4MAIL"
  ask_again accountinvitation "$R4" v1; T0=$(date +%s)
  timeline "$R4" 600 "$R4MAIL" 2
  await 600 "the second mail arrives" 2 mails "$R4MAIL"; echo "      info: the second mail came $(( $(date +%s) - T0 ))s after it was asked for"
  await 150 "$R4 is MailSent again" MailSent phase "$R4"
  replaced_and_reserved "$R4" "$ID1" "$CL1"
  [ "$(ij "$R4" .status.usernameReservedAt)" != "$AT1" ] && pass "status.usernameReservedAt is that of the new account's reservation" || fail "usernameReservedAt did not move"
  set_password_from_mail "$R4MAIL" "$(pw_for "$R4")" && signin "$R4" "$(pw_for "$R4")"; expect "$SIGNIN" ok "the person signs in with the new account"
  await 150 "$R4 reaches SignedIn" SignedIn phase "$R4"
  expect "$(reserved_state "$R4")" signed-in "the reservation became a sign-in"
  step "R5. the controller stopped after the name was released and before the account was deleted: one account, one reservation"
  local R5=e2e-rstopa R5MAIL=rstopa@e2e.example.com RELEASES
  again_invite "$R5" "$R5MAIL"; RELEASES=$(px_count authn 'POST /usernames/release')
  px_rule '{"target":"kc","method":"DELETE","path":"/admin/realms/[^/]+/users/[^/]+$","action":"down"}'
  ask_again accountinvitation "$R5" v1
  await 400 "the name is released and the account not yet deleted" yes sh -c "[ \"\$(curl -sf '$PX/log?target=authn' | grep -c 'POST /usernames/release')\" -gt $RELEASES ] && echo yes"
  restart_ctrl && pass "the controller restarted between the release and the delete" || fail "controller restart"
  expect "$(kcget "$ID1" .enabled)/$(reserved_state "$R5")" "false/none" "the account is disabled, still there, and holds no name"
  px_clear
  await 600 "the second mail arrives" 2 mails "$R5MAIL"; await 150 "$R5 is MailSent again" MailSent phase "$R5"
  replaced_and_reserved "$R5" "$ID1" "$CL1"; holds 40 "and no third mail" 2 mails "$R5MAIL"
  step "R6. the controller stopped after the delete and before the new reservation: one account, one reservation"
  local R6=e2e-rstopb R6MAIL=rstopb@e2e.example.com
  again_invite "$R6" "$R6MAIL"
  px_rule '{"target":"authn","method":"POST","path":"/usernames/reserve$","action":"down"}'
  ask_again accountinvitation "$R6" v1
  await 600 "the old account is deleted" gone kc_state "$ID1"
  await 200 "the new account exists" 1 kcusers "$R6"
  restart_ctrl && pass "the controller restarted between the delete and the new reservation" || fail "controller restart"
  expect "$(reserved_state "$R6")/$(mails "$R6MAIL")" "none/1" "no reservation yet and no second mail"
  px_clear
  await 600 "the second mail arrives" 2 mails "$R6MAIL"; await 150 "$R6 is MailSent again" MailSent phase "$R6"
  replaced_and_reserved "$R6" "$ID1" "$CL1"; holds 40 "and no third mail" 2 mails "$R6MAIL"
  step "R7. the person signs in while the account is being replaced: nothing is deleted, the account is disabled, the name stays theirs"
  local R7=e2e-rsigned R7MAIL=rsigned@e2e.example.com
  again_invite "$R7" "$R7MAIL"
  px_rule '{"target":"kc","method":"PUT","path":"/admin/realms/[^/]+/users/[^/]+$","action":"down"}'
  ask_again accountinvitation "$R7" v1
  await 300 "the replacement is recorded" yes sh -c "[ -n \"\$(kubectl -n $NS get accountinvitation $R7 -o jsonpath='{.status.replacement.startedAt}')\" ] && echo yes"
  set_password_from_mail "$R7MAIL" "$(pw_for "$R7")" && signin "$R7" "$(pw_for "$R7")"; expect "$SIGNIN" ok "the person signs in before the account is disabled"
  px_clear
  await 600 "the replacement ends: SignedInDuringReplacement" SignedInDuringReplacement reason "$R7"
  expect "$(phase "$R7")/$(ij "$R7" .status.accountDisabled)" "SignedIn/true" "the invitation says SignedIn and that the account is disabled"
  expect "$(kcget "$ID1" .enabled)/$(kcusers "$R7")/$(mails "$R7MAIL")" "false/1/1" "the same account, disabled, and no other mail"
  expect "$(reserved_state "$R7")" signed-in "authn still holds the name for them"
  step "R8. an access request in the same mode: the account is replaced, though a request never reserves"
  local R8=e2e-rar R8MAIL=e2e-rar@e2e.example.com
  ar_to_mail "$R8"
  ID1=$(kcuid "$R8"); sleep 65; ask_again accessrequest "$R8" v1; T0=$(date +%s)
  timeline "$R8" 600 "$R8MAIL" 2 accessrequest; echo "      info: the second mail of the request came $(( $(date +%s) - T0 ))s after it was asked for"
  await 600 "the second mail arrives" 2 mails "$R8MAIL"
  await 150 "the request is EmailQueued again" EmailQueued ar_phase "$R8"
  [ -n "$(kcuid "$R8")" ] && [ "$(kcuid "$R8")" != "$ID1" ] && pass "the second mail is for another account" || fail "the account was not replaced"
  expect "$(kc_state "$ID1")/$(kcusers "$R8")" "gone/1" "the first account is deleted, one account has the name"
  expect "$(reserved_state "$R8")" none "no reservation was made"
  step "R9. reservation switched on with an invitation open that has none: asking again works"
  local R9=e2e-rswitch R9MAIL=rswitch@e2e.example.com
  RESERVE="" gen_il_values > "$W/il-values-noreserve.yaml"
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values-noreserve.yaml" --wait --timeout 5m > "$W/log" 2>&1 && pass "reservation switched off" || fail "helm upgrade, off"
  invite "$R9" "$R9MAIL" "[\"$ALLOWED\"]" >/dev/null; await 300 "$R9 reaches MailSent" MailSent phase "$R9"; await 60 "its mail arrives" 1 mails "$R9MAIL"
  ID1=$(kcuid "$R9"); expect "$(reserved_state "$R9")" none "control: no reservation"
  helm upgrade il "$W/identity-lifecycle" -n krateo-system -f "$W/il-values.yaml" --wait --timeout 5m > "$W/log" 2>&1 && pass "reservation switched on" || fail "helm upgrade, on"
  sleep 65; ask_again accountinvitation "$R9" v1
  await 600 "the second mail arrives" 2 mails "$R9MAIL"; await 150 "$R9 is MailSent again" MailSent phase "$R9"
  expect "$(kc_state "$ID1")" gone "the first account is deleted"
  expect "$(reserved_state "$R9")" reserved "the new account's name is reserved"
  set_password_from_mail "$R9MAIL" "$(pw_for "$R9")" && signin "$R9" "$(pw_for "$R9")"; expect "$SIGNIN" ok "the person signs in"
  await 150 "$R9 reaches SignedIn" SignedIn phase "$R9"
  step "R10. the name is granted to somebody after the account exists: nothing is deleted; with the grant gone, the account enabled and asked again, a new account with a reservation"
  local RN=e2e-rbound RNMAIL=rbound@e2e.example.com
  again_invite "$RN" "$RNMAIL"
  kubectl -n "$NS" create rolebinding "of-$RN" --clusterrole=view --user="$RN" >/dev/null && pass "a RoleBinding names the user now"
  ask_again accountinvitation "$RN" v1
  await 600 "the replacement stops: NotReplaced" NotReplaced reason "$RN"
  expect "$(ij "$RN" .status.notReplacedCause)/$(ij "$RN" .status.accountDisabled)/$(ij "$RN" '.status.usernameReservedAt // ""')" "NameUnavailable/true/" "cause NameUnavailable, the account said disabled, no reservation time"
  expect "$(rmsg "$RN" | grep -c 'RoleBinding or ClusterRoleBinding')" 1 "the message says what holds the name"
  expect "$(kcuid "$RN")/$(kcget "$ID1" .enabled)/$(reserved_state "$RN")/$(mails "$RNMAIL")" "$ID1/false/none/1" "the same account, disabled, without a reservation, and no other mail"
  kubectl -n "$NS" delete rolebinding "of-$RN" >/dev/null && pass "the binding is removed"
  kcenable "$ID1" true && pass "the account is enabled"
  await 200 "status.accountDisabled goes once the account is seen enabled" "" ij "$RN" '.status.accountDisabled // ""'
  holds 60 "enabling alone makes no reservation and sends nothing; the message stays" "none/1/NameUnavailable" sh -c "o=\$(kubectl -n $NS get accountinvitation $RN -o jsonpath='{.status.notReplacedCause}'); echo \"\$(kubectl -n krateo-system get secret $RN-clientconfig >/dev/null 2>&1 && echo some || echo none)/\$(curl -sf '$MP/api/v1/search?query=to:%22$RNMAIL%22' | jq -r .messages_count)/\$o\""
  sleep 65; ask_again accountinvitation "$RN" v2
  await 600 "the second mail arrives" 2 mails "$RNMAIL"; await 150 "$RN is MailSent again" MailSent phase "$RN"
  replaced_and_reserved "$RN" "$ID1" "$CL1"
  set_password_from_mail "$RNMAIL" "$(pw_for "$RN")" && signin "$RN" "$(pw_for "$RN")"; expect "$SIGNIN" ok "the person signs in"
  collect statuses; leak_search
}
# ask_again <kind> <name> <value>: the two annotations, as an administrator.
ask_again() { kubectl -n "$NS" "${ADMIN[@]}" annotate "$1" "$2" "access.krateo.io/resend=$3" "access.krateo.io/resend-confirmed=$3" --overwrite >/dev/null && pass "asked again ($3), confirmed" || fail "annotate $3"; }
# rclaim <name>: a digest of the claim authn holds the name for (the claim itself is never printed).
rclaim() { kubectl -n krateo-system get secret "$1-clientconfig" -o jsonpath='{.metadata.annotations.authn\.krateo\.io/claim}' 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}'; }
# again_invite <name> <mail>: an invitation whose mail arrived over a minute ago; sets ID1, CL1 and AT1 of arm_reservation.
again_invite() {
  invite "$1" "$2" "[\"$ALLOWED\"]" >/dev/null; await 300 "$1 reaches MailSent" MailSent phase "$1"; await 60 "its mail arrives" 1 mails "$2"
  ID1=$(kcuid "$1"); CL1=$(rclaim "$1"); AT1=$(ij "$1" .status.usernameReservedAt)
  expect "$(reserved_state "$1")" reserved "control: the name is reserved"; sleep 65
}
# replaced_and_reserved <name> <old id> <old claim digest>
replaced_and_reserved() {
  local id; id=$(kcuid "$1")
  [ -n "$id" ] && [ "$id" != ERR ] && [ "$id" != "$2" ] && pass "the second mail is for another account" || fail "the account was not replaced"
  expect "$(kc_state "$2")/$(kcusers "$1")" "gone/1" "the first account is deleted, one account has the name"
  expect "$(reserved_state "$1")" reserved "the name is reserved"
  [ "$(rclaim "$1")" != "$3" ] && pass "and for another identity than before" || fail "the reservation is the old account's"
  [ "$(claim_subject "$1")" = "$id" ] && pass "the reservation is for the new account's id" || fail "the claim is not the new account's"
  expect "$(kubectl -n krateo-system get secrets -o json | jq --arg u "$1" '[.items[] | select(.metadata.annotations["authn.krateo.io/username"] == $u)] | length')" 1 "exactly one Secret holds the name"
  if authn_people; then
    expect "$(kubectl -n people get people.person.authn.krateo.io -o json | jq --arg u "$1" '[.items[] | select(.spec.username == $u)] | length')" 1 "exactly one Person object for the name"
  else echo "      info: authn $AUTHN_VERSION writes no Person objects"; fi
}
# claim_subject <name>: the subject of the claim authn holds the name for (compared, never printed).
claim_subject() { kubectl -n krateo-system get secret "$1-clientconfig" -o json 2>/dev/null | jq -r '.metadata.annotations["authn.krateo.io/claim"] | fromjson | .[2]' 2>/dev/null; }


# browse_lines <app|noapp> [log]: one check for each line the browser stage must have printed (the person with a code app, or the person without one). A
# missing line is a FAIL that says what the browser did print under that name. Never a code, a key, a password or a token: of a token only the acr is printed.
browse_lines() {
  local m=$1 log=${2:-$W/browse.log}
  need() { # need <line prefix> <label>
    grep -q "^$1" "$log" && pass "$2 ($1)" || fail "$2: no '$1' - the browser printed: $(grep -E "^${1%%=*}=" "$log" | head -2 | redact | cut -c1-200)"; }
  acr() { # acr <name> <label> <gold|notgold>: the acr the token carried, as the browser read it (printed: it is not a secret)
    local v; v=$(sed -n "s/^$1=//p" "$log" | head -1 | cut -d' ' -f1)
    case $3 in
      gold) [ "$v" = gold ] && pass "$2: the token's acr is gold ($1)" || fail "$2: the token's acr is '${v:-nothing}', not gold ($1)";;
      *) [ -n "$v" ] && [ "$v" != none ] && [ "$v" != gold ] && pass "$2: the token's acr is '$v', not gold, and it was read ($1)" || fail "$2: the token's acr is '${v:-nothing}' (it must be read, and not gold) ($1)";;
    esac; }
  need 'LOGINFORM=shown' "the first plain sign-in started in a new browser context (no cookies) and showed the user name and password form"
  need 'OTP=notasked' "the plain sign-in went from the password to the redirect with a code and no page for a code"
  need 'AUTHN=200' "authn accepted that sign-in"
  need 'TOTPSELFTEST=ok' "the browser's code generator reproduced the RFC 6238 vectors"
  need 'WRONGSELFTEST=ok' "the wrong-code generator never gives the code of a neighbouring time step"
  if [ "$m" = app ]; then
    acr ACR_PLAIN "a plain request of that session (the control)" notgold
    need 'GOLDOTP=asked' "the gold request (acr_values=gold, as the portal sends it) showed the page for the code, with no redirect code before it"
    need 'GOLDOTPWRONG=refused' "a wrong code was refused and still gave no redirect code"
    need 'GOLDOTPRIGHT=accepted' "the right code of an unused time step gave the redirect code"
    acr ACR_GOLD "the gold sign-in" gold
    if [ "${REALM_FLOW_ON:-0}" = 1 ]; then
      need 'REALMFORM=shown' "the account console (a client with no flow binding of its own) showed the sign-in form"
      need 'REALMOTP=asked' "and, in a PLAIN sign-in (no acr_values), the realm's own browser flow asked for the code of the person's code app"
      need 'REALMOTPRIGHT=accepted' "the right code of an unused time step gave the redirect code there"
    fi
  else
    need 'GOLDSETUP=asked' "a gold request without a code app showed the page to SET UP the app (input[name=totp]), with no redirect code and no page for a code"
    acr ACR_ABANDON "after the set-up page was left, a plain request" notgold
    need 'GOLDSETUPDONE=' "the gold request with the set-up finished ended in a code or in the page for the code"
    acr ACR_SETUP "the gold request with the set-up finished" gold
    need 'GOLD2FORM=shown' "a further gold request from a new browser context showed the password form"
    need 'GOLD2OTP=asked' "and then the page for the code (not a code without the question)"
    need 'GOLD2OTPRIGHT=accepted' "the right code of an unused time step gave the redirect code"
    acr ACR_GOLD2 "the further gold sign-in" gold
    if [ "${REALM_FLOW_ON:-0}" = 1 ]; then
      need 'REALMFORM=shown' "the account console showed the sign-in form (before the person had a code app)"
      need 'REALMPLAIN=notasked' "and a person with no code app was asked for no code there"
    fi
  fi
}
# brute_limit: 1 when one wrong code stays below the realm's brute-force limit (read from the realm), else 0; prints what it read.
brute_limit() {
  local r; r=$(A "$KC/admin/realms/$REALM" | jq -r '[.bruteForceProtected, (.failureFactor // 0), (.permanentLockout // false)] | @tsv') || { echo 0; return 1; }
  echo "      info: the realm's brute-force settings (protected, failure factor, permanent lockout): $r" >&2
  [ -n "$r" ] || { echo 0; return 1; }
  case "$r" in false*) echo 1;; true*) [ "$(cut -f2 <<<"$r")" -ge 3 ] 2>/dev/null && echo 1 || echo 0;; *) echo 0;; esac
}

arm_browser() {
  grep -q '^kind: KeycloakAuthenticationFlow$' "$REALM_RENDERED" 2>/dev/null || die "the browser arms need the realm chart rendered with its step-up ladder (stepUpLadder.enabled, realm.attributes acr.loa.map, oidcConfig.stepUp, --api-versions .../KeycloakClientFlowBindingConfiguration): the code of the app is asked at a step-up in that realm"
  LEAK_NAME=e2e-ivy; LEAK_MIN_IDS=2; LEAK_MIN_ADDRS=2; LEAK_MIN_MSGS=2; setup_stack; control_arm; smoke_stop && return 0; canary || return 0
  step "B. the core journey in a real headless browser ($BROWSER_IMAGE, playwright $PLAYWRIGHT_VERSION)"
  local IVY=e2e-ivy IVYMAIL=ivy@e2e.example.com
  invite "$IVY" "$IVYMAIL" "[\"$ALLOWED\"]" >/dev/null && pass "the invitation for $IVY is admitted"
  await 150 "$IVY reaches MailSent" MailSent phase "$IVY"; await 60 "the mail arrives" 1 mails "$IVYMAIL"
  local IVYID IVYPW url
  IVYID=$(kcuid "$IVY"); IVYPW=$(pw_for "$IVY")
  kubectl -n idp create configmap browse --from-file=browse.js="$ROOT/hack/e2e-browse.js" >/dev/null
  browse() { # browse <stage>: runs the script in a pod; its log goes to $W/browse.log
    local url=${AUTHZ_URL:-}
    kubectl -n idp delete pod browse --ignore-not-found >/dev/null 2>&1
    kubectl -n idp create secret generic browse-in --from-literal=PW="$IVYPW" --from-literal=LINK="${BLINK:-}" --from-literal=AUTHZ="$url" --from-literal=AUTHZ_GOLD="${AUTHZ_GOLD:-}" --from-literal=VER_PLAIN="${VER_PLAIN:-}" --from-literal=VER_GOLD="${VER_GOLD:-}" --dry-run=client -o yaml | kubectl -n idp apply -f - >/dev/null
    gen_browse_pod "$@" | kubectl -n idp apply -f - >/dev/null
    for _ in $(seq 1 300); do case "$(kubectl -n idp get pod browse -o jsonpath='{.status.phase}' 2>/dev/null)" in Succeeded|Failed) break;; esac; sleep 2; done
    kubectl -n idp logs browse > "$W/browse.log" 2>&1
    case "$(kubectl -n idp get pod browse -o jsonpath='{.status.phase}' 2>/dev/null)" in Succeeded|Failed) ;; *) echo "      the browser pod did not finish in 10 minutes: $(kubectl -n idp get pod browse -o jsonpath='{.status.phase} {.status.containerStatuses[0].state}' 2>&1 | redact | head -c 300)" >&2;; esac
    kubectl -n idp get pod browse -o jsonpath='{.status.phase}'
  }
  browse_end() { # what the browser printed (secrets masked; the code line never), then the rest of the run that does not need the browser
    grep -v '^CODE=' "$W/browse.log" | redact | tail -6 | sed 's/^/      browser: /'; collect statuses; leak_search; }
  # Before the journey: no Keycloak, a few seconds. The code comes in a redirect; the request event must see it (and page.route alone is the control that it does not).
  BST=$(browse redirtest)
  grep '^REDIRTEST_OLD=' "$W/browse.log" | sed 's/^/      /'
  if [ "$BST" = Succeeded ] && grep -q '^REDIRTEST=ok' "$W/browse.log"; then pass "the browser reads the code from a redirect to a refused address (the request event; no Keycloak involved)"
  else fail "the browser did not read the code from a test redirect (pod $BST); the journey goes on"; grep -v '^CODE=' "$W/browse.log" | redact | tail -4 | sed 's/^/      browser: /'; fi
  BLINK=$(mail_link "$IVYMAIL") && note_secret "$BLINK" && pass "the link of the mail is kept (never printed)" || fail "no link"
  # Two authorization requests, each with its own PKCE pair: the plain one (authn's authCodeURL) and the step-up one, the way the portal sends it:
  # authn's stepUpAuthCodeURL for this provider (the same URL with acr_values and max_age set from the OIDCConfig's stepUp).
  local url gurl
  pkce; VER_PLAIN=$VER; note_secret "$VER_PLAIN"
  url=$(curl -sf "$AUTHNP/strategies" | jq -r '.[] | select(.kind=="oidc" and .name=="keycloak") | .extensions.authCodeURL'); case "$url" in *code_challenge=*) ;; *) url="$url&code_challenge=$CH&code_challenge_method=S256";; esac
  pkce; VER_GOLD=$VER; note_secret "$VER_GOLD"
  gurl=$(curl -sf "$AUTHNP/strategies" | jq -r '.[] | select(.kind=="oidc" and .name=="keycloak") | .extensions.stepUpAuthCodeURL // empty')
  [ -n "$gurl" ] && pass "authn advertises the step-up request for this provider (stepUpAuthCodeURL)" || { fail "authn's /strategies has no stepUpAuthCodeURL: the OIDCConfig has no stepUp, or authn is too old"; return 0; }
  case "$gurl" in *code_challenge=*) ;; *) gurl="$gurl&code_challenge=$CH&code_challenge_method=S256";; esac
  [ "$(sed -nE 's/.*[?&]acr_values=([^&]*).*/\1/p' <<<"$gurl")" = gold ] && pass "the step-up request carries acr_values=gold (with max_age=$(sed -nE 's/.*[?&]max_age=([^&]*).*/\1/p' <<<"$gurl"))" || fail "the step-up request does not carry acr_values=gold"
  AUTHZ_URL=$url; AUTHZ_GOLD=$gurl
  if [ -n "${BROWSER_TOTP:-}" ]; then
    # The person with a code app. The mail also asks for the app: password and app are set up in one visit; the code is asked at the gold request only.
    WRONG_OK=$(brute_limit); [ "$WRONG_OK" = 1 ] && pass "one wrong code stays below the realm's brute-force limit" || fail "the realm's brute-force settings do not allow one wrong code (or could not be read): the wrong-code control cannot run"
    BST=$(browse totp)
    browse_lines app
    if [ "$BST" = Succeeded ] && grep -q '^DONE=totp' "$W/browse.log"; then pass "the browser set the password and a code app in one visit and reports the code app set up ($(grep '^PAGE=' "$W/browse.log" | head -1 | cut -c1-80))"
    else fail "the code app stage did not finish (pod $BST): the row ends here"; browse_end; return 0; fi
    expect "$(A "$KC/admin/realms/$REALM/users/$IVYID/credentials" | jq '[.[] | select(.type == "otp")] | length')" 1 "Keycloak holds one authenticator credential for the person"
    browser_landing "with the code app"
  else
    # The person without one: the plain sign-in, then the gold requests of the same session (the set-up page is shown, never a token with acr gold before it is finished).
    BST=$(browse password)
    if [ "$BST" = Succeeded ] && grep -q '^DONE=password' "$W/browse.log"; then pass "the browser opened the link, set the password, and reports the stage done ($(grep '^PAGE=' "$W/browse.log" | head -1 | cut -c1-80))"
    else fail "the password stage did not finish (pod $BST): the row ends here"; browse_end; return 0; fi
    browser_landing "without the code app"
    expect "$(kcget "$IVYID" '[.emailVerified, (.requiredActions | length)] | @tsv')" "$(printf 'true\t0')" "Keycloak: email verified, no action left"
    expect "$(A "$KC/admin/realms/$REALM/users/$IVYID/credentials" | jq '[.[] | select(.type == "otp")] | length')" 0 "the person has no code app yet (the control for the set-up page)"
    holds 40 "a password is not a sign-in: the phase stays MailSent" MailSent phase "$IVY"
    WRONG_OK=0
    BST=$(browse login)
    browse_lines noapp
    if [ "$BST" = Succeeded ]; then pass "the browser's sign-in and its gold requests finished"; else fail "the browser's sign-ins did not finish (pod $BST): the row ends here"; browse_end; return 0; fi
    expect "$(A "$KC/admin/realms/$REALM/users/$IVYID/credentials" | jq '[.[] | select(.type == "otp")] | length')" 1 "the set-up inside the gold request left one authenticator credential"
  fi
  BLINK=""
  await 30 "authn wrote the credential" signed-in clientconfig "$IVY"
  groups_in_token "$IVY" "the groups are in the token at the first sign-in (the invited group, and no other Keycloak group)"
  await 150 "the invitation reaches SignedIn" SignedIn phase "$IVY"
  collect statuses; leak_search
}


# RENDER_ONLY=1: no cluster. Everything the arms feed to kubectl and helm is generated with stand-in values and parsed, and the
# chart of this tree is rendered with each set of values. Every check can fail: a deliberately broken file must be refused.
render_only() {
  local g d="$W/render"; mkdir -p "$d"
  IMAGE=registry.invalid/controller:0.0.0; REALM=realm-x; KCH=keycloak.idp.svc.cluster.local:8080; KC="http://$KCH"
  ILC_SECRET_NAME=ilc-secret; ILC_SECRET_KEY=client-secret; IVY=e2e-ivy; REDIR="https://portal.invalid/cb?x=1"; BLINK=""
  AUTHN_IMAGE_DIGEST=sha256:0000; ADMINPW=x; RUNKEY=x; NS_NAME=e2e-nostamp; PORTAL_CLIENT_ID=${PORTAL_CLIENT_ID:-krateo-portal}; CS=x
  # the checker: every document parses; a manifest has apiVersion and kind; a values file is a mapping
  cat > "$d/check.py" <<'PY'
import sys, yaml
path, kind = sys.argv[1], sys.argv[2]
docs = [x for x in yaml.safe_load_all(open(path)) if x is not None]
assert docs, "no document"
for x in docs:
    assert isinstance(x, dict), "not a mapping"
    if kind == "manifest": assert x.get("apiVersion") and x.get("kind"), "no apiVersion/kind"
print(len(docs))
PY
  printf 'a: {b: 1}}\n' > "$d/broken.yaml"
  python3 -I "$d/check.py" "$d/broken.yaml" values >/dev/null 2>&1 && fail "control: the checker accepted a file with one brace too many" || pass "control: the checker refuses a file with one brace too many"
  chk() { # chk <label> <manifest|values> <generator...>
    local l=$1 k=$2 o; shift 2
    "$@" > "$d/$l.yaml" 2>"$d/$l.err" && o=$(python3 -I "$d/check.py" "$d/$l.yaml" "$k" 2>&1) && pass "$l renders and parses ($o document(s))" || fail "$l: $(tail -c 300 "$d/$l.err") $(python3 -I "$d/check.py" "$d/$l.yaml" "$k" 2>&1 | tail -2)"
  }
  for g in mail obs idp_a idp_b kog_config mapping_a mapping_b nostamp browse_pod; do chk "$g" manifest "gen_$g" x; done
  python3 -I -c 'import sys,yaml;print(yaml.safe_load(open(sys.argv[1]))["spec"]["containers"][0]["args"][0])' "$d/browse_pod.yaml" > "$d/browse-pod.sh" 2>/dev/null && bash -n "$d/browse-pod.sh" \
    && grep -q 'cp /app/browse.js /w/browse.js' "$d/browse-pod.sh" && grep -q 'exec node /w/browse.js' "$d/browse-pod.sh" && grep -q "playwright@$PLAYWRIGHT_VERSION" "$d/browse-pod.sh" \
    && pass "the browser pod's script is valid shell, copies the script beside the module, installs the pinned playwright with retries and starts from there" || fail "the browser pod's script is wrong"
  chk invitation manifest gen_invitation e2e-name person@e2e.example.com '["/g"]'
  chk invitation-nogroups manifest gen_invitation e2e-name person@e2e.example.com
  chk authn_values values gen_authn_values; chk oasgen_values values gen_oasgen_values; chk upgrade_values values gen_upgrade_values
  RESERVE="" chk il_values values gen_il_values
  RESERVE=1 chk il_values_reserve values gen_il_values
  BROWSER_TOTP=1 chk il_values_totp values gen_il_values
  UL_SECRET=1 chk il_values_names values gen_il_values
  [ "$(python3 -I -c 'import yaml,sys;print(yaml.safe_load(open(sys.argv[1]))["accessRequest"].get("email",{}).get("actions",[]))' "$d/il_values.yaml")" = "[]" ] \
    && [ "$(python3 -I -c 'import yaml,sys;print("CONFIGURE_TOTP" in yaml.safe_load(open(sys.argv[1]))["accessRequest"]["email"]["actions"])' "$d/il_values_totp.yaml")" = True ] \
    && pass "the code-app action is off by default and on with BROWSER_TOTP" || fail "the code-app action does not follow BROWSER_TOTP"
  # the switch really moves the value (a render that ignores it would still parse)
  [ "$(python3 -I -c 'import yaml,sys;print(yaml.safe_load(open(sys.argv[1]))["accessRequest"]["authn"].get("usernameReserve",{}).get("enabled",False))' "$d/il_values.yaml")" = False ] \
    && [ "$(python3 -I -c 'import yaml,sys;print(yaml.safe_load(open(sys.argv[1]))["accessRequest"]["authn"]["usernameReserve"]["enabled"])' "$d/il_values_reserve.yaml")" = True ] \
    && pass "the reservation switch is off by default and on with RESERVE" || fail "the reservation switch does not follow RESERVE"
  # the browser script: it loads its module when it is a copy beside node_modules (and not when it is a symlink elsewhere, as the mounted file is),
  # and its code generator holds the RFC 6238 vectors. A stand-in module; no browser is started.
  if command -v node >/dev/null 2>&1; then
    local bd="$d/browse-js"; mkdir -p "$bd/real" "$bd/mount" "$bd/work/node_modules/playwright"
    echo 'exports.chromium = { launch: async () => { throw new Error("no browser here"); } };' > "$bd/work/node_modules/playwright/index.js"
    cp "$ROOT/hack/e2e-browse.js" "$bd/real/browse.js"; ln -s "$bd/real/browse.js" "$bd/mount/browse.js"
    ( cd "$bd/mount" && STAGE=selftest node browse.js >/dev/null 2>&1 ) && fail "control: the mounted symlink found a module that is not beside it" || pass "control: run from the mounted symlink's place, the module is not found (what the pod did before)"
    cp "$bd/mount/browse.js" "$bd/work/browse.js"
    expect "$(cd "$bd/work" && STAGE=selftest node browse.js 2>&1 | head -4 | tr '\n' ' ')" "URLSELFTEST=ok ACCTSELFTEST=ok TOTPSELFTEST=ok WRONGSELFTEST=ok " "the copy beside the module loads, the redirect-address reader is right, the five RFC 6238 vectors hold and the wrong code is never a neighbouring step's"
    cat > "$bd/work/flow.test.js" <<'JSEOF'
// A stand-in for the browser and for Keycloak's step-up ladder: the sign-in sequences of browse.js are run against it and the lines they print are collected.
// Levels: a plain sign-in gives acr silver (level 1); a gold request needs level 2: the page for the code (a person with a code app) or the set-up page (a
// person without) comes first. A code of a time step already used is refused, as Keycloak does.
const b = require('./browse.js');
const prefix = 'http://portal.invalid/cb';
const secret = b.rfcKey();
const jwt = (acr) => 'h.' + Buffer.from(JSON.stringify({ acr })).toString('base64url') + '.s';
async function run(fn, mode, hasApp, wrongOk) {
  let vnow = 1700000000000; const clock = { now: () => vnow, sleep: async (ms) => { vnow += ms; } };
  const world = { hasApp, used: new Set() };
  const lines = []; const orig = console.log; console.log = (l) => lines.push(String(l));
  const browser = { newContext: async () => { const ctx = { level: 0 }; return { newPage: async () => {
    let state = 'blank', pendingGold = false; const vals = {}; let handler = null;
    const emit = (acr) => { handler && handler({ url: () => prefix + '?code=c-' + acr + '&state=s', isNavigationRequest: () => true }); state = 'done'; };
    const next = () => { // what a gold request meets with the level reached so far
      if (mode === 'goldfree') return emit('gold');
      state = world.hasApp ? 'otp' : 'setup'; };
    const page = {
      on: (e, f) => { if (e === 'request') handler = f; },
      route: async () => {},
      goto: async (u) => {
        const gold = /acr_values=gold/.test(u); pendingGold = gold;
        if (mode === 'session' && !gold) return emit('silver');
        if (ctx.level >= (gold ? 2 : 1)) return emit(ctx.level >= 2 ? 'gold' : 'silver');
        if (gold && ctx.level >= 1) return next();
        state = 'login'; },
      locator: (sel) => ({
        count: async () => {
          const on = { login: ['#username', '#password', '#kc-login'], otp: ['input[name="otp"]', '#kc-login'], setup: ['input[name="totp"]', '#kc-totp-secret-key', '#saveTOTPBtn'] }[state] || [];
          return on.includes(sel) ? 1 : 0; },
        first: () => ({ innerText: async () => { if (sel === '#kc-totp-secret-key') return secret; throw new Error('none'); } }),
      }),
      waitForSelector: async () => {}, waitForLoadState: async () => {},
      fill: async (sel, v) => { vals[sel] = v; },
      click: async (sel) => {
        if (sel === '#saveTOTPBtn') {
          const v = vals['input[name="totp"]'], k = Math.floor(vnow / 30000);
          if (b.totp(secret, vnow) !== v || world.used.has(k)) return;
          world.used.add(k); world.hasApp = true; ctx.level = 2;
          if (mode === 'setupotp') { state = 'otp'; return; }
          return emit('gold'); }
        if (state === 'login') { ctx.level = 1;
          if (pendingGold) return next();
          if (mode === 'otpplain' && world.hasApp) { state = 'otp'; return; }
          return emit('silver'); }
        if (state === 'otp') {
          const v = vals['input[name="otp"]'], k = Math.floor(vnow / 30000);
          const good = [-1, 0, 1].some((d) => b.totp(secret, vnow + d * 30000) === v) && !world.used.has(Math.floor(vnow / 30000));
          if (mode === 'acceptany' || good) { world.used.add(k); ctx.level = 2; emit('gold'); }
        }
      },
      title: async () => 'stand-in', evaluate: async () => '', close: async () => {},
    };
    return page; } }; } };
  const fetch = async (url, init) => {
    if (/oidc\/login/.test(url)) { const get = !init || !init.method || init.method === 'GET'; return { status: get ? 200 : 405, ok: get, json: async () => ({}) }; } // authn's login is a GET
    const code = new URLSearchParams(init.body).get('code');
    return { status: 200, ok: true, json: async () => ({ id_token: jwt(code.replace(/^c-/, '')) }) };
  };
  const o = { authz: 'http://kc/auth?client_id=portal&redirect_uri=' + encodeURIComponent(prefix), gold: 'http://kc/auth?client_id=portal&redirect_uri=' + encodeURIComponent(prefix) + '&acr_values=gold&max_age=300',
    prefix, user: 'u', pw: 'p', tokenUrl: 'http://kc/token', authnUrl: 'http://authn', verPlain: 'v1', verGold: 'v2', fetch, clock, waitMs: 300, wrongOk,
    digits: 6, period: 30, alg: 'sha1', secret: hasApp ? secret : '', lastStep: hasApp ? Math.floor(vnow / 30000) : -1 };
  if (hasApp) world.used.add(Math.floor(vnow / 30000));   // the set-up used a code of this step
  let ok;
  try { ok = await fn(browser, o); } finally { console.log = orig; }
  return { ok, lines };
}
const has = (r, p) => r.lines.some((l) => l.startsWith(p));
const all = (r, ps) => ps.every((p) => has(r, p));
(async () => {
  const res = [];
  const A = (n, v) => res.push([n, v]);
  let r = await run(b.runWithApp, 'good', true, true);
  A('app', r.ok === true && all(r, ['LOGINFORM=shown', 'OTP=notasked', 'AUTHN=200', 'ACR_PLAIN=silver', 'GOLDOTP=asked', 'GOLDOTPWRONG=refused', 'GOLDOTPRIGHT=accepted', 'ACR_GOLD=gold']));
  r = await run(b.runWithApp, 'goldfree', true, true);
  A('appgoldfree', r.ok === false && has(r, 'GOLDOTP=skipped') && !has(r, 'GOLDOTP=asked') && !has(r, 'ACR_GOLD'));
  r = await run(b.runWithApp, 'otpplain', true, true);
  A('appotpplain', r.ok === false && has(r, 'OTP=asked') && !has(r, 'OTP=notasked') && !has(r, 'AUTHN'));
  r = await run(b.runWithApp, 'acceptany', true, true);
  A('appacceptany', r.ok === false && has(r, 'GOLDOTPWRONG=accepted'));
  r = await run(b.runWithApp, 'good', true, false);
  A('appnowrong', r.ok === true && has(r, 'GOLDOTPWRONG') === false && has(r, 'GOLDOTPRIGHT=accepted'));
  r = await run(b.runWithApp, 'session', true, true);
  A('appsession', r.ok === false && has(r, 'LOGINFORM=absent') && !has(r, 'LOGINFORM=shown'));
  r = await run(b.runWithoutApp, 'good', false, false);
  A('noapp', r.ok === true && all(r, ['LOGINFORM=shown', 'OTP=notasked', 'AUTHN=200', 'GOLDSETUP=asked', 'ACR_ABANDON=silver', 'GOLDSETUPDONE=code', 'ACR_SETUP=gold', 'GOLD2FORM=shown', 'GOLD2OTP=asked', 'GOLD2OTPRIGHT=accepted', 'ACR_GOLD2=gold']));
  r = await run(b.runWithoutApp, 'goldfree', false, false);
  A('nogoldfree', r.ok === false && has(r, 'GOLDSETUP=skipped') && !has(r, 'GOLDSETUP=asked') && !has(r, 'ACR_SETUP'));
  r = await run(b.runWithoutApp, 'setupotp', false, false);
  A('nosetupotp', r.ok === true && all(r, ['GOLDSETUPDONE=otp', 'GOLDBOTP=asked', 'GOLDBOTPRIGHT=accepted', 'ACR_SETUP=gold', 'ACR_GOLD2=gold']));
  console.log(res.map(([n, v]) => n + '=' + (v ? 'ok' : 'WRONG')).join(' '));
})();
JSEOF
    sed 's/287082/000000/' "$bd/work/browse.js" > "$bd/work/broken.js"
    ( cd "$bd/work" && STAGE=selftest node broken.js >/dev/null 2>&1 ) && fail "control: a wrong vector was accepted" || pass "control: a wrong RFC vector is refused"
    expect "$(cd "$bd/work" && node flow.test.js 2>&1 | tail -1)" "app=ok appgoldfree=ok appotpplain=ok appacceptany=ok appnowrong=ok appsession=ok noapp=ok nogoldfree=ok nosetupotp=ok" "the sign-in sequences against a stand-in for the step-up ladder: the form, no page for a code in a plain sign-in, the page for the code (or the set-up page) at the gold request, the wrong code, the right code of an unused step, the acr read from the token; each of: a code without the question, a code page in a plain sign-in, no form, a wrong code accepted, a gold code without the set-up ends the run"
    sed "s/out(tag + .OTP=asked.);//" "$bd/work/browse.js" > "$bd/work/broken3.js"
    expect "$(cd "$bd/work" && sed "s#'./browse.js'#'./broken3.js'#" flow.test.js > flow3.test.js && node flow3.test.js 2>&1 | tail -1 | grep -c "app=WRONG")" 1 "control: a browser script that never says OTP=asked fails the stand-in test"
  else
    skip "browser script checks" "node is not installed here"
  fi
  # log_verdict on stand-in logs: the summary lines of green runs of each arm pass; a wrong arm, a partial run, a failure, a skipped step, a count below the floor do not
  lv() { # lv <arm> <floor> <lines...>: the verdict's exit status for a log of these lines
    local la=$1 lf=$2; shift 2; printf '%s\n' "$@" > "$d/lv.log"; log_verdict "$d/lv.log" "$la" "$lf" > "$d/lv.out" 2>&1 && echo yes || echo no; }
  LVC="SUMMARY FAILS=0 PASSES=194 SKIPPED=0 COMMIT=5f55f0fe65959e816e53e99f65a7eced83ff48ff ARM=core+hardened-realm+realmflow"
  LVB="SUMMARY FAILS=0 PASSES=128 SKIPPED=0 COMMIT=b816aefba2c3619927cfe5fdbf8b30bccaf9dd9a ARM=browser+hardened-realm+realmflow"
  LVT="SUMMARY FAILS=0 PASSES=123 SKIPPED=0 COMMIT=b816aefba2c3619927cfe5fdbf8b30bccaf9dd9a ARM=browser-totp+hardened-realm+realmflow"
  LVF="SUMMARY FAILS=0 PASSES=545 SKIPPED=0 COMMIT=8f8114736d3e8f1ba51efbb1c3722aa02c0a7a87 ARM=failures"
  LVU="SUMMARY FAILS=0 PASSES=287 SKIPPED=0 COMMIT=5f55f0fe65959e816e53e99f65a7eced83ff48ff ARM=upgrade-off"
  expect "$(lv core 194 "PASS  x" "ALL PASS (194 checks)" "$LVC")" yes "the verdict accepts a green core run (summary line of a real run)"
  expect "$(lv browser 128 "ALL PASS (128 checks)" "$LVB")" yes "the verdict accepts a green browser run"
  expect "$(lv browser-totp 123 "ALL PASS (123 checks)" "$LVT")" yes "the verdict accepts a green browser-totp run"
  expect "$(lv failures 545 "ALL PASS (545 checks)" "$LVF")" yes "the verdict accepts a green failures run"
  expect "$(lv upgrade-off 287 "ALL PASS (287 checks)" "$LVU")" yes "the verdict accepts a green upgrade-off run"
  expect "$(lv browser 128 "ALL PASS (123 checks)" "$LVT")" no "the verdict: a browser-totp summary is not a browser run"
  expect "$(lv browser-totp 123 "ALL PASS (128 checks)" "$LVB")" no "the verdict: a browser summary is not a browser-totp run"
  expect "$(lv core 194 "ALL PASS (128 checks)" "$LVB")" no "the verdict: another arm's summary is not core's"
  expect "$(lv core 194 "ALL PASS (194 checks)" "SUMMARY FAILS=0 PASSES=194 SKIPPED=0 COMMIT=5f55f0f ARM=core")" no "the verdict: core without the hardened realm is refused"
  expect "$(lv core 194 "ALL PASS (194 checks)" "SUMMARY FAILS=0 PASSES=194 SKIPPED=0 COMMIT=5f55f0f ARM=core+hardened-realm+norealmflow")" no "the verdict: core without the realm's own flow is refused"
  expect "$(lv failures 545 "ALL PASS (545 checks)" "SUMMARY FAILS=0 PASSES=545 SKIPPED=0 COMMIT=8f81147 ARM=failures-PARTIAL")" no "the verdict: a partial run is refused"
  expect "$(lv failures 1 "ALL PASS (3 checks); PARTIAL: only the rows" "SUMMARY FAILS=0 PASSES=3 SKIPPED=0 COMMIT=8f81147 ARM=failures-gap-PARTIAL")" no "the verdict: a partial mode is refused for the failures arm"
  expect "$(lv failures 545 "1 FAILED (544 checks passed; the run ended early: no)" "SUMMARY FAILS=1 PASSES=544 SKIPPED=0 COMMIT=8f81147 ARM=failures")" no "the verdict: a run with a failure is refused"
  expect "$(lv failures 545 "ALL PASS (545 checks)" "SKIPPED  something" "SUMMARY FAILS=0 PASSES=545 SKIPPED=1 COMMIT=8f81147 ARM=failures")" no "the verdict: a run with a skipped step is refused"
  expect "$(lv failures 600 "ALL PASS (545 checks)" "$LVF")" no "the verdict: fewer checks than the floor is refused"
  expect "$(lv failures 545 "ALL PASS (545 checks)" "$LVF" "exit=0")" no "the verdict: a log that does not end with the summary is refused"
  expect "$(lv failures 545 "$LVF")" no "the verdict: a summary without an ALL PASS line is refused"
  expect "$(log_verdict "$d/none.log" core 1 >/dev/null 2>&1 && echo yes || echo no)" no "the verdict: a missing log is refused"
  # the versions named in the script's defaults are the ones in the workflow's env block (that block is the one place they are chosen)
  versions_equal() { # versions_equal <script> <workflow>: prints the names that differ, or nothing
    python3 -I - "$1" "$2" <<'VEOF'
import re, sys, yaml
script = open(sys.argv[1]).read()
env = (yaml.safe_load(open(sys.argv[2])) or {}).get("env", {})
bad = []
for name in ("KOG_VERSION", "OASGEN_VERSION", "SNOWPLOW_VERSION", "AUTHN_VERSION", "REALM_CHART_VERSION", "UPGRADE_FROM"):
    m = re.search(r'^(?:[A-Z_]+="[^"]*" )*' + name + r'="\$\{' + name + r':-([^}]*)\}"', script, re.M)
    if not m: bad.append(name + " (no default in the script)")
    elif str(env.get(name)) != m.group(1): bad.append("%s (script %s, workflow %s)" % (name, m.group(1), env.get(name)))
print(" ".join(bad))
VEOF
  }
  WF="$ROOT/.github/workflows/e2e-accountinvitation-flow.yaml"
  if [ -f "$WF" ]; then
    expect "$(versions_equal "$ROOT/hack/e2e-accountinvitation-flow.sh" "$WF")" "" "the versions in the script's defaults are the workflow's env block (kog, oasgen, snowplow, authn, realm chart, upgrade-from)"
    sed 's/KOG_VERSION: "0.32.0"/KOG_VERSION: "0.0.1"/' "$WF" > "$d/wf-changed.yaml"
    expect "$(versions_equal "$ROOT/hack/e2e-accountinvitation-flow.sh" "$d/wf-changed.yaml" | cut -c1-12)" "KOG_VERSION " "control: a changed version in the workflow is found"
  else
    skip "versions equal to the workflow's" "no workflow file in this tree"
  fi
  # the controller's own identity may only get, list, watch and update invitations, and delete them while a period is set: every use of it in this script is an
  # update (replace) or a question (can-i), but for the one deletion of the retention rows
  expect "$(grep -E -- '--as "[$]SAC"' "$ROOT/hack/e2e-accountinvitation-flow.sh" | grep -Ev ' replace (--subresource=status )?-f -| auth can-i ' | sed -E 's/.* (delete accountinvitation) .*/\1/')" "delete accountinvitation" "every use of the controller's identity is a replace (an update) or a question, but for one deletion; never a patch or label"
  expect "$(grep -E -- '--as "[$]SAC"' "$ROOT/hack/e2e-accountinvitation-flow.sh" | grep -c ' replace -f -')" 1 "control: that search finds the one place the controller's identity is used"
  echo '{"metadata":{"name":"x","resourceVersion":"7","managedFields":[{}],"labels":{"a":"b"}},"spec":{}}' > "$d/inv.json"
  ( NS=x
    kubectl() { case "$*" in *"get accountinvitation"*) cat "$d/inv.json";; *"replace -f -"*) cat > "$d/replaced.json"; echo replaced;; *) echo "unexpected: $*" >&2; return 1;; esac; }
    ctrl_update x '.metadata.finalizers = [$f]' --arg f "$FINALIZER" >/dev/null 2>&1 && ctrl_update x '.metadata.labels = ((.metadata.labels // {}) + {"e2e-touch": "1"})' >/dev/null 2>&1 ) \
    && expect "$(jq -c '[.metadata.finalizers, .metadata.labels, (.metadata | has("managedFields")), .metadata.resourceVersion]' "$d/replaced.json")" '[null,{"a":"b","e2e-touch":"1"},false,"7"]' "ctrl_update keeps the object and its version and changes only what it is told (the last of two calls shown)" \
    || fail "ctrl_update did not run against a stand-in kubectl"
  # the leak search's counting, fed with example snapshots: the statuses with a message and the account ids are counted over every snapshot
  local sd="$d/snaps"; mkdir -p "$sd/live-1" "$sd/live-2" "$sd/live-3" "$sd/empty"
  echo '[{"name":"a","status":{"keycloakUserId":"id-a","conditions":[{"message":"m1"}]}},{"name":"b","status":{"keycloakUserId":"id-b","conditions":[{"message":"m2"}]}}]' > "$sd/live-1/status.json"
  echo '[{"name":"b","status":{"keycloakUserId":"id-b","conditions":[{"message":"m2"},{"message":""}]}},{"name":"c","status":{"keycloakUserId":"id-c","conditions":[{"message":"m3"}]}},{"name":"d","status":{"conditions":[{"message":""}]}}]' > "$sd/live-2/status.json"
  : > "$sd/live-3/status.json"
  expect "$(snap_stats "$sd")" "4 3" "the snapshot count: 4 statuses with a message and 3 distinct ids (a status without a message or an id adds nothing, an empty snapshot is harmless)"
  expect "$(snap_stats "$sd/empty")" "0 0" "control: no snapshot counts as none, not as a pass"
  # the realm chart's render, when one is given: everything the set-up takes from it must be there
  if [ -n "${REALM_RENDERED:-}" ] && [ -f "$REALM_RENDERED" ]; then
    local k
    for k in "KeycloakClient identity-lifecycle" "KeycloakServiceAccountRoleMapping identity-lifecycle" "KeycloakClientDefaultClientScope identity-lifecycle" "KeycloakClient ${PORTAL_CLIENT_ID}" KeycloakUserProfile KeycloakGroup KeycloakRealm; do
      # shellcheck disable=SC2086
      chart_docs $k > "$d/doc.json" 2>"$d/doc.err" && pass "the realm chart renders: $k ($(wc -l < "$d/doc.json" | tr -d ' ') document(s))" || fail "the realm chart's render lacks: $k ($(tail -c 160 "$d/doc.err"))"
    done
    chart_docs KeycloakClientDefaultClientScope identity-lifecycle 2>/dev/null | jq -e -s 'any(.[]; .clientScope == "kc-admin-api")' >/dev/null && pass "the controller's client gets kc-admin-api in the chart" || fail "the chart does not give the controller's client kc-admin-api"
    expect "$(fresh_uuid | awk '{print length($0)}')-$([ "$(fresh_uuid)" != "$(fresh_uuid)" ] && echo differ)" "36-differ" "fresh_uuid makes a full-length UUID, a new one each time"
    expect "$(chart_docs KeycloakRealm | jq -r '.emailTheme // "unset"')" "$EMAIL_THEME" "the realm chart's render carries emailTheme=$EMAIL_THEME (render it with --set realm.emailTheme=$EMAIL_THEME)"
    chart_docs KeycloakClientDefaultClientScope no-such-client >/dev/null 2>&1 && fail "control: a client the chart does not render was found" || pass "control: a client the chart does not render is not found"
  elif [ -n "${RENDER_REQUIRE_INPUTS:-}" ]; then
    fail "the realm chart's render was not given (REALM_RENDERED) and this run requires it"
  else
    skip "realm chart checks" "REALM_RENDERED is not given"
  fi
  # the released chart the upgrade arm starts from: its schema must take the arm's starting values, and they must render
  if [ -n "${RELEASED_CHART_DIR:-}" ] && [ -d "$RELEASED_CHART_DIR" ]; then
    "$ROOT/hack/values-for-schema.sh" "$d/upgrade_values.yaml" "$RELEASED_CHART_DIR/values.schema.json" > "$d/released-values.yaml" 2>/dev/null \
      && pass "the upgrade arm's starting values fit the released chart's schema ($(sed -n 's/^version: //p' "$RELEASED_CHART_DIR/Chart.yaml" | head -1))" || fail "the starting values do not fit the released chart's schema"
    helm template il "$RELEASED_CHART_DIR" -n krateo-system -f "$d/released-values.yaml" --set accessRequest.authn.usernameCheckCRDVerified=true > "$d/released.rendered" 2>"$d/released.err" \
      && [ "$(grep -c '^kind: Deployment' "$d/released.rendered")" -ge 1 ] && pass "the released chart renders with the arm's starting values" || fail "the released chart does not render with the arm's starting values: $(tail -c 300 "$d/released.err")"
    [ "$(grep -c 'account-invitation' "$d/released.rendered")" = 0 ] && pass "and the released chart holds no invitation object (the arm's baseline)" || fail "the released chart holds invitation objects"
  elif [ -n "${RENDER_REQUIRE_INPUTS:-}" ]; then
    fail "the released chart was not given (RELEASED_CHART_DIR) and this run requires it"
  else
    skip "released chart checks" "RELEASED_CHART_DIR is not given"
  fi
  # the upgrade arm's comparison of the released chart with this tree's, feature off: told apart, nothing hidden
  printf '> - name: IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS\n> value: VERIFY_EMAIL,UPDATE_PASSWORD\n' > "$d/known.diff"
  expect "$(split_known_diff "$d/known.diff")" "2 0" "the known difference alone is recognised (2 lines known, none unexplained)"
  printf '> - name: IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS\n> value: VERIFY_EMAIL,UPDATE_PASSWORD\n> something: new\n' > "$d/unknown.diff"
  expect "$(split_known_diff "$d/unknown.diff")" "2 1" "control: one more added line is NOT explained"
  printf '< - name: IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS\n< value: VERIFY_EMAIL,UPDATE_PASSWORD\n' > "$d/removed.diff"
  expect "$(split_known_diff "$d/removed.diff")" "0 2" "control: the same lines REMOVED are not the known difference"
  printf '> value: VERIFY_EMAIL,UPDATE_PASSWORD\n' > "$d/half.diff"
  expect "$(split_known_diff "$d/half.diff")" "0 1" "control: half of the known difference is not accepted"
  { cat "$d/known.diff"; printf "> identity.krateo.io/shared-membership: 'true'\n> - patch\n"; } > "$d/known4.diff"
  expect "$(split_known_diff "$d/known4.diff")" "4 0" "the known difference with the GroupMembership controller's two lines is recognised (4 lines known, none unexplained)"
  { cat "$d/known4.diff"; printf '> - patch\n'; } > "$d/patch2.diff"
  expect "$(split_known_diff "$d/patch2.diff")" "4 1" "control: the verb patch added a second time is NOT explained"
  { cat "$d/known4.diff"; printf "> - name: IDENTITY_LIFECYCLE_GLOBAL_RECONCILE_RATE\n> value: '30'\n"; } > "$d/known6.diff"
  expect "$(split_known_diff "$d/known6.diff")" "6 0" "the known difference with the reconcile rate at its default is recognised (6 lines known, none unexplained)"
  { cat "$d/known4.diff"; printf "> - name: IDENTITY_LIFECYCLE_GLOBAL_RECONCILE_RATE\n> value: '31'\n"; } > "$d/rate31.diff"
  expect "$(split_known_diff "$d/rate31.diff")" "4 2" "control: the reconcile rate at another value is NOT explained"
  { cat "$d/known6.diff"; printf '> terminationGracePeriodSeconds: 60\n'; } > "$d/known7.diff"
  expect "$(split_known_diff "$d/known7.diff")" "7 0" "the known difference with the time to stop is recognised (7 lines known, none unexplained)"
  { cat "$d/known6.diff"; printf '> terminationGracePeriodSeconds: 90\n'; } > "$d/stop90.diff"
  expect "$(split_known_diff "$d/stop90.diff")" "6 1" "control: another time to stop is NOT explained"
  # manifest_content: a comment is not a change; a changed value and a "#" line inside a value are
  printf 'kind: A\nmetadata: {labels: {helm.sh/chart: x-1, app: a}}\nspec: {n: 1}\ndata:\n  s: |\n    # one\n    run\n' > "$d/m1"; { echo '# a comment (>= 0.29.0)'; sed 's/x-1/x-2/' "$d/m1"; } > "$d/m2"
  expect "$(diff <(manifest_content < "$d/m1") <(manifest_content < "$d/m2") | grep -c '^[<>]')" 0 "a comment and the chart's version label are not a change"
  expect "$(diff <(manifest_content < "$d/m1") <(sed 's/n: 1/n: 2/' "$d/m1" | manifest_content) | grep -c '^[<>]')" 2 "control: a changed value is a change"
  expect "$(diff <(manifest_content < "$d/m1") <(sed 's/# one/# two/' "$d/m1" | manifest_content) | grep -c '^[<>]')" 2 "control: a '#' line inside a value is content"
  printf '' | manifest_content > /dev/null 2>&1 && fail "an empty manifest is accepted" || pass "control: an empty manifest is refused"
  # the JSON the proxy is given
  local n=0 r
  while IFS= read -r r; do n=$((n+1)); jq -e . <<<"$r" >/dev/null 2>&1 || fail "a proxy rule is not JSON: $r"; done < <(grep -oE "^ *px_rule '[{][^']*[}]'" "$ROOT/hack/e2e-accountinvitation-flow.sh" | sed -E "s/^ *px_rule '//; s/'\$//")
  [ "$n" -ge 3 ] && pass "$n proxy rules parse as JSON (at least 3 were found)" || fail "only $n proxy rules found"
  # the chart of this tree with each set of values
  cp -R "$ROOT/helm/identity-lifecycle" "$d/chart"; sed -i.bak 's/CHART_VERSION/0.0.0-e2e/g' "$d/chart/Chart.yaml" "$d/chart/values.yaml"
  local v
  for v in il_values il_values_reserve il_values_totp il_values_names; do
    helm template il "$d/chart" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true --set accessRequest.authn.usernameReserve.crdVerified=true -f "$d/$v.yaml" > "$d/$v.rendered" 2> "$d/$v.herr" && python3 -I -c 'import sys,yaml;d=[x for x in yaml.safe_load_all(open(sys.argv[1])) if x];k={x["kind"] for x in d};assert "Deployment" in k, k;assert any(x["kind"].endswith("Policy") for x in d), "no invitation policy"' "$d/$v.rendered" 2>"$d/$v.perr" \
      && pass "helm template of this tree's chart with $v works and holds the controller and the invitation policies" || fail "helm template with $v: $(tail -c 400 "$d/$v.herr") $(tail -c 200 "$d/$v.perr")"
  done
  helm template il "$d/chart" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true --set accessRequest.authn.usernameReserve.crdVerified=true -f "$d/il_values.yaml" --set-json "accountInvitation.allowedGroups=[\"$OTHER\"]" > /dev/null 2>"$d/h3.err" && pass "helm template with the narrowed allowedGroups works" || fail "narrowed allowedGroups: $(tail -c 300 "$d/h3.err")"
  printf 'accountInvitation: {enabled: true, allowedGroups: 5}\n' > "$d/bad.yaml"
  helm template il "$d/chart" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true --set accessRequest.authn.usernameReserve.crdVerified=true -f "$d/il_values.yaml" -f "$d/bad.yaml" > /dev/null 2>&1 && fail "control: the chart's schema accepted allowedGroups: 5" || pass "control: the chart's schema refuses allowedGroups: 5"
  helm template il "$d/chart" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true --set accessRequest.authn.usernameReserve.crdVerified=true -f "$d/upgrade_values.yaml" > /dev/null 2>"$d/h4.err" && pass "the upgrade arm's starting values render with the chart of this tree" || fail "upgrade values: $(tail -c 300 "$d/h4.err")"
  if [ -s "$d/released.rendered" ]; then
    # the real comparison: the released chart and this tree's, the arm's own values, the feature off
    helm template il "$d/chart" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true -f "$d/upgrade_values.yaml" > "$d/tree-off.rendered" 2>"$d/h8.err" || fail "this tree's chart with the feature off does not render: $(tail -c 300 "$d/h8.err")"
    diff <(manifest_content < "$d/released.rendered") <(manifest_content < "$d/tree-off.rendered") > "$d/real.diff"
    read -r K U <<<"$(split_known_diff "$d/real.diff")"
    expect "$K $U" "$KNOWN_LINES 0" "released chart against this tree with the feature off: only the known difference from other merged work (known $K, unexplained $U)"
    [ "$(grep -c 'account-invitation' "$d/tree-off.rendered")" = 0 ] && pass "this tree with the feature off renders no invitation object" || fail "this tree with the feature off renders invitation objects"
    # the groups service stays off, and with it on the same reading sees it (so the zero is not blind)
    [ "$(grep -c 'identity-lifecycle-groups\|IDENTITY_LIFECYCLE_GROUPS' "$d/tree-off.rendered")" = 0 ] && pass "the groups service is off: nothing of it is rendered" || fail "the groups service is rendered with its default values"
    helm template il "$d/chart" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true -f "$d/upgrade_values.yaml" --set groups.enabled=true --set groups.provider=keycloak --set groups.allowedOrigin=https://portal.example.com \
      --set groups.keycloak.url=http://k:8080 --set groups.keycloak.realm=r --set groups.keycloak.clientId=c --set groups.keycloak.clientSecretRef.name=s --set groups.keycloak.clientSecretRef.key=k --set 'groups.protected={/admins}' \
      --set 'extraEnv[0].name=OTEL_ENABLED' --set-string 'extraEnv[0].value=true' --set 'extraEnv[1].name=OTEL_EXPORTER_OTLP_ENDPOINT' --set-string 'extraEnv[1].value=http://o:4318' > "$d/groups-on.rendered" 2>"$d/h9.err"
    [ "$(grep -c 'identity-lifecycle-groups\|IDENTITY_LIFECYCLE_GROUPS' "$d/groups-on.rendered")" -ge 1 ] && pass "control: with the groups service on, the same reading finds it" || fail "control: the groups service on renders nothing: $(tail -c 300 "$d/h9.err")"
    for v in il_values il_values_reserve il_values_totp; do [ "$(grep -c 'identity-lifecycle-groups\|IDENTITY_LIFECYCLE_GROUPS' "$d/$v.rendered")" = 0 ] && pass "$v: no groups service is rendered" || fail "$v renders the groups service"; done
  fi
  helm template il "$d/chart" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true --set accessRequest.authn.usernameReserve.crdVerified=true -f "$d/upgrade_values.yaml" --set accountInvitation.enabled=true --set 'accountInvitation.allowedGroups={/team-a}' > /dev/null 2>"$d/h5.err" && pass "the upgrade arm's switched-on render works" || fail "switch on: $(tail -c 300 "$d/h5.err")"
  # ---- the upgrade arm's own pieces: the values it feeds the released chart and this tree's, the request files, the snapshots, the pod reading
  AI_ON=0 chk il_values_off values gen_il_values
  START_RELEASED=1 REL_REPO=registry.invalid/rel/controller REL_TAG=9.9.9 AI_ON=0 chk il_values_rel values gen_il_values
  ar_v() { python3 -I -c 'import sys,yaml;v=yaml.safe_load(open(sys.argv[1]));print(eval(sys.argv[2]))' "$d/$1.yaml" "$2"; }
  expect "$(ar_v il_values 'v["accountInvitation"]["enabled"]')/$(ar_v il_values_off 'v["accountInvitation"]["enabled"]')" "True/False" "the invitation switch follows AI_ON (on by default, off with AI_ON=0)"
  expect "$(ar_v il_values_off 'v["image"]["repository"]+":"+v["image"]["tag"]')/$(ar_v il_values_rel 'v["image"]["repository"]+":"+v["image"]["tag"]')" "registry.invalid/controller:0.0.0/registry.invalid/rel/controller:9.9.9" "the tree's values carry the tree's image and the released start carries the released one"
  expect "$(ar_v il_values_rel 'v["accountInvitation"]["enabled"]')" False "the released start's values hold the invitation feature off"
  helm template il "$d/chart" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true -f "$d/il_values_off.yaml" > "$d/off.rendered" 2>"$d/off.err" \
    && [ "$(grep -c '^kind: Deployment' "$d/off.rendered")" -ge 1 ] && [ "$(grep -c 'account-invitation' "$d/off.rendered")" = 0 ] \
    && pass "this tree's chart with il_values_off renders the controller and no invitation object (the control with it on is the il_values render above)" || fail "il_values_off: $(tail -c 300 "$d/off.err")"
  if [ -n "${RELEASED_CHART_DIR:-}" ] && [ -d "$RELEASED_CHART_DIR" ]; then
    read -r rr rt <<<"$(released_image "$RELEASED_CHART_DIR")"
    [ -n "$rr" ] && [ "$rt" = "$(sed -n 's/^version: //p' "$RELEASED_CHART_DIR/Chart.yaml" | head -1)" ] && pass "the released chart's image is read from its values: $rr:$rt" || fail "released_image gives '$rr' '$rt'"
    START_RELEASED=1 REL_REPO=$rr REL_TAG=$rt AI_ON=0 gen_il_values > "$d/il_values_rel2.yaml"
    "$ROOT/hack/values-for-schema.sh" "$d/il_values_rel2.yaml" "$RELEASED_CHART_DIR/values.schema.json" > "$d/il_values_rel2-pruned.yaml" 2>/dev/null \
      && pass "the arm's real starting values fit the released chart's schema" || fail "the arm's starting values do not fit the released chart's schema"
    helm template il "$RELEASED_CHART_DIR" -n krateo-system --set accessRequest.authn.usernameCheckCRDVerified=true -f "$d/il_values_rel2-pruned.yaml" > "$d/rel2.rendered" 2>"$d/rel2.err" \
      && grep -q "image: \"\\?$rr:$rt" "$d/rel2.rendered" && pass "the released chart renders the controller with its own image $rr:$rt" || fail "released render: $(tail -c 300 "$d/rel2.err")"
    diff <(manifest_content < "$d/rel2.rendered") <(manifest_content < "$d/off.rendered") > "$d/real2.diff"
    read -r K U <<<"$(split_known_diff "$d/real2.diff")"
    expect "$K $U" "$KNOWN_LINES 0" "the arm's real values: the released chart against this tree with the feature off differ in the known lines only (known $K, unexplained $U)"
  fi
  # the request the fixtures file, and the snapshot comparison (a stand-in kubectl and Keycloak reader)
  chk ar manifest gen_ar e2e-x x@e2e.example.com
  expect "$(jq -r '[.metadata.name, .spec.username, .spec.decision, .spec.source] | join(" ")' <<<"$(gen_ar e2e-x x@e2e.example.com)")" "e2e-x e2e-x Pending portal" "a request is filed Pending, for the username it is named after"
  ( NS=ns
    kubectl() { case "$*" in *"get accessrequest"*"-o json"*) echo '{"metadata":{"uid":"u1","annotations":{"a":"b"},"finalizers":[]},"spec":{"email":"x@e2e.example.com","username":"x"},"status":{"phase":"EmailQueued","keycloakUserId":"k1","conditions":[{"type":"Ready","status":"False","reason":"R","lastTransitionTime":"t1"}]}}';;
      *"get groupmembership"*) echo '{"items":[{"metadata":{"name":"g1","uid":"gu"},"spec":{"username":"x"},"status":{"phase":"Member"}}]}';; *) return 1;; esac; }
    kcuid() { echo k1; }; kcget() { echo "k1	x	x@e2e.example.com	E2E	x	true	false	"; }; kcgroups() { echo /tenants; }; mails() { echo 1; }
    W="$d"; ar_snap a x; ar_snap b x
    ar_status x | jq -e 'has("phase") and (.conditions[0] | has("lastTransitionTime") | not)' >/dev/null && echo STATUS_OK ) > "$d/ar-snap.out" 2>&1
  grep -q STATUS_OK "$d/ar-snap.out" && pass "ar_status keeps the status and drops lastTransitionTime" || fail "ar_status: $(tail -c 300 "$d/ar-snap.out")"
  expect "$(grep -cE '^(mails: 1|groups: /tenants|memberships: \[\{)' "$d/ar-a-x.strict")" 3 "the strict snapshot of a request holds its mail count, its groups and its memberships"
  expect "$( W="$d"; o=$(ar_same a b "same" x); grep -c '^PASS' <<<"$o")" 1 "two equal snapshots compare as unchanged"
  sed 's/^mails: 1$/mails: 2/' "$d/ar-b-x.strict" > "$d/ar-c-x.strict"; cp "$d/ar-b-x.status" "$d/ar-c-x.status"
  expect "$( W="$d"; o=$(ar_same a c "moved" x); grep -c '^FAIL' <<<"$o")" 1 "control: one more mail makes the comparison fail"
  printf 'ERR account unreadable or absent\n' > "$d/ar-e-x.strict"; cp "$d/ar-a-x.status" "$d/ar-e-x.status"
  expect "$( W="$d"; o=$(ar_same a e "unreadable" x); grep -c '^FAIL' <<<"$o")" 1 "control: an unreadable snapshot fails (a failed read is not 'unchanged')"
  # the controller pod reading and the roll check, with a stand-in kubectl that serves one pod
  ( kubectl() { case "$*" in *"get deploy identity-lifecycle-controller"*) echo '{"spec":{"selector":{"matchLabels":{"app":"c"}}}}';;
      *"get pods"*) echo '{"items":[{"metadata":{"name":"p1"},"spec":{"containers":[{"image":"img:1"}]},"status":{"containerStatuses":[{"imageID":"sha256:new","restartCount":0,"ready":true}]}},{"metadata":{"name":"gone","deletionTimestamp":"t"},"spec":{"containers":[{"image":"img:0"}]},"status":{"containerStatuses":[{"imageID":"sha256:old","restartCount":0,"ready":true}]}}]}';; *) return 1;; esac; }
    ctrl_ready() { return 0; }
    diagnose() { echo DIAGNOSE_CALLED; }; leak_search() { echo LEAK_CALLED; }
    printf 'p1\timg:1\tsha256:new\t0\ttrue\n' > "$d/pods.want"; ctrl_pods > "$d/pods.got"; cmp -s "$d/pods.want" "$d/pods.got" && echo PODS_OK
    o1=$(check_roll x img:1 sha256:old 0); echo "ROLL_GOOD $(grep -c '^PASS' <<<"$o1")/$(grep -c '^FAIL' <<<"$o1")"
    o2=$(check_roll x img:1 sha256:new 0); echo "ROLL_SAMEID $(grep -c '^FAIL' <<<"$o2")"
    o3=$(check_roll x img:2 '' 0); echo "ROLL_WRONGIMG $(grep -c '^FAIL' <<<"$o3") $(grep -c 'DIAGNOSE_CALLED' <<<"$o3") $(grep -c 'LEAK_CALLED' <<<"$o3") $(grep -c 'no replica\|exactly one' <<<"$o3")" ) > "$d/pods.out" 2>&1
  grep -q PODS_OK "$d/pods.out" && pass "ctrl_pods reads one running pod and skips the terminating one" || fail "ctrl_pods: $(tail -c 300 "$d/pods.out")"
  grep -q '^ROLL_GOOD [0-9]*/0$' "$d/pods.out" && pass "check_roll passes a pod with the wanted image, a new image id, Ready and no restart" || fail "check_roll on a good pod: $(grep ROLL "$d/pods.out")"
  grep -q '^ROLL_SAMEID [1-9]' "$d/pods.out" && pass "control: check_roll fails when the image id did not change" || fail "control: check_roll accepted the same image id"
  grep -q '^ROLL_WRONGIMG [1-9] 1 1' "$d/pods.out" && pass "control: check_roll fails when the pod runs another image, prints the diagnostics, runs the leak search and ends the arm" || fail "control: check_roll accepted another image"
  expect "$(printf 'ok line\nError: forbidden: User cannot list\nno matches for kind "X" in version "v1"\nFailed to watch *v1.Foo\n' | log_bad)" 3 "the log scan counts forbidden, no matches for kind and failed watch lines and passes a plain line"
  # the state readers of the switching steps, with stand-in readers
  expect "$( pr() { echo MailSent/Available; }; fins() { echo 1; }; kcget() { echo true; }; mails() { echo 1; }; open_state i k a)" "MailSent/Available/fin=1/enabled=true/mails=1" "open_state reads phase/reason, finalizers, the account's enabled flag and the mail count"
  expect "$( inv_state() { echo present; }; ij() { echo true; }; fins() { echo 1; }; kc_state() { echo exists; }; kcget() { echo true; }; mails() { echo 1; }; del_state i k a)" "present/del=true/fin=1/acct=exists/enabled=true/mails=1" "del_state reads the deletion, the finalizer, the account and the mail count"
  expect "$( pr() { echo MailSent/Available; }; fins() { echo 1; }; kcget() { echo false; }; mails() { echo 1; }; open_state i k a)" "MailSent/Available/fin=1/enabled=false/mails=1" "control: a disabled account shows in open_state"
  # browse_lines on stand-in logs: a run without the expected lines must FAIL, each line on its own
  printf '%s\n' LOGINFORM=shown OTP=notasked AUTHN=200 TOTPSELFTEST=ok WRONGSELFTEST=ok 'ACR_PLAIN=silver (the token endpoint answered 200)' GOLDOTP=asked 'GOLDOTPWRONG=refused (keycloak says: nothing)' GOLDOTPRIGHT=accepted ACR_GOLD=gold > "$d/bl-app.log"
  printf '%s\n' LOGINFORM=shown OTP=notasked AUTHN=200 TOTPSELFTEST=ok WRONGSELFTEST=ok GOLDSETUP=asked ACR_ABANDON=silver GOLDSETUPDONE=code ACR_SETUP=gold GOLD2FORM=shown GOLD2OTP=asked GOLD2OTPRIGHT=accepted ACR_GOLD2=gold > "$d/bl-noapp.log"
  bl() { local o; o=$(W="$d" browse_lines "$1" "$2"); echo "$(grep -c '^PASS' <<<"$o")/$(grep -c '^FAIL' <<<"$o")"; }
  blf() { local o; o=$(W="$d" browse_lines "$1" "$2"); grep -c "^FAIL.*$3" <<<"$o"; }
  expect "$(bl app "$d/bl-app.log")" "10/0" "a complete log of the person with a code app passes its ten line checks"
  expect "$(bl noapp "$d/bl-noapp.log")" "13/0" "a complete log of the person without one passes its thirteen line checks"
  grep -v '^GOLDOTP=asked' "$d/bl-app.log" > "$d/bl-1.log"; printf 'GOLDOTP=skipped: the redirect with a code came without the question for the code\n' >> "$d/bl-1.log"
  expect "$(blf app "$d/bl-1.log" 'GOLDOTP=asked')" 1 "control: a run without GOLDOTP=asked FAILS"
  grep -v '^LOGINFORM' "$d/bl-app.log" > "$d/bl-2.log"; expect "$(blf app "$d/bl-2.log" 'LOGINFORM')" 1 "control: a run without LOGINFORM=shown FAILS"
  grep -v '^OTP=notasked' "$d/bl-app.log" > "$d/bl-3.log"; expect "$(blf app "$d/bl-3.log" 'OTP=notasked')" 1 "control: a plain sign-in that was not shown to need no code page FAILS"
  sed 's/^ACR_GOLD=gold/ACR_GOLD=silver/' "$d/bl-app.log" > "$d/bl-4.log"; expect "$(blf app "$d/bl-4.log" 'ACR_GOLD')" 1 "control: a gold sign-in whose token says silver FAILS"
  sed 's/^ACR_PLAIN=silver/ACR_PLAIN=gold/' "$d/bl-app.log" > "$d/bl-5.log"; expect "$(blf app "$d/bl-5.log" 'ACR_PLAIN')" 1 "control: a plain sign-in whose token says gold FAILS"
  sed 's/^ACR_ABANDON=silver/ACR_ABANDON=gold/' "$d/bl-noapp.log" > "$d/bl-6.log"; expect "$(blf noapp "$d/bl-6.log" 'ACR_ABANDON')" 1 "control: a token with acr gold after the set-up page was left FAILS"
  grep -v '^GOLDSETUP=asked' "$d/bl-noapp.log" > "$d/bl-7.log"; expect "$(blf noapp "$d/bl-7.log" 'GOLDSETUP=asked')" 1 "control: a run without the set-up page FAILS"
  # with the realm's own browser flow bound (REALM_FLOW_ON=1) three more lines are wanted of the person with an app, two of the person without
  { cat "$d/bl-app.log"; printf '%s\n' REALMFORM=shown REALMOTP=asked REALMOTPRIGHT=accepted; } > "$d/bl-9.log"; { cat "$d/bl-noapp.log"; printf '%s\n' REALMFORM=shown REALMPLAIN=notasked; } > "$d/bl-10.log"
  expect "$(REALM_FLOW_ON=1 bl app "$d/bl-9.log")/$(REALM_FLOW_ON=1 bl noapp "$d/bl-10.log")" "13/0/15/0" "with the realm's own flow bound, the complete logs pass their three and two further line checks"
  expect "$(REALM_FLOW_ON=1 bl app "$d/bl-app.log")" "10/3" "control: with the realm's own flow bound, a log without the account console's lines FAILS all three"
  grep -v '^REALMOTP=asked' "$d/bl-9.log" > "$d/bl-11.log"; expect "$(REALM_FLOW_ON=1 blf app "$d/bl-11.log" 'REALMOTP=asked')" 1 "control: a plain sign-in at the account console that did not ask for the code of a person with an app FAILS"
  grep -v '^REALMPLAIN' "$d/bl-10.log" > "$d/bl-12.log"; expect "$(REALM_FLOW_ON=1 blf noapp "$d/bl-12.log" 'REALMPLAIN')" 1 "control: a missing REALMPLAIN=notasked FAILS"
  # authn's OIDCConfig from the hardened render: the chart's allowed groups and the whole step-up (acr values, max age, ttl)
  if [ -n "${REALM_HARD_RENDERED:-}" ] && [ -f "$REALM_HARD_RENDERED" ]; then
    ( REALM_RENDERED="$REALM_HARD_RENDERED" STEPUP=1 REALM_HARDENED=1 W="$d"; printf '{"clientId":"krateo-portal"}' > "$d/portal.json"; REDIR=https://portal.invalid/cb; gen_mapping_b ) > "$d/mapping-hard.yaml" 2>"$d/mapping-hard.err"
    expect "$(python3 -I -c 'import sys,yaml;s=yaml.safe_load(open(sys.argv[1]))["spec"];print(s["allowedGroups"], s["stepUp"]["acrValues"], s["stepUp"]["maxAge"], s["stepUp"]["ttl"])' "$d/mapping-hard.yaml" 2>&1)" "['tenants'] ['gold'] 5m 15m" "authn's OIDCConfig carries the chart's allowed groups and its whole step-up (gold, max age 5m, ttl 15m)"
    expect "$(python3 -I -c 'import sys,yaml;print(yaml.safe_load(open(sys.argv[1]))["spec"]["allowedGroups"])' "$d/mapping_b.yaml" 2>&1)" "['tenants', 'admins']" "control: a plain realm (the chart's own list is its groups, not the one invitations go into) keeps the harness's own list"
  fi
  grep -v '^GOLD2OTP=asked' "$d/bl-noapp.log" > "$d/bl-8.log"; expect "$(blf noapp "$d/bl-8.log" 'GOLD2OTP=asked')" 1 "control: a run without the code page in the further gold request FAILS"
  grep -v '^TOTPSELFTEST' "$d/bl-app.log" > "$d/bl-9.log"; expect "$(blf app "$d/bl-9.log" 'TOTPSELFTEST')" 1 "control: a run without TOTPSELFTEST=ok FAILS"
  # the realm chart's step-up ladder (the browser arms' realm): the plan read from its render, applied through a stand-in admin API, and authn's stepUp from it
  if [ -n "${REALM_STEPUP_RENDERED:-}" ] && [ -f "$REALM_STEPUP_RENDERED" ]; then
    stepup_plan "$REALM_STEPUP_RENDERED" > "$d/plan.tsv"
    expect "$(cut -f1 "$d/plan.tsv" | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}')" "action=1 bind=1 exec=6 flow=1 sub=3 " "the ladder's plan: one flow, three sub-flows, six executions, one required action, one binding"
    expect "$(awk -F'\t' '$1=="exec" && $5 != "-"' "$d/plan.tsv" | wc -l | tr -d ' ')" 2 "the two level conditions carry their configuration"
    expect "$(awk -F'\t' '$1=="exec"{print $3}' "$d/plan.tsv" | head -1)" auth-cookie "the first execution is the cookie (the chart lists them in order)"
    expect "$(stepup_plan "$REALM_RENDERED" | wc -l | tr -d ' ')" 0 "control: the realm render without the ladder has no plan"
    grep -q '^kind: KeycloakAuthenticationFlow$' "$REALM_STEPUP_RENDERED" && ! grep -q '^kind: KeycloakAuthenticationFlow$' "$REALM_RENDERED" && pass "control: the ladder is detected in its render and not in the plain one" || fail "the ladder detection does not tell the two renders apart"
    ( W="$d"; SC="$d/stub.calls"; REALM_RENDERED="$REALM_STEPUP_RENDERED"; STEPUP=1; : > "$SC"
      printf '{"clientId":"krateo-portal"}' > "$d/portal.json"
      A() { local m=GET body="" u="" a; while [ $# -gt 0 ]; do case "$1" in -X) m=$2; shift;; -d) body=$2; shift;; -o) shift;; -*) ;; *) u=$1;; esac; shift; done
        [ "${body#@}" = "$body" ] || body=$(cat "${body#@}")
        echo "$m ${u#*/admin/realms/$REALM/} $body" >> "$SC"
        case "$m $u" in
          "GET "*"/authentication/flows/"*"/executions") echo '[{"id":"x1","level":0,"requirement":"DISABLED"}]';;
          "GET "*"/authentication/flows") echo '[{"alias":"krateo-portal-stepup","id":"f1"}]';;
          "GET "*"/clients?clientId="*) echo '[{"id":"c1","authenticationFlowBindingOverrides":{"browser":"f1"}}]';;
          "GET "*"/clients/c1") echo '{"id":"c1"}';;
          "GET "*"/admin/realms/"*) echo "{\"attributes\":{\"acr.loa.map\":$(chart_docs KeycloakRealm | jq '.attributes["acr.loa.map"]')}}";;
        esac; }
      o=$(stepup_apply); echo "STEP_PASS=$(grep -c '^PASS' <<<"$o") STEP_FAIL=$(grep -c '^FAIL' <<<"$o")" > "$d/stub.result" ) > "$d/stub.out" 2>&1
    expect "$(cat "$d/stub.result" 2>/dev/null)" "STEP_PASS=3 STEP_FAIL=0" "the plan is applied through the admin API and read back (applied, the portal client's flow, the acr map)"
    expect "$(grep -c '^POST authentication/flows ' "$d/stub.calls")/$(grep -c '^POST authentication/flows/.*/executions/flow ' "$d/stub.calls")/$(grep -c '^POST authentication/flows/.*/executions/execution ' "$d/stub.calls")/$(grep -c '^POST authentication/executions/.*/config ' "$d/stub.calls")/$(grep -c '^PUT authentication/required-actions/' "$d/stub.calls")/$(grep -c '^PUT clients/c1 .*authenticationFlowBindingOverrides' "$d/stub.calls")" "1/3/6/2/1/1" "the admin calls: one flow, three sub-flows, six executions, two configurations, one required action, one binding"
    expect "$(grep -c '"requirement":"\(REQUIRED\|ALTERNATIVE\|CONDITIONAL\)"' "$d/stub.calls")" 9 "every execution and sub-flow is given its requirement"
    ( REALM_RENDERED="$REALM_STEPUP_RENDERED" STEPUP=1 W="$d"; printf '{"clientId":"krateo-portal"}' > "$d/portal.json"; REDIR=https://portal.invalid/cb; gen_mapping_b ) > "$d/mapping-step.yaml" 2>"$d/mapping-step.err"
    expect "$(python3 -I -c 'import sys,yaml;print(yaml.safe_load(open(sys.argv[1]))["spec"]["stepUp"]["acrValues"])' "$d/mapping-step.yaml" 2>&1)" "['gold']" "authn's OIDCConfig carries the chart's stepUp (acr_values gold), so /strategies advertises the step-up request"
    expect "$(python3 -I -c 'import sys,yaml;print("stepUp" in yaml.safe_load(open(sys.argv[1]))["spec"])' "$d/mapping_b.yaml" 2>&1)" False "control: without the ladder the OIDCConfig has no stepUp"
  elif [ -n "${RENDER_REQUIRE_INPUTS:-}" ]; then
    fail "the realm chart's render with the step-up ladder was not given (REALM_STEPUP_RENDERED) and this run requires it"
  else
    skip "step-up ladder checks" "REALM_STEPUP_RENDERED is not given"
  fi
  # the hardened realm (REALM_HARD_RENDERED): every kind is accounted for, the plan is read, applied through a stand-in admin API and read back
  if [ -n "${REALM_HARD_RENDERED:-}" ] && [ -f "$REALM_HARD_RENDERED" ]; then
    realm_inventory "$REALM_HARD_RENDERED" > "$d/inv.out" 2>&1 && pass "the hardened realm's kinds are all applied or left out with a reason ($(grep -c '^  applied' "$d/inv.out") applied, $(grep -c '^  left out' "$d/inv.out") left out)" || fail "the hardened realm has a kind nobody accounts for: $(grep UNKNOWN "$d/inv.out" | head -2)"
    realm_inventory "$REALM_RENDERED" >/dev/null 2>&1 && pass "the plain realm's kinds are accounted for too" || fail "the plain realm has a kind nobody accounts for"
    cp "$REALM_HARD_RENDERED" "$d/hard-extra.yaml"; printf -- '---\napiVersion: v1\nkind: KeycloakMystery\nmetadata: {name: x}\nspec: {a: 1}\n' >> "$d/hard-extra.yaml"
    realm_inventory "$d/hard-extra.yaml" > "$d/inv-bad.out" 2>&1 && fail "control: the inventory accepted a kind nobody accounts for" || { grep -q 'UNKNOWN   KeycloakMystery' "$d/inv-bad.out" && pass "control: a kind nobody accounts for ends the set-up, and the inventory names it"; }
    sed 's/krateo-ide/krateo-other/g' "$REALM_HARD_RENDERED" > "$d/hard-client.yaml"
    realm_inventory "$d/hard-client.yaml" > "$d/inv-bad2.out" 2>&1 && fail "control: the inventory accepted a client nobody accounts for" || { grep -q 'UNKNOWN   client krateo-other' "$d/inv-bad2.out" && pass "control: a client nobody accounts for ends the set-up, and the inventory names it"; }
    stepup_plan "$REALM_HARD_RENDERED" > "$d/hplan.tsv"
    expect "$(REALM_RENDERED="$REALM_HARD_RENDERED" chart_docs KeycloakRealm | jq -c '[.passwordPolicy, .bruteForceProtected, .failureFactor, .waitIncrementSeconds, .maxFailureWaitSeconds, .permanentLockout, .accessTokenLifespan, .ssoSessionIdleTimeout, .ssoSessionMaxLifespan, .attributes["acr.loa.map"]]')" \
      '["length(12) and notUsername and notEmail and passwordHistory(5) and forceExpiredPasswordChange(90)",true,5,900,43200,false,300,1800,3600,"{\"silver\":1,\"gold\":2}"]' "the hardened realm's render holds the agreed settings: password policy, brute force, sessions and the acr map"
    expect "$(REALM_RENDERED="$REALM_HARD_RENDERED" chart_docs OIDCConfig | jq -c '[.allowedGroups, .stepUp]')" '[["tenants"],{"acrValues":["gold"],"maxAge":"5m","ttl":"15m"}]' "and authn's OIDCConfig: the group invitations go into is allowed, the step-up asks for gold with max age 5m and ttl 15m"
    expect "$(cut -f1 "$d/hplan.tsv" | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}')" "action=4 adopt=2 bind=1 exec=22 flow=2 rbind=1 sub=11 " "the hardened realm's plan: two flows (the realm's and the portal's), eleven sub-flows, 22 executions, two adopted in the reset flow, four required actions, a client binding and the realm's own"
    expect "$(awk -F'\t' '$1=="adopt"{print $3 ":" $4 "=" $5}' "$d/hplan.tsv" | tr '\n' ' ')" "sub:Reset - Conditional OTP=DISABLED exec:reset-credential-email=REQUIRED " "the reset flow: the code-app reset is disabled and the link no longer signs in (force-login)"
    expect "$(awk -F'\t' '$1=="adopt" && $3=="exec"{print $7}' "$d/hplan.tsv")" '{"force-login":"true"}' "and its configuration is force-login true"
    expect "$(awk -F'\t' '$1=="rbind"{print $2 "=" $3}' "$d/hplan.tsv")" "browser=krateo-realm-levels" "the realm's browser flow is bound to the realm's levels flow"
    expect "$(flow_expect "$REALM_HARD_RENDERED" krateo-realm-levels | wc -l | tr -d ' ')/$(flow_expect "$REALM_HARD_RENDERED" krateo-portal-stepup-levels | wc -l | tr -d ' ')" "18/15" "the expected entries of the two flows (the realm's has the code-or-key and the set-up branches, the portal's has them too)"
    # a stand-in Keycloak: files generated from the render, served by a stand-in admin call; the plan is applied and read back
    mkdir -p "$d/fk"
    python3 -I - "$REALM_HARD_RENDERED" "$d/fk" <<'PYEOF'
import json, os, sys, urllib.parse, yaml
docs = [x for x in yaml.safe_load_all(open(sys.argv[1])) if x]
fk = sys.argv[2]
for sub in ("flows", "configs", "actions"): os.makedirs(os.path.join(fk, sub), exist_ok=True)
realm = [x["spec"] for x in docs if x["kind"] == "KeycloakRealm"][0]
rbind = [x["spec"] for x in docs if x["kind"] == "KeycloakRealmFlowBinding"][0]
realm = dict(realm); realm["browserFlow"] = rbind["flowAlias"]
json.dump(realm, open(os.path.join(fk, "realm.json"), "w"))
ex = [x["spec"] for x in docs if x["kind"] == "KeycloakAuthenticationExecution"]
flows = [x["spec"]["alias"] for x in docs if x["kind"] == "KeycloakAuthenticationFlow"]
n = [0]
def walk(alias, level, out):
    for s in sorted([e for e in ex if e["flowAlias"] == alias], key=lambda e: e.get("priority", 0)):
        row = {"level": level, "requirement": s.get("requirement", "DISABLED")}
        if s.get("subFlow"):
            row.update({"authenticationFlow": True, "displayName": s["alias"]}); out.append(row); walk(s["alias"], level + 1, out)
        else:
            row["providerId"] = s["provider"]
            if s.get("config"):
                n[0] += 1; cid = "cfg%d" % n[0]; row["authenticationConfig"] = cid
                json.dump({"id": cid, "alias": s["configAlias"], "config": s["config"]}, open(os.path.join(fk, "configs", cid + ".json"), "w"))
            out.append(row)
for f in flows:
    out = []; walk(f, 0, out); json.dump(out, open(os.path.join(fk, "flows", urllib.parse.quote(f, safe="") + ".json"), "w"))
# Keycloak's own reset flow: the two entries the chart changes, as the chart wants them
reset = []
for s in ex:
    if s["flowAlias"] in flows or any(e.get("subFlow") and e["alias"] == s["flowAlias"] for e in ex): continue
    row = {"level": 0, "requirement": s.get("requirement", "DISABLED")}
    if s.get("subFlow"): row.update({"authenticationFlow": True, "displayName": s["alias"]})
    else:
        row["providerId"] = s["provider"]
        if s.get("config"):
            n[0] += 1; cid = "cfg%d" % n[0]; row["authenticationConfig"] = cid
            json.dump({"id": cid, "alias": s["configAlias"], "config": s["config"]}, open(os.path.join(fk, "configs", cid + ".json"), "w"))
    reset.append(row)
json.dump(reset, open(os.path.join(fk, "flows", urllib.parse.quote("reset credentials", safe="") + ".json"), "w"))
for x in docs:
    if x["kind"] == "KeycloakRequiredAction":
        json.dump({"alias": x["spec"]["alias"], "enabled": x["spec"].get("enabled", True), "defaultAction": x["spec"].get("defaultAction", False)}, open(os.path.join(fk, "actions", x["spec"]["alias"] + ".json"), "w"))
PYEOF
    fake_kc() { # a stand-in for the admin API: reads the generated files
      local u=""; while [ $# -gt 0 ]; do case "$1" in -X|-d|-o) shift;; -*) ;; *) u=$1;; esac; shift; done
      case "$u" in
        */authentication/flows/*/executions) u=${u#*/authentication/flows/}; cat "$FK/flows/${u%/executions}.json";;
        */authentication/config/*) cat "$FK/configs/${u##*/}.json";;
        */authentication/required-actions/*) cat "$FK/actions/${u##*/}.json";;
        */admin/realms/$REALM) cat "$FK/realm.json";;
        *) return 1;;
      esac; }
    ( REALM_RENDERED="$REALM_HARD_RENDERED"; W="$d"; FK="$d/fk"; A() { fake_kc "$@"; }; realm_readback ) > "$d/rb-good.out" 2>&1
    expect "$(grep -c '^FAIL' "$d/rb-good.out")/$(grep -c '^PASS' "$d/rb-good.out")" "0/12" "read back against a Keycloak made from the render: nothing fails (password policy, brute force, sessions, the browser flow, 2 flows, the 2 adopted entries, 4 required actions)"
    for mut in policy flow config action; do
      rm -rf "$d/fkm"; cp -R "$d/fk" "$d/fkm"
      case $mut in
        policy) jq '.passwordPolicy = "length(8)"' "$d/fk/realm.json" > "$d/fkm/realm.json";;
        flow) jq '(.[] | select(.providerId == "auth-otp-form")) |= (.requirement = "DISABLED")' "$d/fk/flows/krateo-portal-stepup-levels.json" > "$d/fkm/flows/krateo-portal-stepup-levels.json";;
        config) for c in "$d"/fk/configs/*.json; do if jq -e '.config["force-login"]' "$c" >/dev/null 2>&1; then jq '.config["force-login"] = "false"' "$c" > "$d/fkm/configs/$(basename "$c")"; fi; done;;
        action) jq '.enabled = true' "$d/fk/actions/webauthn-register.json" > "$d/fkm/actions/webauthn-register.json";;
      esac
      ( REALM_RENDERED="$REALM_HARD_RENDERED"; W="$d"; FK="$d/fkm"; A() { fake_kc "$@"; }; realm_readback ) > "$d/rb-$mut.out" 2>&1
      expect "$(grep -c '^FAIL' "$d/rb-$mut.out")" 1 "control: with one setting changed in Keycloak ($mut) exactly one read-back check fails"
    done
    # applied through the stand-in admin API: the adopt and the realm-flow calls are made, on the flow's URL-encoded alias
    ( W="$d"; SC="$d/hstub.calls"; REALM_RENDERED="$REALM_HARD_RENDERED"; STEPUP=1; : > "$SC"; printf '{"clientId":"krateo-portal"}' > "$d/portal.json"
      A() { local m=GET body="" u="" a; while [ $# -gt 0 ]; do case "$1" in -X) m=$2; shift;; -d) body=$2; shift;; -o) shift;; -*) ;; *) u=$1;; esac; shift; done
        case $body in @*) body=$(cat "${body#@}");; esac; echo "$m ${u#*/admin/realms/$REALM/} $body" >> "$SC"
        case "$m $u" in
          "GET "*"/authentication/flows/reset%20credentials/executions") echo '[{"id":"e1","level":0,"requirement":"CONDITIONAL","authenticationFlow":true,"displayName":"Reset - Conditional OTP"},{"id":"e2","level":0,"requirement":"REQUIRED","providerId":"reset-credential-email"}]';;
          "GET "*"/authentication/flows/"*"/executions") echo '[{"id":"x1","level":0,"requirement":"DISABLED"}]';;
          "GET "*"/authentication/flows") echo '[{"alias":"krateo-portal-stepup-levels","id":"f1"}]';;
          "GET "*"/clients?clientId="*) echo '[{"id":"c1","authenticationFlowBindingOverrides":{"browser":"f1"}}]';;
          "GET "*"/clients/c1") echo '{"id":"c1"}';;
          "GET "*"/admin/realms/"*) echo "{\"attributes\":{\"acr.loa.map\":$(chart_docs KeycloakRealm | jq '.attributes["acr.loa.map"]')}}";;
        esac; }
      stepup_apply > "$d/hstub.out" 2>&1 ) 
    expect "$(grep -c '^PUT authentication/flows/reset%20credentials/executions .*\"requirement\":\"DISABLED\"' "$d/hstub.calls")/$(grep -c '^PUT authentication/flows/reset%20credentials/executions .*\"requirement\":\"REQUIRED\"' "$d/hstub.calls")" "1/1" "applied: the reset flow's two entries are found by name and provider and given the chart's requirements (the flow's name is URL-encoded)"
    expect "$(grep -c '^POST authentication/executions/e2/config .*force-login' "$d/hstub.calls")" 1 "applied: the force-login configuration is created on the reset flow's email entry"
    expect "$(grep -c '"browserFlow":"krateo-realm-levels"' "$d/hstub.calls")" 1 "applied: the realm's browser flow is set to the chart's levels flow"
    expect "$(grep -c '^FAIL' "$d/hstub.out")" 0 "applied: no step of the plan failed against the stand-in"
  elif [ -n "${RENDER_REQUIRE_INPUTS:-}" ]; then
    fail "the hardened realm's render was not given (REALM_HARD_RENDERED) and this run requires it"
  else
    skip "hardened realm checks" "REALM_HARD_RENDERED is not given"
  fi
  # the upgrade arm's people: no two share a name or an address (access requests, invitations, strangers)
  ( upg_vars; upg_people > "$d/people.tsv"; echo "names $(cut -f1 "$d/people.tsv" | sort | uniq -d | wc -l | tr -d ' ') addresses $(cut -f2 "$d/people.tsv" | sort | uniq -d | wc -l | tr -d ' ') of $(wc -l < "$d/people.tsv" | tr -d ' ')"
    UO=$AR_OPEN; upg_people | cut -f1 | sort | uniq -d | tr '\n' ' ' ) > "$d/people.out"
  expect "$(head -1 "$d/people.out")" "names 0 addresses 0 of 12" "the upgrade arm's twelve people (access requests, invitations, the unstamped ones, strangers) share no name and no address"
  expect "$(tail -1 "$d/people.out")" "e2e-upg-open " "control: an invitation given an access request's name is found as a duplicate"
  # the README's listing command: taken from its text; a missing block, a failing command and a malformed line are failures, an empty list is empty
  printf 'text\n\nThis lists the invitations the controller still has to finish:\n\n```sh\nprintf "ns\\tb\\tp\\nns\\ta\\tSignedIn\\n"\n```\n\nmore\n' > "$d/readme-ok.md"
  printf 'text\n\n```sh\nfoo\n```\n' > "$d/readme-none.md"
  expect "$(ROOT="$d" bash -c 'cp "$0" "$ROOT/README.md"' "$d/readme-ok.md"; ROOT="$d" readme_names)" "a,b" "the README's command is run as written and its names come out sorted"
  expect "$(cp "$d/readme-none.md" "$d/README.md"; ROOT="$d" readme_names)" ERR "control: a README without the block is a failure (ERR), not an empty list"
  printf 'This lists the invitations the controller still has to finish:\n\n```sh\nfalse\n```\n' > "$d/README.md"; expect "$(ROOT="$d" readme_names)" ERR "control: a listing command that fails is a failure"
  printf 'This lists the invitations the controller still has to finish:\n\n```sh\necho oneword\n```\n' > "$d/README.md"; expect "$(ROOT="$d" readme_names)" ERR "control: a line that is not namespace, name and phase is a failure"
  printf 'This lists the invitations the controller still has to finish:\n\n```sh\ntrue\n```\n' > "$d/README.md"; expect "$(ROOT="$d" readme_names)" "" "a command that lists nothing gives an empty list"
  if grep -q 'This lists the invitations the controller still has to finish' "$ROOT/README.md" 2>/dev/null; then
    expect "$(readme_cmd | grep -c 'identity.krateo.io/account-invitation')" 1 "this tree's README has the listing command, and it selects on the invitation finalizer"
  else echo "      info: this tree's README has no listing command (the base of the run decides; the upgrade arm FAILS without it)"; fi
  # the account id in the memberships: ge_calc against stand-in objects (a good pair, a membership without the id, with another id, of no invitation)
  GEI='{"items":[{"metadata":{"name":"a"},"status":{"keycloakUserId":"id-a"}},{"metadata":{"name":"b"},"status":{"keycloakUserId":"id-b"}}]}'
  gem() { printf '{"metadata":{"name":"m-%s"},"spec":{"username":"%s"%s}}' "$1" "$1" "${2:+,\"expectedUserId\":\"$2\"}"; }
  expect "$(ge_calc "$GEI" "{\"items\":[$(gem a id-a),$(gem b id-b)]}")" "2 0" "ge_calc: two memberships, each with its invitation's id: two looked at, none wrong"
  expect "$(ge_calc "$GEI" "{\"items\":[$(gem a id-a),$(gem b)]}")" "2 1" "control: a membership without an id is counted as wrong"
  expect "$(ge_calc "$GEI" "{\"items\":[$(gem a id-a),$(gem b id-a)]}")" "2 1" "control: a membership with another account's id is counted as wrong"
  expect "$(ge_calc "$GEI" "{\"items\":[$(gem zz id-a)]}")" "0 0" "a membership of no invitation is not looked at (and zero looked at is not a pass: ge_check fails on it)"
  expect "$(ge_calc '{"items":[{"metadata":{"name":"a"},"status":{}}]}' "{\"items\":[$(gem a x)]}")" "1 1" "control: an invitation without a stored id cannot match any membership"
  expect "$(ALLOWED=/tenants uid_mismatch_text e2e-x)" 'the account found for the username "e2e-x" is not the one this invitation is for; the person was not added to group /tenants and no mail is sent. Withdraw the invitation, or restore the person'"'"'s own account' "the mismatch message is the contract's, character for character"
  # gp_dropped (cases i to l) against stand-ins
  ( REALM=r; PX=http://px; px_status() { printf '%s\n' "1 kc PUT /admin/realms/r/users/AAA/execute-actions-email?lifespan=1 204 dropped" "2 kc PUT /admin/realms/r/users/BBB/execute-actions-email?lifespan=1 204" "3 kc PUT /admin/realms/r/users/CCC dropped"; }
    echo "$(gp_dropped AAA) $(gp_dropped BBB) $(gp_dropped CCC) $(gp_dropped DDD)"; px_status() { return 22; }; gp_dropped AAA ) > "$d/dropped.out" 2>&1
  expect "$(tr '\n' ' ' < "$d/dropped.out")" "yes no no no ERR " "gp_dropped sees the dropped answer of the account's mail request only (an answered one, another request and another account are 'no'; an unreadable status is ERR, never 'no')"
  # the proxy's drop action against stand-in services on loopback: the service does the work, the caller gets no answer
  python3 -I - "$ROOT/hack/e2e-proxy.py" > "$d/proxytest.out" 2>&1 <<'PYEOF'
import http.client, http.server, importlib.util, json, socketserver, sys, threading, time
spec = importlib.util.spec_from_file_location("e2eproxy", sys.argv[1]); P = importlib.util.module_from_spec(spec); spec.loader.exec_module(P)
SEEN = []
class Up(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0); self.rfile.read(n); time.sleep(0.6); SEEN.append(self.path)
        self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers()
    do_GET = do_PUT
def serve(h):
    s = P.Threaded(("127.0.0.1", 0), h); threading.Thread(target=s.serve_forever, daemon=True).start(); return s
up = serve(Up); px = serve(P.make_handler("kc", "http://127.0.0.1:%d" % up.server_address[1])); ct = serve(P.Control)
def call(path, method="PUT"):
    c = http.client.HTTPConnection("127.0.0.1", px.server_address[1], timeout=10); t0 = time.time()
    try:
        c.request(method, path, body=b"[]", headers={"Content-Type": "application/json"}); r = c.getresponse(); return "answer %d" % r.status, time.time() - t0
    except (http.client.RemoteDisconnected, ConnectionResetError, http.client.BadStatusLine) as e: return "no answer", time.time() - t0
def ctl(method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", ct.server_address[1], timeout=10); c.request(method, path, body=body); r = c.getresponse(); return r.read().decode()
out = []
a, _ = call("/u/1/execute-actions-email"); out.append("control:" + a)
ctl("POST", "/rule", json.dumps({"target": "kc", "method": "PUT", "path": "/execute-actions-email$", "action": "drop", "once": True}))
a, dt = call("/u/2/execute-actions-email"); out.append("dropped:" + a); out.append("waited:" + ("yes" if dt >= 0.5 else "no"))
out.append("upstream:" + str(len([p for p in SEEN if p.startswith("/u/2")])))
st = ctl("GET", "/status?target=kc"); out.append("status:" + ("ok" if "/u/2/execute-actions-email 204 dropped" in st and "/u/1/execute-actions-email 204\n" in st else "BAD " + st))
a, _ = call("/u/3/execute-actions-email"); out.append("after-once:" + a)
ctl("POST", "/rule", json.dumps({"target": "kc", "method": "PUT", "path": "/other$", "action": "drop"}))
a, _ = call("/u/4/execute-actions-email"); out.append("other-path:" + a)
print(" ".join(out))
PYEOF
  expect "$(cat "$d/proxytest.out")" "control:answer 204 dropped:no answer waited:yes upstream:1 status:ok after-once:answer 204 other-path:answer 204" "the proxy's drop action: the service gets the request and answers, the caller gets no answer, the status log says dropped, once is honoured, another path is not touched (control: no rule, an answer)"
  # the upgrade's values in the arm's own state (START_RELEASED=1, as arm_upgrade_off sets it): both files must name this tree's image
  ( W="$d"; IMAGE=registry.invalid/controller:0.0.0; START_RELEASED=1; REL_REPO=registry.invalid/rel/controller; REL_TAG=9.9.9
    upgrade_values && echo UPVAL_OK
    START_RELEASED=1 AI_ON=0 gen_il_values > "$d/il-released-style.yaml"
    [ "$(python3 -I -c 'import yaml,sys; i=yaml.safe_load(open(sys.argv[1]))["image"]; print("%s:%s" % (i["repository"], i["tag"]))' "$d/il-released-style.yaml")" = "$IMAGE" ] || echo UPVAL_CONTROL_DIFFERS ) > "$d/upval.out" 2>&1
  expect "$(tr '\n' ' ' < "$d/upval.out")" "UPVAL_OK UPVAL_CONTROL_DIFFERS " "in the arm's own state the upgrade's files name this tree's image, and the same call without the fix would name the released one (control)"
  ( W="$d"; IMAGE=registry.invalid/controller:0.0.0; REL_REPO=a; REL_TAG=1; START_RELEASED=1
    gen_il_values() { printf 'image: {repository: "registry.invalid/rel/controller", tag: "9.9.9"}\n'; }
    upgrade_values && echo ACCEPTED || echo REFUSED ) > "$d/upval2.out" 2>&1
  expect "$(cat "$d/upval2.out")" REFUSED "control: upgrade_values refuses a file that names another image"
  # the proxy rule of case g, built the way the row builds it, with a stand-in id
  local gid=00000000-0000-4000-8000-0000000000aa
  expect "$(printf '%s' "{\"target\":\"kc\",\"method\":\"PUT\",\"path\":\"/admin/realms/[^/]+/users/$gid\$\",\"action\":\"down\"}" | jq -r '[.target, .method, .path] | join(" ")')" "kc PUT /admin/realms/[^/]+/users/$gid\$" "the proxy rule that blocks the disabling PUT is JSON and matches that call only"
  # what the controller is told to ask for: browser = the first two actions, browser-totp = those and the code app. Read from the chart's own render.
  actions_of() { grep -A1 'IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS' "$1" | sed -n 's/^ *value: "\(.*\)"$/\1/p' | head -1; }
  expect "$(actions_of "$d/il_values.rendered")" "VERIFY_EMAIL,UPDATE_PASSWORD" "arm browser: the controller asks for exactly VERIFY_EMAIL, UPDATE_PASSWORD"
  expect "$(actions_of "$d/il_values_totp.rendered")" "VERIFY_EMAIL,UPDATE_PASSWORD,CONFIGURE_TOTP" "arm browser-totp: the controller asks for exactly VERIFY_EMAIL, UPDATE_PASSWORD, CONFIGURE_TOTP"
  expect "$(actions_of /dev/null)" "" "control: a render without the variable reads as empty, not as an answer"
  expect "$(unset BROWSER_TOTP; ARM=browser-totp; arm_normalize; echo "$ARM/${BROWSER_TOTP:-}/$ARM_LABEL")" "browser/1/browser-totp" "ARM=browser-totp runs the browser arm with BROWSER_TOTP and is named browser-totp"
  expect "$(ARM=failures-14b; arm_normalize; echo "$ARM_LABEL")" "failures-14b-PARTIAL" "ARM=failures-14b is named failures-14b-PARTIAL in the summary"
  expect "$(declare -f arm_failures | tr -s ' \n' ' ' | grep -o 'failure_rows[a-z_0-9]*;' | tr '\n' ' ')" "failure_rows; failure_rows_gap; failure_rows_14b; failure_rows_after_14b; " "the full failures arm still runs all four parts of the rows, in order"
  expect "$(declare -f arm_failures_14b | tr -s ' \n' ' ' | grep -o 'failure_rows[a-z_0-9]*;' | tr '\n' ' ')" "failure_rows_14b; " "the failures-14b mode runs row 14b only, and says it is partial"
  expect "$(ARM=failures-gap; arm_normalize; echo "$ARM_LABEL")/$(declare -f arm_failures_gap | tr -s ' \n' ' ' | grep -o 'failure_rows[a-z_0-9]*;' | tr '\n' ' ')" "failures-gap-PARTIAL/failure_rows_gap; " "the failures-gap mode runs rows 17 to 19 only, and says it is partial"
  expect "$(unset BROWSER_TOTP; ARM=browser; arm_normalize; echo "$ARM/${BROWSER_TOTP:-}/$ARM_LABEL")" "browser//browser" "ARM=browser is named browser and does not ask for the code app"
  # case d's narrowing (the group becomes protected, its parent stays allowed) renders; and the post-renderer changes the controller's replicas and nothing else
  local hv="--set accessRequest.authn.usernameCheckCRDVerified=true --set accessRequest.authn.usernameReserve.crdVerified=true"
  # shellcheck disable=SC2086
  helm template il "$d/chart" -n krateo-system $hv -f "$d/il_values.yaml" --set-json "accountInvitation.protectedGroups=[\"$PROT\",\"$SUB\"]" > "$d/narrow-d.yaml" 2>"$d/h6.err" \
    && pass "helm template with $SUB protected and $ALLOWED still allowed works (the chart accepts it)" || fail "protected narrowing: $(tail -c 300 "$d/h6.err")"
  grep -A1 'IDENTITY_LIFECYCLE_AI_PROTECTED_GROUPS' "$d/narrow-d.yaml" | grep -qF "$SUB" && pass "the controller's protected groups hold $SUB in that render" || fail "the render's protected groups lack $SUB"
  # shellcheck disable=SC2086
  helm template il "$d/chart" -n krateo-system $hv -f "$d/il_values.yaml" --set-json "accountInvitation.allowedGroups=[\"$OTHER\"]" > "$d/narrow-a.yaml" 2>/dev/null
  grep -A1 'IDENTITY_LIFECYCLE_AI_ALLOWED_GROUPS' "$d/narrow-a.yaml" | grep -qF "$OTHER" && pass "the controller's allowed groups hold $OTHER in the narrowed render" || fail "the narrowed render's allowed groups lack $OTHER"
  write_zero_replicas "$d/zero.sh"; "$d/zero.sh" < "$d/narrow-a.yaml" > "$d/narrow-a0.yaml"
  expect "$(diff "$d/narrow-a.yaml" "$d/narrow-a0.yaml" | grep -c '^[<>]')" 2 "the post-renderer changes exactly one line (the controller's replicas 1 to 0) and nothing else"
  expect "$(diff "$d/narrow-a.yaml" "$d/narrow-a0.yaml" | grep '^[<>]' | tr -d ' ' | paste -sd, -)" "<replicas:1,>replicas:0" "and that line is the replicas"
  # shellcheck disable=SC2086
  helm template il "$d/chart" -n krateo-system $hv -f "$d/il_values.yaml" --set-json "accountInvitation.allowedGroups=[\"$OTHER\"]" --post-renderer "$d/zero.sh" > "$d/narrow-a1.yaml" 2>"$d/h7.err" \
    && cmp -s "$d/narrow-a0.yaml" "$d/narrow-a1.yaml" && pass "helm itself runs the post-renderer and gets the same render" || fail "helm with the post-renderer: $(tail -c 300 "$d/h7.err")"
  grep -B30 '^  replicas: 0' "$d/narrow-a0.yaml" | grep -q 'kind: Deployment' && pass "the one line belongs to a Deployment" || fail "the zero replicas are not in a Deployment"
  DONE=1
}

# ---------------------------------------------------------------------------------------------------------------------
# names: a UserLifecycle and a person whose username on the platform is not the one at the identity provider. Real Keycloak, authn and sign-ins.
NN=e2e-names-ns
nm_person() { # nm_person <username at Keycloak>: an account with a password, in the group authn admits
  local u=$1 pw id; pw=$(pw_for "$u"); note_addr "nm-${u//./-}@e2e.example.com"
  jq -n --arg u "$u" --arg p "$pw" --arg m "nm-${u//./-}@e2e.example.com" '{username: $u, email: $m, emailVerified: true, firstName: "E2E", lastName: "Names", enabled: true, credentials: [{type: "password", value: $p, temporary: false}]}' > "$W/nm.json"
  A -X POST "$KC/admin/realms/$REALM/users" -d @"$W/nm.json" -o /dev/null || return 1
  id=$(kcuid "$u"); [ -n "$id" ] && [ "$id" != ERR ] && A -X PUT "$KC/admin/realms/$REALM/users/$id/groups/$(kcgroupid "$ALLOWED")" -o /dev/null; }
nm_signin() { signin "$1" "$(pw_for "$1")"; echo "$SIGNIN"; }
nm_bind() { kubectl -n "$NN" create rolebinding "of-$1" --clusterrole=view --user="$1" >/dev/null 2>&1; }
nm_bound() { local o; if o=$(kubectl -n "$NN" get rolebinding "of-$1" -o name 2>&1); then echo there; elif grep -q NotFound <<<"$o"; then echo gone; else echo ERR; fi; }
nm_ul() { # nm_ul <object> <username> [Active|Deactivated]
  kubectl apply -f - >/dev/null <<EOF
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata: {name: $1}
spec:
  username: "$2"
  state: ${3:-Deactivated}
  targetNamespaces: [$NN]
  identityProvider:
    type: keycloak
    baseURL: http://kcproxy.idp.svc.cluster.local:8080
    realm: $REALM
    clientID: identity-lifecycle
    clientSecretRef: {name: "$ILC_SECRET_NAME", namespace: krateo-system, key: "$ILC_SECRET_KEY"}
EOF
}
uj() { local o; o=$(kubectl get userlifecycle "$1" -o json 2>/dev/null) || { echo ERR; return 1; }; jq -r "$2" <<<"$o"; }
# the state in one word: <phase>/<NamesChecked status>/<reason>
nm_state() { uj "$1" '[.status.conditions[]? | select(.type == "NamesChecked")][0] as $n | "\(.status.phase // "none")/\($n.status // "none")/\($n.reason // "none")"'; }
nm_list() { uj "$1" 'if .status.platformUsernamesDeterminedAt then ((.status.platformUsernames // []) | join(",") | if . == "" then "nobody" else . end) else "not-determined" end'; }
nm_nextpoll() { # nm_nextpoll <username>: a pass of the controller that began at least 5 s from now (every pass looks the name up at Keycloak; the proxy notes when)
  local from i o; from=$(($(date +%s) + 5))
  for ((i = 0; i < 90; i += 3)); do
    o=$(curl -sf "$PX/log?target=kc") && awk -v f="$from" -v u="users?username=$1&" '$1 >= f && index($0, u) {ok = 1} END {exit !ok}' <<<"$o" && { sleep 3; return 0; }
    sleep 3
  done; return 1; }
nm_lookups() { # nm_lookups <since> <regex>: the most GET requests to Keycloak that one pass made since then (requests less than 6 s apart are one pass; the controller polls every 15 s)
  local o; o=$(curl -sf "$PX/log?target=kc") || { echo 0; return; }
  grep -E -- "GET [^ ]*$2" <<<"$o" | awk -v f="$1" '$1 < f {next} {if (t && $1 - t >= 6) c = 0; t = $1; if (++c > m) m = c} END {print m + 0}'; }
nm_delete() { local id; id=$(kcuid "$1"); [ -n "$id" ] && [ "$id" != ERR ] && A -X DELETE "$KC/admin/realms/$REALM/users/$id" -o /dev/null && [ -z "$(kcuid "$1")" ]; }
nm_put() { # nm_put <account id> <jq program>: the account as it is, with a change (a partial one would remove what it does not name)
  A "$KC/admin/realms/$REALM/users/$1" | jq "$2" > "$W/nmput.json" && A -X PUT "$KC/admin/realms/$REALM/users/$1" -d @"$W/nmput.json" -o /dev/null; }
nm_enabled() { kcget "$(kcuid "$1")" .enabled; }
arm_names() {
  UL_SECRET=1 LEAK_NAME=e2e-ada; LEAK_MIN_STATUSES=1; LEAK_MIN_IDS=1; LEAK_MIN_MSGS=1; setup_stack; control_arm; smoke_stop && return 0; canary || return 0
  # one invitation with an account: the leak search at the end needs its status and messages
  await 150 "the invitation reaches MailSent" MailSent phase "$ADA"
  local u
  kubectl create ns "$NN" >/dev/null
  step "N0. the people: two names each, and one who is never touched"
  for u in alice.smith john.doe johndoe eve.new eve.none carol.away dora.plat plain-one keep.me rita.old finn.old; do nm_person "$u" || die "the account $u"; done; pass "eleven accounts at Keycloak"
  for u in alice.smith john.doe carol.away dora.plat plain-one keep.me rita.old finn.old; do expect "$(nm_signin "$u")" ok "$u signs in through Keycloak and authn"; done
  for u in alicesmith johndoe carolaway doraplat plain-one keepme ritaold finnold; do await 30 "authn issued the username $u" signed-in clientconfig "$u"; done
  local refusal; refusal=$(nm_signin johndoe)
  case "$refusal" in authn:4??) pass "johndoe, whose username would be the same as john.doe's, is refused by authn ($refusal)";; *) fail "johndoe was not refused: $refusal";; esac
  # the grants come AFTER the sign-ins, as in life: authn gives no new person a username that a grant already names
  nm_bind keepme && nm_bind alicesmith && nm_bind johndoe && nm_bind evenew && nm_bind carolaway && nm_bind doraplat && nm_bind plain-one && nm_bind ritaold && nm_bind finnold && pass "a grant for each, under the platform's username" || die "grants"

  step "N1. confirmed: the account at Keycloak is disabled, the grant under the platform's username goes, nobody else's does"
  nm_ul nm-alice alice.smith
  await 90 "alice.smith is de-provisioned, the names confirmed" Deprovisioned/True/Confirmed nm_state nm-alice
  expect "$(nm_bound alicesmith)" gone "the grant of alicesmith is gone"; expect "$(nm_list nm-alice)" alicesmith "the status names the platform's username"
  expect "$(nm_enabled alice.smith)" false "the account is disabled"; expect "$(nm_bound keepme)/$(nm_enabled keep.me)" there/true "control: another person's grant and account are untouched in the same pass"
  expect "$(uj nm-alice .status.accountID)" "$(kcuid alice.smith)" "the status notes the account's id"

  step "N2. the platform's username belongs to another identity: nothing under it is touched, and it is not called done"
  nm_ul nm-johndoe johndoe
  await 90 "johndoe (refused at sign-in) is not de-provisioned: another identity holds the name" Deprovisioning/False/NameHeldByAnother nm_state nm-johndoe
  local asked; nm_nextpoll johndoe || fail "no further pass"; asked=$(px_count authn 'POST /usernames/check user=johndoe$')
  nm_nextpoll johndoe && nm_nextpoll johndoe && pass "two more passes went by" || fail "no further passes"
  [ "$asked" -ge 1 ] 2>/dev/null && pass "control: authn was asked about the name ($asked)" || fail "control: no question about the name was recorded ($asked)"
  expect "$(px_count authn 'POST /usernames/check user=johndoe$')" "$asked" "authn is not asked again at every pass"
  expect "$(nm_bound johndoe)/$(nm_enabled john.doe)" there/true "john.doe keeps the grant and the account"; expect "$(nm_enabled johndoe)" false "the account that was meant is disabled all the same"
  nm_delete johndoe && pass "the disabled account johndoe is deleted at Keycloak" || die "delete johndoe"
  nm_nextpoll johndoe && nm_nextpoll johndoe && pass "two passes went by after it" || fail "no further passes"
  expect "$(nm_bound johndoe)/$(nm_state nm-johndoe)" there/Deprovisioning/False/NameHeldByAnother "john.doe still keeps the grant, and it is still not called done"

  step "N3. nobody has signed in with the name"
  nm_ul nm-evenew eve.new; nm_ul nm-evenone eve.none
  await 90 "a grant is there: left for a person to decide, not done" Deprovisioning/False/OwnerUnknown nm_state nm-evenew
  await 90 "no grant is there: done" Deprovisioned/True/Confirmed nm_state nm-evenone
  expect "$(nm_bound evenew)" there "the grant nobody owns is still there"; expect "$(nm_list nm-evenone)" nobody "'nobody signed in' is told from 'not determined'"

  step "N4. authn does not answer: the account is disabled, no grant is touched; it finishes by itself afterwards"
  authn_heard "N4"; px_rule '{"target":"authn","method":"POST","path":"/usernames/check","action":"down"}' && pass "authn's check is silenced at the proxy"
  nm_ul nm-carol carol.away
  await 90 "not done while authn is silent" Deprovisioning/False/IdentityNotChecked nm_state nm-carol
  nm_nextpoll carol.away && pass "another pass went by" || fail "no further pass"
  expect "$(nm_enabled carol.away)" false "the account is disabled without authn"; expect "$(nm_bound carolaway)/$(nm_list nm-carol)" there/not-determined "the grant is still there, the names say 'not determined'"
  nm_delete carol.away && pass "the account is deleted at Keycloak while authn is silent" || die "delete carol.away"
  nm_nextpoll carol.away && nm_nextpoll carol.away && pass "two passes went by after it" || fail "no further passes"
  expect "$(nm_bound carolaway)/$(nm_state nm-carol)" there/Deprovisioning/False/IdentityNotChecked "the grant is still there and it is not called done"
  px_clear; await 200 "with authn back it finishes, the account gone or not" Deprovisioned/True/Confirmed nm_state nm-carol; expect "$(nm_bound carolaway)" gone "and the grant is gone"

  step "N5. the platform's username in spec.username: Keycloak has no such account, so nothing was disabled and it is not done"
  nm_ul nm-dora doraplat
  await 90 "no such account at Keycloak: not done" Deprovisioning/False/UserNotFound nm_state nm-dora
  expect "$(nm_enabled dora.plat)" true "the person's account is as it was"

  step "N5b. an account that gets the username after the deactivation is left alone, also after a restart"
  nm_ul nm-late late.comer
  await 90 "no such account at Keycloak: the status notes it" late.comer uj nm-late .status.accountNotFound.username
  expect "$(uj nm-late '.status.accountID // "none"')" none "and no account's id"
  nm_person late.comer && pass "an account late.comer is made" || die "the account late.comer"
  expect "$(nm_signin late.comer)" ok "late.comer signs in through Keycloak and authn"; await 30 "authn issued the username latecomer" signed-in clientconfig latecomer
  nm_bind latecomer && pass "with a grant of its own" || die "the grant of latecomer"
  await 90 "the object says that the account is another one" Deprovisioning/False/AccountChanged nm_state nm-late
  nm_nextpoll late.comer && nm_nextpoll late.comer && pass "two passes went by" || fail "no further passes"
  expect "$(nm_enabled late.comer)/$(nm_bound latecomer)/$(uj nm-late '.status.accountID // "none"')" true/there/none "the new account is enabled, keeps its grant and is not noted"
  restart_ctrl && pass "the controller is restarted" || die "the restart"
  nm_nextpoll late.comer && nm_nextpoll late.comer && pass "two passes went by after a restart" || fail "no passes after the restart"
  expect "$(nm_enabled late.comer)/$(nm_bound latecomer)/$(nm_state nm-late)" true/there/Deprovisioning/False/AccountChanged "the same after the restart"
  nm_ul nm-late late.comer Active; await 60 "Active: the note is removed" none uj nm-late '.status.accountNotFound.username // "none"'
  expect "$(nm_enabled late.comer)/$(nm_bound latecomer)" true/there "and the account is as it was"
  kubectl delete userlifecycle nm-late --timeout=60s >/dev/null && nm_ul nm-late2 late.comer && pass "a new UserLifecycle for the account" || die "the new UserLifecycle"
  await 90 "control: this one de-provisions it" Deprovisioned/True/Confirmed nm_state nm-late2
  expect "$(nm_enabled late.comer)/$(nm_bound latecomer)" false/gone "control: account disabled, grant gone"

  step "N6. one name for both sides: as before"
  nm_ul nm-plain plain-one
  await 90 "plain-one is de-provisioned" Deprovisioned/True/Confirmed nm_state nm-plain; expect "$(nm_bound plain-one)/$(nm_enabled plain-one)" gone/false "grant gone, account disabled"

  step "N7. the username is given to another account after the deactivation: that account and its grants are left alone"
  nm_ul nm-rita rita.old; await 90 "rita.old is de-provisioned" Deprovisioned/True/Confirmed nm_state nm-rita
  local OLD; OLD=$(kcuid rita.old)
  A -X DELETE "$KC/admin/realms/$REALM/users/$OLD" -o /dev/null && nm_person rita.old && [ "$(kcuid rita.old)" != "$OLD" ] && pass "the account is made again: same username, another id" || die "the account made again"
  nm_bind ritaold && pass "with a grant of its own"
  await 90 "the object says that the username belongs to another account" Deprovisioning/False/AccountChanged nm_state nm-rita
  nm_nextpoll rita.old && pass "another pass went by" || fail "no further pass"; expect "$(nm_enabled rita.old)/$(nm_bound ritaold)" true/there "the new account is enabled and keeps its grant"
  local k n since; since=$(date +%s); nm_nextpoll rita.old || fail "no further pass"
  n=$(nm_lookups "$since" "/users([?]username=rita.old&|/$OLD )"); [ "$n" -ge 2 ] && pass "a pass looks the account up $n times" || die "the lookups of a pass: '$n', want at least 2"
  for ((k = 0; k < n; k++)); do # Keycloak fails once, at each of the lookups of a pass in turn
    px_rule "{\"target\":\"kc\",\"method\":\"GET\",\"path\":\"/users([?]username=rita.old&|/$OLD\$)\",\"action\":\"down\",\"once\":true,\"skip\":$k}" || fail "the rule"
    await 120 "one lookup failed, after $k that worked" 0 px_rules_left kc
    nm_nextpoll rita.old || fail "no further pass"; expect "$(nm_enabled rita.old)/$(nm_bound ritaold)" true/there "the new account is still enabled and keeps its grant"
  done
  nm_ul nm-rita rita.old Active; nm_ul nm-alice alice.smith Active
  await 90 "control: alice.smith comes back: the account is enabled again" true nm_enabled alice.smith
  await 60 "and the names are removed from the status" not-determined nm_list nm-alice
  expect "$(nm_enabled rita.old)" true "rita.old's new account is as it was"

  step "N9. the account is renamed before it could be disabled: it is not taken for a deleted one, and it is disabled under its new name"
  local FID; FID=$(kcuid finn.old)
  px_rule "{\"target\":\"kc\",\"method\":\"PUT\",\"path\":\"/users/$FID\$\",\"action\":\"down\"}" && pass "disabling the account fails at the proxy"
  nm_ul nm-finn finn.old; await 90 "the account's id is noted" "$FID" uj nm-finn .status.accountID
  A -X PUT "$KC/admin/realms/$REALM" -d '{"editUsernameAllowed": true}' -o /dev/null && nm_put "$FID" '.username = "finn.new"' && [ "$(kcuid finn.new)" = "$FID" ] && [ -z "$(kcuid finn.old)" ] && pass "the account is renamed to finn.new" || die "the rename"
  nm_nextpoll finn.old && nm_nextpoll finn.old && pass "two passes went by" || fail "no further passes"
  expect "$(nm_enabled finn.new)/$(nm_bound finnold)/$(uj nm-finn .status.phase)" true/there/Deprovisioning "still enabled, so it is not called done and the grant is still there"
  px_clear; await 200 "once Keycloak takes the change it finishes" Deprovisioned/True/Confirmed nm_state nm-finn
  expect "$(nm_enabled finn.new)/$(nm_bound finnold)" false/gone "finn.new is disabled, the grant is gone"
  local outs; outs=$(px_count kc "POST .*/users/$FID/logout")
  nm_put "$FID" '.enabled = true' && pass "somebody enables finn.new by hand" || fail "enable by hand"
  await 120 "it is disabled again, under its new name" false nm_enabled finn.new
  await 60 "and its sessions are ended once more" "$((outs + 1))" px_count kc "POST .*/users/$FID/logout"

  step "N8. after everything: the person who was never named is untouched"
  expect "$(nm_bound keepme)/$(nm_enabled keep.me)" there/true "keep.me has grant and account"
  check_ctrl_log "names"; collect statuses; leak_search
}

if [ -n "${RENDER_ONLY:-}" ]; then render_only; else
case "$ARM" in
  core) : "${IMAGE:?}"; arm_core;;
  failures) : "${IMAGE:?}"; arm_failures;;
  failures-14b) : "${IMAGE:?}"; arm_failures_14b;;
  failures-gap) : "${IMAGE:?}"; arm_failures_gap;;
  browser) : "${IMAGE:?}"; arm_browser;;
  reservation) arm_reservation;;
  names) : "${IMAGE:?}"; arm_names;;
  upgrade-off) : "${IMAGE:?}" "${AUTHN_CHARTS:?}" "${AUTHN_IMAGE_DIGEST:?}"; arm_upgrade_off;;
  *) echo "unknown ARM '$ARM'"; exit 2;;
esac
fi
echo
echo "NOT TESTED here: a restarted Keycloak (calls are dropped instead), a second replica of the controller, a real mail provider, a browser other than Chromium, versions other than the workflow's env block, an upgrade from another release than UPGRADE_FROM, access requests beyond the upgrade arm."
exit 0
