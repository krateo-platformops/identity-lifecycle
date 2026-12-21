#!/usr/bin/env bash
# SCIM and nested-group spike on a REAL Keycloak. Plain Ubuntu 24.04 with Docker, curl, jq, perl; nothing else.
#
# It starts the image the keycloak chart ships by default (the Krateo image on Keycloak 26.8.3, started
# --optimized exactly as the Keycloak Operator does) against a PostgreSQL container, then answers, with real calls:
#   a  how SCIM is switched on for a realm, and which client roles list / create / delete / change members
#   b  top-level group: create, delete, add and remove a member, paging through many groups and members
#   c  nested groups through SCIM: GET / PATCH members / DELETE by id on /tenants/<name>; DELETE of a parent
#   d  a group an identity-provider mapper still names is deleted: what the next sign-in does
#   e  protected groups (a realm-management role on the group, and a group inside it)
#   f  the token's group claim before and after a member change
#   g  nested groups through Keycloak's own admin API: create, describe, change, add, remove, delete; minimal roles
#   h  does a SCIM PUT or PATCH keep a description set through the other API (and the reverse)
# Every answer is printed as evidence lines: "[label] METHOD path -> HTTP status | start of the body".
#
# Every secret is generated per run, kept in this process and never printed: tokens, passwords, the client
# secret and authorization codes are not logged. Names are neutral (example-team, alice, /tenants).
#
# No product code is exercised: this is a probe of the identity provider.
#
#   bash hack/scim-groups-spike.sh            # needs: docker, curl, jq, perl
#   KEYCLOAK_IMAGE=... bash hack/scim-groups-spike.sh
set -u -o pipefail

IMAGE=${KEYCLOAK_IMAGE:-ghcr.io/krateo-blueprints/krateo-keycloak:26.8.3-0.1.3@sha256:1a8faeb93c9fe64f9d2560e57175553e789eaf22cc0cced34bc5d342435c8898}
PGIMAGE=${POSTGRES_IMAGE:-postgres:17}
KC=http://localhost:8080
CB=http://localhost:9999/cb
NET=scimspike
REALM=spike
UPSTREAM=upstream
PATCHOP='urn:ietf:params:scim:api:messages:2.0:PatchOp'
GROUPSCHEMA='urn:ietf:params:scim:schemas:core:2.0:Group'

for tool in docker curl jq perl openssl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing tool: $tool" >&2; exit 2; }
done

# ---------------------------------------------------------------------------------------------- secrets
ADMIN_PW=$(openssl rand -hex 16)
PGPW=$(openssl rand -hex 16)
PW=$(openssl rand -hex 12)
CSECRET=$(openssl rand -hex 16)
BSECRET=$(openssl rand -hex 16)
if [ -n "${GITHUB_ACTIONS:-}" ]; then
  for s in "$ADMIN_PW" "$PGPW" "$PW" "$CSECRET" "$BSECRET"; do echo "::add-mask::$s"; done
fi

# ---------------------------------------------------------------------------------------------- helpers
log() { printf '%s\n' "$*"; }
hdr() { printf '\n==== %s ====\n' "$*"; }
squash() { tr '\n\r\t' '   ' | tr -s ' ' | cut -c1-"${1:-260}"; }

ST=000 BODY_OUT="" HDR_OUT="" LASTREQ=""
# call METHOD URL TOKEN [BODY] [CONTENT-TYPE]: sets ST, BODY_OUT, HDR_OUT, LASTREQ. Never logs by itself.
call() {
  local m=$1 u=$2 t=$3 b=${4-} ct=${5:-application/json} out
  out=$(mktemp)
  local args=(-sS -m 90 -X "$m" -o "$out" -D "$out.h" -w '%{http_code}' -H 'Accept: application/scim+json, application/json')
  [ -n "$t" ] && args+=(-H "Authorization: Bearer $t")
  [ -n "$b" ] && args+=(-H "Content-Type: $ct" --data-binary "$b")
  LASTREQ="$m ${u#"$KC"}"
  ST=$(curl "${args[@]}" "$u" 2>/dev/null) || true
  [ -n "$ST" ] || ST=000
  BODY_OUT=$(cat "$out" 2>/dev/null || true)
  HDR_OUT=$(cat "$out.h" 2>/dev/null || true)
  rm -f "$out" "$out.h"
}
# ev LABEL [WIDTH]: one evidence line for the last call.
ev() { printf '  [%s] %s -> %s | %s\n' "$1" "$LASTREQ" "$ST" "$(printf '%s' "$BODY_OUT" | squash "${2:-260}")"; }
ok() { case $ST in 2??) return 0 ;; *) return 1 ;; esac; }
locid() { grep -i '^location:' <<<"$HDR_OUT" | tail -1 | sed 's#.*/##' | tr -d '\r\n'; }

ADMTOK="" ADMAT=-1000
admtok() {
  if [ -z "$ADMTOK" ] || [ $((SECONDS - ADMAT)) -gt 40 ]; then
    ADMTOK=$(curl -sS -m 30 -d grant_type=password -d client_id=admin-cli -d username=admin \
      --data-urlencode "password=$ADMIN_PW" "$KC/realms/master/protocol/openid-connect/token" | jq -r '.access_token // empty')
    ADMAT=$SECONDS
  fi
}
# adm METHOD PATH [BODY]: Keycloak's own admin API, as the bootstrap administrator, in $REALM.
adm() { admtok; call "$1" "$KC/admin/realms/$REALM$2" "$ADMTOK" "${3-}"; }
admroot() { admtok; call "$1" "$KC/admin/realms$2" "$ADMTOK" "${3-}"; }

SCIMBASE="" RM="" ADMSCOPE_ID="" WITH_ADMIN_SCOPE=1
setrealm() {
  REALM=$1
  SCIMBASE="$KC/realms/$REALM/scim/v2"
  adm GET "/clients?clientId=realm-management"
  RM=$(jq -r '.[0].id // empty' <<<"$BODY_OUT")
  adm GET "/client-scopes"
  ADMSCOPE_ID=$(jq -r '[.[]|select(.name=="kc-admin-api")][0].id // empty' <<<"$BODY_OUT")
}
# scim TOKEN METHOD PATH [BODY]
scim() { call "$2" "$SCIMBASE$3" "$1" "${4-}" application/scim+json; }

T=""
cctok() { # client id -> T (client credentials in $REALM)
  T=$(curl -sS -m 30 -d grant_type=client_credentials -d "client_id=$1" --data-urlencode "client_secret=$CSECRET" \
    "$KC/realms/$REALM/protocol/openid-connect/token" | jq -r '.access_token // empty')
}

# mkclient NAME ROLE...: a confidential service-account client with FULL SCOPE OFF, the SCIM audience, and exactly
# the realm-management roles given (both as scope mappings and as service-account roles, as the Keycloak docs require).
mkclient() {
  local name=$1 cu su r reps='[]'
  shift
  adm POST /clients "$(jq -nc --arg c "$name" --arg s "$CSECRET" '{clientId:$c,secret:$s,enabled:true,publicClient:false,serviceAccountsEnabled:true,standardFlowEnabled:false,directAccessGrantsEnabled:false,fullScopeAllowed:false}')"
  adm GET "/clients?clientId=$name"; cu=$(jq -r '.[0].id' <<<"$BODY_OUT")
  # Keycloak 26.8 refuses admin API calls whose token lacks the client scope kc-admin-api (the admin API audience)
  if [ "$WITH_ADMIN_SCOPE" = 1 ] && [ -n "$ADMSCOPE_ID" ]; then adm PUT "/clients/$cu/default-client-scopes/$ADMSCOPE_ID"; fi
  adm POST "/clients/$cu/protocol-mappers/models" "$(jq -nc --arg a "$SCIMBASE" '{name:"scim-audience",protocol:"openid-connect",protocolMapper:"oidc-audience-mapper",config:{"included.custom.audience":$a,"access.token.claim":"true","id.token.claim":"false"}}')"
  if [ $# -gt 0 ]; then
    for r in "$@"; do
      adm GET "/clients/$RM/roles/$r"
      reps=$(jq -c --argjson x "$BODY_OUT" '. + [$x]' <<<"$reps")
    done
    adm POST "/clients/$cu/scope-mappings/clients/$RM" "$reps"
    adm GET "/clients/$cu/service-account-user"; su=$(jq -r '.id' <<<"$BODY_OUT")
    adm POST "/users/$su/role-mappings/clients/$RM" "$reps"
  fi
}

# mkuser NAME [EMAIL] -> R is the id
R=""
mkuser() {
  local n=$1 e=${2:-$1@local.example}
  adm POST /users "$(jq -nc --arg n "$n" --arg e "$e" --arg p "$PW" '{username:$n,email:$e,firstName:$n,lastName:"Example",enabled:true,emailVerified:true,credentials:[{type:"password",value:$p,temporary:false}]}')"
  R=$(locid)
}
# agroup NAME [PARENT-ID] [DESCRIPTION] -> R is the id (admin API; PARENT-ID empty = top level)
agroup() {
  local body
  body=$(jq -nc --arg n "$1" --arg d "${3-}" '{name:$n} + (if $d != "" then {description:$d} else {} end)')
  if [ -n "${2-}" ]; then adm POST "/groups/$2/children" "$body"; else adm POST /groups "$body"; fi
  R=$(locid)
  [ -n "$R" ] || R=$(jq -r '.id // empty' <<<"$BODY_OUT")
}
gjson() { adm GET "/groups/$1"; }
members_of() { adm GET "/groups/$1/members?max=1000"; R=$(jq -r '[.[].username]|sort|join(",")' <<<"$BODY_OUT" 2>/dev/null); }

scim_add() { # TOKEN GROUP USER -> ST; the documented string form first, then the RFC object form
  scim "$1" PATCH "/Groups/$2" "$(jq -nc --arg p "$PATCHOP" --arg u "$3" '{schemas:[$p],Operations:[{op:"add",path:"members",value:$u}]}')"
  ADDFORM=string
  if [ "$ST" = 400 ]; then
    scim "$1" PATCH "/Groups/$2" "$(jq -nc --arg p "$PATCHOP" --arg u "$3" '{schemas:[$p],Operations:[{op:"add",path:"members",value:[{value:$u}]}]}')"
    ADDFORM=object
  fi
}
scim_remove() { # TOKEN GROUP USER
  scim "$1" PATCH "/Groups/$2" "$(jq -nc --arg p "$PATCHOP" --arg u "$3" '{schemas:[$p],Operations:[{op:"remove",path:("members[value eq \"" + $u + "\"]")}]}')"
}
ADDFORM=string

b64urldecode() { tr '_-' '/+' | awk '{ l = length($0) % 4; if (l == 2) $0 = $0 "=="; else if (l == 3) $0 = $0 "="; print }' | base64 -d 2>/dev/null; }
claims_of() { cut -d. -f2 <<<"$1" | b64urldecode; }
textof() { perl -0pe 's/<script.*?<\/script>//gs; s/<style.*?<\/style>//gs; s/<[^>]+>/ /g; s/&nbsp;/ /g; s/\s+/ /g' "$1" | cut -c1-"${2:-220}"; }
urlenc() { jq -rn --arg s "$1" '$s|@uri'; }

# signin IDP USER: drives a browser-style sign-in through the identity provider IDP with curl; sets SIGNIN.
SIGNIN=""
signin() {
  local idp=$1 user=$2 jar body url loc code act post="" sr="" rs="" i
  jar=$(mktemp); body=$(mktemp)
  url="$KC/realms/$REALM/protocol/openid-connect/auth?client_id=portal&response_type=code&scope=openid&redirect_uri=$(urlenc "$CB")&state=st&kc_idp_hint=$idp"
  SIGNIN="no result after 16 steps"
  for i in $(seq 1 16); do
    if [ "$post" = saml ]; then
      code=$(curl -sS -m 60 -b "$jar" -c "$jar" -o "$body" -D "$body.h" -w '%{http_code}' \
        --data-urlencode "SAMLResponse=$sr" --data-urlencode "RelayState=$rs" "$url" 2>/dev/null) || true
      post=""
    elif [ -n "$post" ]; then
      code=$(curl -sS -m 60 -b "$jar" -c "$jar" -o "$body" -D "$body.h" -w '%{http_code}' \
        --data-urlencode "username=$user" --data-urlencode "password=$PW" --data-urlencode "credentialId=" "$url" 2>/dev/null) || true
      post=""
    else
      code=$(curl -sS -m 60 -b "$jar" -c "$jar" -o "$body" -D "$body.h" -w '%{http_code}' "$url" 2>/dev/null) || true
    fi
    case $code in
      30?)
        loc=$(grep -i '^location:' "$body.h" | tail -1 | cut -d' ' -f2- | tr -d '\r\n')
        case $loc in /*) loc="$KC$loc" ;; esac
        case $loc in
          "$CB"*)
            SIGNIN="redirected to the client: $(printf '%s' "${loc#"$CB"}" | sed -E 's/code=[^&]*/code=<redacted>/; s/session_state=[^&]*//; s/iss=[^&]*//' | squash 220)"
            break ;;
        esac
        url=$loc ;;
      200)
        if grep -q 'id="kc-form-login"' "$body"; then
          act=$(grep -o 'action="[^"]*"' "$body" | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g')
          url=$act; post=1
        elif grep -qi 'name="SAMLResponse"' "$body"; then
          url=$(perl -0ne 'print $1 if /<form[^>]*action="([^"]*)"/i' "$body" | sed 's/&amp;/\&/g')
          sr=$(perl -0ne 'print $1 if /name="SAMLResponse"\s+value="([^"]*)"/i' "$body" | sed 's/&#x2b;/+/g; s/&#43;/+/g; s/&#x3d;/=/g; s/&#61;/=/g; s/&#x2f;/\//g; s/&amp;/\&/g')
          rs=$(perl -0ne 'print $1 if /name="RelayState"\s+value="([^"]*)"/i' "$body" | sed 's/&amp;/\&/g')
          post=saml
        else
          SIGNIN="page (HTTP 200): $(textof "$body")"; break
        fi ;;
      *) SIGNIN="HTTP $code: $(textof "$body")"; break ;;
    esac
  done
  rm -f "$jar" "$body" "$body.h"
}

ATOK="" RTOK=""
grant() { # USER -> ATOK RTOK (direct grant on the public client "portal"; tokens are never printed)
  local r
  r=$(curl -sS -m 30 -d grant_type=password -d client_id=portal -d scope=openid \
    --data-urlencode "username=$1" --data-urlencode "password=$PW" "$KC/realms/$REALM/protocol/openid-connect/token")
  ATOK=$(jq -r '.access_token // empty' <<<"$r"); RTOK=$(jq -r '.refresh_token // empty' <<<"$r")
  [ -n "$ATOK" ] || log "  grant failed: $(jq -r '.error_description // .error // "no answer"' <<<"$r")"
}
refresh() { # uses RTOK, sets ATOK RTOK
  local r
  r=$(curl -sS -m 30 -d grant_type=refresh_token -d client_id=portal --data-urlencode "refresh_token=$RTOK" "$KC/realms/$REALM/protocol/openid-connect/token")
  ATOK=$(jq -r '.access_token // empty' <<<"$r"); RTOK=$(jq -r '.refresh_token // empty' <<<"$r")
  [ -n "$ATOK" ] || log "  refresh failed: $(jq -r '.error_description // .error // "no answer"' <<<"$r")"
}
groups_claim() { claims_of "$1" | jq -c '{groups: (.groups // "claim absent")}' 2>/dev/null; }

section() { # NAME FUNCTION: a failing section does not stop the others
  hdr "$1"
  if ! "$2"; then log "  SECTION FAILED: $2"; FAILED_SECTIONS="$FAILED_SECTIONS $2"; fi
}
FAILED_SECTIONS=""

cleanup() {
  if [ "${KEEP:-}" != "1" ]; then
    docker rm -f kc pg >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------------------------- start
start_keycloak() {
  hdr "start: the image the keycloak chart ships by default"
  log "  image: $IMAGE"
  docker network create "$NET" >/dev/null 2>&1 || true
  docker rm -f kc pg >/dev/null 2>&1 || true
  docker run -d --name pg --network "$NET" -e POSTGRES_PASSWORD="$PGPW" -e POSTGRES_DB=keycloak "$PGIMAGE" >/dev/null || return 1
  local i
  for i in $(seq 1 60); do docker exec pg pg_isready -U postgres >/dev/null 2>&1 && break; sleep 2; done
  docker run -d --name kc --network "$NET" -p 8080:8080 \
    -e KC_DB_URL=jdbc:postgresql://pg:5432/keycloak -e KC_DB_USERNAME=postgres -e KC_DB_PASSWORD="$PGPW" \
    -e KC_HTTP_ENABLED=true -e KC_HOSTNAME="$KC" -e KC_HOSTNAME_STRICT=false \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$ADMIN_PW" \
    "$IMAGE" start --optimized >/dev/null || return 1
  for i in $(seq 1 90); do
    curl -fsS -m 5 -o /dev/null "$KC/realms/master" 2>/dev/null && break
    sleep 2
  done
  if ! curl -fsS -m 5 -o /dev/null "$KC/realms/master" 2>/dev/null; then
    log "  Keycloak did not come up; last log lines:"; docker logs kc 2>&1 | tail -40
    return 1
  fi
  admtok
  [ -n "$ADMTOK" ] || { log "  cannot get an administrator token"; return 1; }
  call GET "$KC/admin/serverinfo" "$ADMTOK"
  log "  server version: $(jq -r '.systemInfo.version // "unknown"' <<<"$BODY_OUT")"
  log "  SCIM feature flags as the server reports them (all empty = enabled by default): $(jq -c '.profileInfo | {disabled: [(.disabledFeatures // [])[] | select(test("SCIM"; "i"))], preview: [(.previewFeatures // [])[] | select(test("SCIM"; "i"))], experimental: [(.experimentalFeatures // [])[] | select(test("SCIM"; "i"))]}' <<<"$BODY_OUT")"
}

# ---------------------------------------------------------------------------------------------- fixtures
ALICE="" BOBU="" TEN="" EX="" FULLC=scim-full
fixtures() {
  admroot POST "" "$(jq -nc --arg r "$REALM" '{realm:$r,enabled:true}')"
  ev "realm $REALM created WITHOUT the SCIM flag"
  setrealm "$REALM"
  [ -n "$RM" ] || return 1
  adm PUT "" '{"accessTokenLifespan":3600}'
  mkuser alice; ALICE=$R
  mkuser bob; BOBU=$R
  agroup tenants ""; TEN=$R
  agroup example-team "$TEN"; EX=$R
  # the public client the portal's sign-in uses: groups with their full path in every token
  adm POST /clients "$(jq -nc '{clientId:"portal",enabled:true,publicClient:true,standardFlowEnabled:true,directAccessGrantsEnabled:true,redirectUris:["http://localhost:9999/*"],fullScopeAllowed:true}')"
  adm GET "/clients?clientId=portal"
  local pu; pu=$(jq -r '.[0].id' <<<"$BODY_OUT")
  adm POST "/clients/$pu/protocol-mappers/models" "$(jq -nc '{name:"groups",protocol:"openid-connect",protocolMapper:"oidc-group-membership-mapper",config:{"claim.name":"groups","full.path":"true","id.token.claim":"true","access.token.claim":"true","userinfo.token.claim":"true"}}')"
  mkclient "$FULLC" manage-users query-groups view-users
  log "  fixtures: realm $REALM, users alice and bob, groups /tenants and /tenants/example-team, client $FULLC"
}

# ---------------------------------------------------------------------------------------------- a
sec_a() {
  log "a1. SCIM is a realm switch; the realm starts with it off"
  cctok "$FULLC"
  scim "$T" GET "/Groups?count=1"; ev "a1 SCIM before the switch (realm flag absent)"
  scim "$T" GET "/ServiceProviderConfig"; ev "a1 ServiceProviderConfig before the switch"
  adm GET ""; log "  realm representation field: scimApiEnabled = $(jq -c '.scimApiEnabled' <<<"$BODY_OUT")"
  adm PUT "" '{"scimApiEnabled":true}'; ev "a1 switch on: partial PUT of the realm with scimApiEnabled=true"
  adm GET ""; log "  realm representation field after: scimApiEnabled = $(jq -c '.scimApiEnabled' <<<"$BODY_OUT")"
  log "  realm still intact after the partial PUT: enabled=$(jq -c '.enabled' <<<"$BODY_OUT") displayName=$(jq -c '.displayName' <<<"$BODY_OUT")"
  cctok "$FULLC"
  scim "$T" GET "/ServiceProviderConfig"; ev "a1 ServiceProviderConfig after the switch" 700
  scim "$T" GET "/Groups?count=1"; ev "a1 list after the switch"

  adm PUT "" '{"realm":"spike","enabled":true,"accessTokenLifespan":3600}'; adm GET ""
  log "  after a second PUT that does not mention it: scimApiEnabled = $(jq -c '.scimApiEnabled' <<<"$BODY_OUT")   <- an update that omits the field keeps it"
  log "a1b. the switch can also be given at realm creation (what a realm import or the realm chart would carry)"
  local keep=$REALM
  admroot POST "" "$(jq -nc '{realm:"spike2",enabled:true,scimApiEnabled:true}')"; ev "a1b create realm spike2 with scimApiEnabled=true"
  setrealm spike2
  mkclient scim-probe manage-users
  cctok scim-probe
  scim "$T" GET "/Groups?count=1"; ev "a1b SCIM list in spike2"
  setrealm "$keep"

  log "a2. which client roles: a client (service account, full scope off, SCIM audience) with each role set"
  log "    columns: list = GET /Groups ; get = GET /Groups/{id} ; create = POST /Groups ; add/remove = PATCH members ; delete = DELETE /Groups/{id}"
  printf '    %-42s %-8s %-6s %-7s %-6s %-7s %-7s\n' "roles of realm-management" list get create add remove delete
  local n=0 roles
  for roles in "" "query-groups" "view-users" "query-groups view-users" "manage-users" "manage-users query-groups" "manage-users view-users" "manage-users query-groups view-users"; do
    n=$((n + 1))
    # shellcheck disable=SC2086
    mkclient "rs-$n" $roles
    scim_battery "rs-$n" "$n" "${roles:-(none)}"
  done
  log "    (a cell is the HTTP status; list also shows how many groups came back)"
  log "a3. the discovery endpoint with only query-groups, and the 401 without audience / without token"
  cctok rs-2; scim "$T" GET "/ServiceProviderConfig"; ev "a3 ServiceProviderConfig with query-groups only" 120
  scim "" GET "/Groups"; ev "a3 no token" 160
  adm POST /clients "$(jq -nc --arg s "$CSECRET" '{clientId:"no-audience",secret:$s,enabled:true,publicClient:false,serviceAccountsEnabled:true,fullScopeAllowed:false}')"
  adm GET "/clients?clientId=no-audience"
  local cu su reps
  cu=$(jq -r '.[0].id' <<<"$BODY_OUT")
  adm GET "/clients/$RM/roles/manage-users"; reps="[$BODY_OUT]"
  adm POST "/clients/$cu/scope-mappings/clients/$RM" "$reps"
  adm GET "/clients/$cu/service-account-user"; su=$(jq -r .id <<<"$BODY_OUT")
  adm POST "/users/$su/role-mappings/clients/$RM" "$reps"
  cctok no-audience; scim "$T" GET "/Groups"; ev "a3 manage-users but no audience mapper" 200
}
scim_battery() { # CLIENT N LABEL
  local c=$1 n=$2 label=$3 fx cnt l g cr ad rmv de crid
  agroup "fx-$n" ""; fx=$R
  cctok "$c"
  scim "$T" GET "/Groups?count=200"; cnt=$(jq -r '(.Resources // []) | length' <<<"$BODY_OUT" 2>/dev/null); l="$ST/${cnt:--}"
  scim "$T" GET "/Groups/$fx"; g=$ST
  scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" --arg n "created-$n" '{schemas:[$s],displayName:$n}')"; cr=$ST
  crid=$(jq -r '.id // empty' <<<"$BODY_OUT")
  scim_add "$T" "$fx" "$ALICE"; ad=$ST
  if ! ok; then adm PUT "/users/$ALICE/groups/$fx"; fi
  scim_remove "$T" "$fx" "$ALICE"; rmv=$ST
  scim "$T" DELETE "/Groups/$fx"; de=$ST
  printf '    %-42s %-8s %-6s %-7s %-6s %-7s %-7s\n' "$label" "$l" "$g" "$cr" "$ad" "$rmv" "$de"
  [ "$de" = 204 ] || adm DELETE "/groups/$fx"
  [ -z "$crid" ] || adm DELETE "/groups/$crid"
  adm DELETE "/users/$ALICE/groups/$fx" >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------------------------------------- g
sec_g() {
  log "g0. the admin API with a client whose token has manage-users but NOT the client scope kc-admin-api"
  WITH_ADMIN_SCOPE=0 mkclient adm-noscope manage-users
  cctok adm-noscope
  call GET "$KC/admin/realms/$REALM/groups/$TEN" "$T"; ev "g0 admin API, token without kc-admin-api" 160
  scim "$T" GET "/Groups/$TEN"; ev "g0 the same token on SCIM (no such scope needed)" 120
  log "g1. Keycloak's own admin API on nested groups, with each role set (clients carry the kc-admin-api scope). Steps: create child under /tenants, set the description,"
  log "    change it, add a member, remove a member, delete. A cell is the HTTP status."
  printf '    %-42s %-7s %-6s %-8s %-6s %-7s %-7s %-7s %-7s\n' "roles of realm-management" read children create describe change add remove delete
  local n=0 roles
  for roles in "" "query-groups" "view-users" "query-groups view-users" "manage-users" "manage-users query-groups" "manage-users view-users" "manage-users query-groups view-users"; do
    n=$((n + 1))
    admin_battery "rs-$n" "$n" "${roles:-(none)}"
  done
  log "g2. the full life of /tenants/example-team through the admin API with the broadest client, step by step"
  cctok "$FULLC"
  local gid
  call POST "$KC/admin/realms/$REALM/groups/$TEN/children" "$T" '{"name":"example-team-g","description":"first description"}'; ev "g2 create inside /tenants with a description"
  gid=$(locid)
  call GET "$KC/admin/realms/$REALM/groups/$gid" "$T"; ev "g2 read it back"
  call PUT "$KC/admin/realms/$REALM/groups/$gid" "$T" '{"name":"example-team-g","description":"second description"}'; ev "g2 change the description (PUT name + description)"
  call GET "$KC/admin/realms/$REALM/groups/$gid" "$T"; ev "g2 read it back"
  call PUT "$KC/admin/realms/$REALM/users/$ALICE/groups/$gid" "$T"; ev "g2 add alice"
  call GET "$KC/admin/realms/$REALM/groups/$gid/members" "$T"; ev "g2 members"
  call DELETE "$KC/admin/realms/$REALM/users/$ALICE/groups/$gid" "$T"; ev "g2 remove alice"
  call GET "$KC/admin/realms/$REALM/groups/$TEN/children?briefRepresentation=true&max=50" "$T"; ev "g2 children of /tenants (note: the list the page would draw)" 400
  call GET "$KC/admin/realms/$REALM/group-by-path/tenants/example-team-g" "$T"; ev "g2 look up by full path"
  call DELETE "$KC/admin/realms/$REALM/groups/$gid" "$T"; ev "g2 delete"
  call GET "$KC/admin/realms/$REALM/groups/$gid" "$T"; ev "g2 read after delete"
  log "g3. the same life, creating at depth 5 and 6 (Keycloak's own depth limit, if any)"
  local p="$TEN" d i
  for i in 2 3 4 5 6; do
    call POST "$KC/admin/realms/$REALM/groups/$p/children" "$T" "$(jq -nc --arg n "lvl-$i" '{name:$n}')"
    d=$ST; p=$(locid)
    log "    depth $i: HTTP $d"
    [ -n "$p" ] || break
  done
  adm GET "/group-by-path/tenants/lvl-2"; local top; top=$(jq -r '.id // empty' <<<"$BODY_OUT")
  [ -z "$top" ] || adm DELETE "/groups/$top"
}
admin_battery() { # CLIENT N LABEL
  local c=$1 n=$2 label=$3 pre rd ch cr de1 de2 ad rmv dl crid
  agroup "pre-$n" "$TEN"; pre=$R
  cctok "$c"
  call GET "$KC/admin/realms/$REALM/groups/$pre" "$T"; rd=$ST
  call GET "$KC/admin/realms/$REALM/groups/$TEN/children?max=5" "$T"; ch=$ST
  call POST "$KC/admin/realms/$REALM/groups/$TEN/children" "$T" "$(jq -nc --arg n "new-$n" '{name:$n,description:"made by the client"}')"; cr=$ST
  crid=$(locid)
  call PUT "$KC/admin/realms/$REALM/groups/$pre" "$T" "$(jq -nc --arg n "pre-$n" '{name:$n,description:"d1"}')"; de1=$ST
  call PUT "$KC/admin/realms/$REALM/groups/$pre" "$T" "$(jq -nc --arg n "pre-$n" '{name:$n,description:"d2"}')"; de2=$ST
  call PUT "$KC/admin/realms/$REALM/users/$ALICE/groups/$pre" "$T"; ad=$ST
  ok || adm PUT "/users/$ALICE/groups/$pre"
  call DELETE "$KC/admin/realms/$REALM/users/$ALICE/groups/$pre" "$T"; rmv=$ST
  call DELETE "$KC/admin/realms/$REALM/groups/$pre" "$T"; dl=$ST
  printf '    %-42s %-7s %-6s %-8s %-6s %-7s %-7s %-7s %-7s\n' "$label" "$rd" "$ch" "$cr" "$de1" "$de2" "$ad" "$rmv" "$dl"
  [ "$dl" = 204 ] || adm DELETE "/groups/$pre"
  [ -z "$crid" ] || adm DELETE "/groups/$crid"
}

# ---------------------------------------------------------------------------------------------- b
sec_b() {
  cctok "$FULLC"
  local gid
  log "b1. create, read, duplicate, member add and remove, delete, delete again (top-level group, SCIM only)"
  scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" '{schemas:[$s],displayName:"example-top",externalId:"ext-top-1"}')"; ev "b1 create" 400
  gid=$(jq -r '.id // empty' <<<"$BODY_OUT")
  scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" '{schemas:[$s],displayName:"example-top"}')"; ev "b1 create the same name again"
  scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" --arg u "$ALICE" '{schemas:[$s],displayName:"with-members",members:[{value:$u}]}')"; ev "b1 create with members in the body"
  scim "$T" GET "/Groups/$gid"; ev "b1 get (members are not returned by default)" 400
  scim_add "$T" "$gid" "$ALICE"; ev "b1 add alice (body form that worked: $ADDFORM)"
  scim_add "$T" "$gid" "$ALICE"; ev "b1 add alice again (repeat)"
  scim "$T" GET "/Groups/$gid?attributes=members"; ev "b1 get with attributes=members" 400
  members_of "$gid"; log "  members according to the admin API: $R"
  scim "$T" GET "/Users/$ALICE"; ev "b1 the user side shows the membership" 500
  scim_remove "$T" "$gid" "$ALICE"; ev "b1 remove alice"
  scim_remove "$T" "$gid" "$ALICE"; ev "b1 remove alice again (repeat)"
  scim_add "$T" "$gid" "00000000-0000-0000-0000-000000000000"; ev "b1 add a user id that does not exist"
  scim "$T" DELETE "/Groups/$gid"; ev "b1 delete"
  scim "$T" DELETE "/Groups/$gid"; ev "b1 delete again (repeat)"
  scim "$T" GET "/Groups/$gid"; ev "b1 get after delete"
  adm GET "/groups?search=with-members&exact=true"; log "  group 'with-members' left behind by the refused create: $(jq -c 'length' <<<"$BODY_OUT")"

  log "b2. paging through 130 groups"
  local i id
  for i in $(seq 1 130); do
    scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" --arg n "$(printf 'pg-%03d' "$i")" '{schemas:[$s],displayName:$n}')"
  done
  scim "$T" GET "/Groups?count=50"; log "  page 1 (count=50): totalResults=$(jq -r .totalResults <<<"$BODY_OUT") itemsPerPage=$(jq -r .itemsPerPage <<<"$BODY_OUT") startIndex=$(jq -r .startIndex <<<"$BODY_OUT") returned=$(jq -r '.Resources|length' <<<"$BODY_OUT")"
  log "  keys of a listed group: $(jq -c '.Resources[0]|keys' <<<"$BODY_OUT")"
  local all='[]' start=1 got
  while :; do
    scim "$T" GET "/Groups?startIndex=$start&count=50&attributes=displayName"
    got=$(jq -r '.Resources|length' <<<"$BODY_OUT" 2>/dev/null); [ -n "$got" ] || got=0
    all=$(jq -c --argjson p "$(jq -c '[.Resources[]?|{id,displayName}]' <<<"$BODY_OUT")" '. + $p' <<<"$all")
    [ "$got" -gt 0 ] || break
    start=$((start + got))
    [ "$start" -le 2000 ] || break
  done
  log "  walked with startIndex/count=50: collected $(jq 'length' <<<"$all"), unique ids $(jq '[.[].id]|unique|length' <<<"$all"), totalResults said $(jq -r .totalResults <<<"$BODY_OUT")"
  log "  the walk is in displayName order: $(jq -r '[.[].displayName] == ([.[].displayName]|sort) | tostring' <<<"$all") ; first 3: $(jq -c '[.[0:3][].displayName]' <<<"$all")"
  scim "$T" GET "/Groups?count=1000&attributes=displayName"; log "  count=1000: returned $(jq -r '.Resources|length' <<<"$BODY_OUT") itemsPerPage=$(jq -r .itemsPerPage <<<"$BODY_OUT")"
  scim "$T" GET "/Groups?count=0"; ev "b2 count=0" 200
  scim "$T" GET "/Groups?sortBy=displayName&sortOrder=descending&count=3&attributes=displayName"; log "  sortBy descending: $(jq -c '[.Resources[]?.displayName]' <<<"$BODY_OUT") (HTTP $ST)"
  scim "$T" GET "/Groups?filter=$(urlenc 'displayName eq "pg-007"')&attributes=displayName"; ev "b2 filter displayName eq" 300
  scim "$T" GET "/Groups?filter=$(urlenc 'displayName sw "pg-00"')&attributes=displayName&count=3"; log "  filter displayName sw: HTTP $ST totalResults=$(jq -r '.totalResults' <<<"$BODY_OUT" 2>/dev/null)"
  scim "$T" GET "/Groups?startIndex=100000&count=5"; log "  startIndex far past the end: HTTP $ST returned=$(jq -r '(.Resources//[])|length' <<<"$BODY_OUT" 2>/dev/null)"

  log "b3. paging through 250 members of one group"
  adm POST /groups '{"name":"big"}'; local big; big=$(locid)
  for i in $(seq 0 249); do
    adm POST /users "$(jq -nc --arg n "$(printf 'user%03d' "$i")" '{username:$n,email:($n+"@example.com"),firstName:$n,lastName:"Example",enabled:true}')"
  done
  adm GET "/users?search=user&max=400&briefRepresentation=true"
  local ids; ids=$(jq -r '[.[]|select(.username|test("^user[0-9]{3}$"))|.id]|join(" ")' <<<"$BODY_OUT")
  log "  users created: $(wc -w <<<"$ids")"
  local chunk ops
  for start in 0 100 200; do
    # shellcheck disable=SC2086
    chunk=$(printf '%s\n' $ids | sed -n "$((start + 1)),$((start + 100))p")
    ops=$(jq -Rn --arg p "$PATCHOP" '[inputs|select(length>0)|{op:"add",path:"members",value:.}] | {schemas:[$p],Operations:.}' <<<"$chunk")
    scim "$T" PATCH "/Groups/$big" "$ops"; log "  PATCH of $(jq '.Operations|length' <<<"$ops") add operations: HTTP $ST"
  done
  ops=$(jq -nc --arg p "$PATCHOP" --arg u "$ALICE" '{schemas:[$p],Operations:([range(0;101)|{op:"add",path:"members",value:$u}])}')
  scim "$T" PATCH "/Groups/$big" "$ops"; ev "b3 PATCH with 101 operations" 300
  scim "$T" GET "/Groups/$big?attributes=members"; log "  GET with attributes=members: HTTP $ST members returned=$(jq -r '(.members//[])|length' <<<"$BODY_OUT") ; member keys: $(jq -c '.members[0]|keys' <<<"$BODY_OUT" 2>/dev/null)"
  scim "$T" GET "/Groups/$big?attributes=members&startIndex=1&count=10"; log "  same with startIndex=1&count=10: members returned=$(jq -r '(.members//[])|length' <<<"$BODY_OUT")"
  scim "$T" GET "/Users?filter=$(urlenc "groups.value eq \"$big\"")&count=100&attributes=userName"; log "  member listing through the user side, filter groups.value eq <id>, count=100: HTTP $ST totalResults=$(jq -r .totalResults <<<"$BODY_OUT" 2>/dev/null) returned=$(jq -r '(.Resources//[])|length' <<<"$BODY_OUT" 2>/dev/null)"
  [ "$ST" = 200 ] || ev "b3 user-side group filter" 300
  scim "$T" GET "/Users?filter=$(urlenc "groups.value eq \"$big\"")&startIndex=101&count=100&attributes=userName"; log "  page 2 (startIndex=101): returned=$(jq -r '(.Resources//[])|length' <<<"$BODY_OUT" 2>/dev/null)"
  scim "$T" GET "/Users?filter=$(urlenc "groups.value eq \"$big\"")&count=0"; log "  count=0 gives the number of members: HTTP $ST totalResults=$(jq -r .totalResults <<<"$BODY_OUT" 2>/dev/null)"
  scim "$T" GET "/Groups?filter=$(urlenc "members.value eq \"$ALICE\"")&attributes=displayName"; ev "b3 groups of a person: filter members.value eq <id>" 300
  adm GET "/groups/$big/members?first=0&max=100"; log "  admin API member page 1 (max=100): returned=$(jq 'length' <<<"$BODY_OUT")"
  adm GET "/groups/$big/members/count" 2>/dev/null; log "  admin API member count endpoint: HTTP $ST $(printf '%s' "$BODY_OUT" | squash 80)"
  adm GET "/groups/count?search=pg-&top=true"; log "  admin API group count: HTTP $ST $(printf '%s' "$BODY_OUT" | squash 80)"
  log "  cleanup of the 130 groups"
  adm GET "/groups?search=pg-&max=500&briefRepresentation=true"
  for id in $(jq -r '.[].id' <<<"$BODY_OUT"); do adm DELETE "/groups/$id" >/dev/null; done
  scim "$T" DELETE "/Groups/$big"; ev "b3 delete the group with 250 members" 120
}

# ---------------------------------------------------------------------------------------------- c
sec_c() {
  cctok "$FULLC"
  local ex=$EX alt alt2
  log "c1. nested groups seen through SCIM (group /tenants/example-team exists, set up through the admin API)"
  scim "$T" GET "/Groups?filter=$(urlenc 'displayName eq "example-team"')&attributes=displayName"; ev "c1 list filter displayName eq example-team" 300
  scim "$T" GET "/Groups?filter=$(urlenc 'displayName eq "/tenants/example-team"')&attributes=displayName"; ev "c1 list filter displayName eq the full path" 300
  scim "$T" GET "/Groups?filter=$(urlenc 'displayName eq "tenants"')&attributes=displayName"; ev "c1 list filter displayName eq tenants (the parent)" 300
  scim "$T" GET "/Groups?count=500&attributes=displayName"
  log "  the listing contains example-team: $(jq -r '[.Resources[]?|select(.displayName|test("example-team"))]|length' <<<"$BODY_OUT") ; contains tenants: $(jq -r '[.Resources[]?|select(.displayName=="tenants")]|length' <<<"$BODY_OUT")"
  scim "$T" GET "/Groups/$ex"; ev "c1 GET by id" 400
  scim "$T" GET "/Groups/$TEN?attributes=members"; ev "c1 GET parent by id" 300
  log "c2. members of the nested group, by id"
  scim_add "$T" "$ex" "$ALICE"; ev "c2 PATCH add alice (form $ADDFORM)"
  members_of "$ex"; log "  members according to the admin API: $R"
  scim "$T" GET "/Groups/$ex?attributes=members"; ev "c2 GET with members" 400
  scim "$T" GET "/Users/$ALICE"; ev "c2 the user side: how the nested group appears in the person's groups" 500
  scim_remove "$T" "$ex" "$ALICE"; ev "c2 PATCH remove alice"
  members_of "$ex"; log "  members according to the admin API: ${R:-(none)}"
  log "c3. creating and renaming through SCIM near nested groups"
  scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" '{schemas:[$s],displayName:"/tenants/by-scim"}')"; ev "c3 POST displayName with a slash" 300
  alt=$(jq -r '.id // empty' <<<"$BODY_OUT")
  adm GET "/group-by-path/tenants/by-scim"; log "  as a nested group /tenants/by-scim: HTTP $ST"
  adm GET "/groups?search=by-scim&exact=false&briefRepresentation=true"; log "  groups found by the name 'by-scim': $(jq -c '[.[]|{name,path}]' <<<"$BODY_OUT")"
  [ -z "$alt" ] || adm DELETE "/groups/$alt"
  scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" '{schemas:[$s],displayName:"example-team"}')"; ev "c3 POST a top-level group named like a nested one (example-team)" 300
  alt2=$(jq -r '.id // empty' <<<"$BODY_OUT"); [ -z "$alt2" ] || adm DELETE "/groups/$alt2"
  scim "$T" PATCH "/Groups/$ex" "$(jq -nc --arg p "$PATCHOP" '{schemas:[$p],Operations:[{op:"replace",path:"displayName",value:"example-team-renamed"}]}')"; ev "c3 PATCH replace displayName of the nested group (a RENAME)" 300
  adm GET "/groups/$ex"; log "  the nested group after: name=$(jq -r .name <<<"$BODY_OUT") path=$(jq -r .path <<<"$BODY_OUT")"
  adm PUT "/groups/$ex" '{"name":"example-team"}'
  log "c4. DELETE by id on a nested group, then DELETE of a parent with groups inside"
  agroup victim "$TEN"; local v=$R
  scim "$T" DELETE "/Groups/$v"; ev "c4 DELETE /tenants/victim by id"
  adm GET "/groups/$v"; log "  /tenants/victim afterwards: HTTP $ST"
  agroup outer ""; local outer=$R
  agroup middle "$outer"; local mid=$R
  agroup inner "$mid"; local inn=$R
  adm PUT "/users/$BOBU/groups/$inn"
  scim "$T" DELETE "/Groups/$outer"; ev "c4 DELETE the parent /outer (it holds /outer/middle/inner, with bob inside)" 300
  adm GET "/groups/$mid"; log "  /outer/middle afterwards: HTTP $ST"
  adm GET "/groups/$inn"; log "  /outer/middle/inner afterwards: HTTP $ST"
  adm GET "/users/$BOBU/groups"; log "  bob's groups afterwards: $(jq -c '[.[].path]' <<<"$BODY_OUT")"
}

# ---------------------------------------------------------------------------------------------- h
sec_h() {
  cctok "$FULLC"
  local g
  log "h1. a description set through the admin API, then SCIM PUT and PATCH on the same group"
  scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" '{schemas:[$s],displayName:"desc-test",externalId:"ext-1"}')"; ev "h1 SCIM create with externalId" 300
  g=$(jq -r '.id // empty' <<<"$BODY_OUT")
  adm GET "/groups/$g"; log "  admin view: $(jq -c '{name,description,attributes}' <<<"$BODY_OUT")"
  adm PUT "/groups/$g" '{"name":"desc-test","description":"set through the admin API"}'; ev "h1 admin PUT name+description (no attributes in the body)" 120
  adm GET "/groups/$g"; log "  admin view: $(jq -c '{name,description,attributes}' <<<"$BODY_OUT")   <- externalId kept by an admin PUT without attributes?"
  scim "$T" PUT "/Groups/$g" "$(jq -nc --arg s "$GROUPSCHEMA" --arg id "$g" '{schemas:[$s],id:$id,displayName:"desc-test",externalId:"ext-2"}')"; ev "h1 SCIM PUT displayName+externalId" 300
  adm GET "/groups/$g"; log "  admin view: $(jq -c '{name,description,attributes}' <<<"$BODY_OUT")   <- description kept by a SCIM PUT?"
  scim "$T" PUT "/Groups/$g" "$(jq -nc --arg s "$GROUPSCHEMA" --arg id "$g" '{schemas:[$s],id:$id,displayName:"desc-test"}')"; ev "h1 SCIM PUT displayName only (externalId omitted)" 300
  adm GET "/groups/$g"; log "  admin view: $(jq -c '{name,description,attributes}' <<<"$BODY_OUT")   <- description and externalId after a PUT that leaves externalId out"
  scim "$T" PATCH "/Groups/$g" "$(jq -nc --arg p "$PATCHOP" '{schemas:[$p],Operations:[{op:"add",path:"externalId",value:"ext-3"}]}')"; ev "h1 SCIM PATCH externalId" 300
  adm GET "/groups/$g"; log "  admin view: $(jq -c '{name,description,attributes}' <<<"$BODY_OUT")   <- description kept by a SCIM PATCH?"
  scim "$T" PATCH "/Groups/$g" "$(jq -nc --arg p "$PATCHOP" '{schemas:[$p],Operations:[{op:"add",path:"description",value:"set through SCIM"}]}')"; ev "h1 SCIM PATCH description (is there such an attribute?)" 300
  scim "$T" GET "/Schemas/$GROUPSCHEMA"; log "  the Group schema's attribute names: $(jq -c '[.attributes[]?.name]' <<<"$BODY_OUT")"
  adm GET "/groups/$g"; log "  admin view: $(jq -c '{name,description,attributes}' <<<"$BODY_OUT")"
  log "h2. the reverse: an admin PUT with attributes (what an operator PUT with attributes does) after a SCIM externalId"
  adm PUT "/groups/$g" '{"name":"desc-test","description":"set through the admin API","attributes":{"owner":["example"]}}'; ev "h2 admin PUT with attributes" 120
  adm GET "/groups/$g"; log "  admin view: $(jq -c '{name,description,attributes}' <<<"$BODY_OUT")   <- externalId replaced?"
  adm PUT "/groups/$g" '{"name":"desc-test","attributes":{"owner":["example"]}}'; ev "h2 admin PUT without a description field" 120
  adm GET "/groups/$g"; log "  admin view: $(jq -c '{name,description,attributes}' <<<"$BODY_OUT")   <- description cleared by a PUT that leaves it out?"
  log "h3. how long can a description be (admin API PUT name+description; length stored is read back)"
  local n d
  for n in 255 256 1000 4000 5000 20000; do
    d=$(head -c "$n" </dev/zero | tr '\0' 'x')
    adm PUT "/groups/$g" "$(jq -nc --arg d "$d" '{name:"desc-test",description:$d}')"
    local st=$ST msg; msg=$(printf '%s' "$BODY_OUT" | squash 120)
    adm GET "/groups/$g"
    log "    $n characters: PUT HTTP $st ${msg:+($msg)} ; stored length $(jq -r '(.description // "") | length' <<<"$BODY_OUT")"
  done
  adm PUT "/groups/$g" '{"name":"desc-test","description":"back to short"}'
  log "    a description with markup and newlines: $(adm PUT "/groups/$g" '{"name":"desc-test","description":"line one\nline <b>two</b> & more"}'; echo "PUT HTTP $ST") ; read back: $(adm GET "/groups/$g"; jq -c '.description' <<<"$BODY_OUT")"
  adm DELETE "/groups/$g"
}

# ---------------------------------------------------------------------------------------------- e
sec_e() {
  cctok "$FULLC"
  local prot inner wrap wprot
  log "e1. a group that holds a realm-management role, a plain group inside it, and a plain parent of such a group"
  agroup prot ""; prot=$R
  agroup inside "$prot"; inner=$R
  agroup wrap ""; wrap=$R
  agroup wprot "$wrap"; wprot=$R
  adm GET "/clients/$RM/roles/view-users"
  adm POST "/groups/$prot/role-mappings/clients/$RM" "[$BODY_OUT]"; ev "e1 give /prot the realm-management role view-users (admin API)" 120
  adm GET "/clients/$RM/roles/view-users"
  adm POST "/groups/$wprot/role-mappings/clients/$RM" "[$BODY_OUT]"
  adm PUT "/users/$BOBU/groups/$inner"
  log "  client used: $FULLC with manage-users query-groups view-users (not an administrator of the master realm)"
  scim "$T" GET "/Groups/$prot?attributes=members"; ev "e1 GET /prot (minimal representation?)" 300
  scim "$T" GET "/Groups/$inner?attributes=members"; ev "e1 GET /prot/inside" 300
  scim_add "$T" "$prot" "$ALICE"; ev "e1 PATCH add alice to /prot" 200
  scim_add "$T" "$inner" "$ALICE"; ev "e1 PATCH add alice to /prot/inside" 200
  scim_remove "$T" "$inner" "$BOBU"; ev "e1 PATCH remove bob from /prot/inside" 200
  scim "$T" PATCH "/Users/$ALICE" "$(jq -nc --arg p "$PATCHOP" --arg g "$prot" '{schemas:[$p],Operations:[{op:"add",path:"groups",value:[{value:$g}]}]}')"; ev "e1 user side: PATCH the user to join /prot" 200
  scim "$T" DELETE "/Groups/$inner"; ev "e1 DELETE /prot/inside" 200
  scim "$T" DELETE "/Groups/$prot"; ev "e1 DELETE /prot" 200
  scim "$T" DELETE "/Groups/$wprot"; ev "e1 DELETE /wrap/wprot (holds the role itself)" 200
  scim "$T" DELETE "/Groups/$wrap"; ev "e1 DELETE /wrap (plain parent of a protected group)" 200
  scim "$T" GET "/Groups?count=500&attributes=displayName"; log "  protected groups still listed: $(jq -r '[.Resources[]?|select(.displayName=="prot" or .displayName=="wrap")|.displayName]|join(",")' <<<"$BODY_OUT")"
  log "e2. the same changes through the admin API are not blocked"
  call PUT "$KC/admin/realms/$REALM/users/$ALICE/groups/$inner" "$T"; ev "e2 admin API: add alice to /prot/inside" 120
  call DELETE "$KC/admin/realms/$REALM/users/$ALICE/groups/$inner" "$T"; ev "e2 admin API: remove alice" 120
  call PUT "$KC/admin/realms/$REALM/groups/$prot" "$T" '{"name":"prot","description":"described through the admin API"}'; ev "e2 admin API: describe /prot" 120
  call DELETE "$KC/admin/realms/$REALM/groups/$inner" "$T"; ev "e2 admin API: delete /prot/inside" 120
  call DELETE "$KC/admin/realms/$REALM/groups/$wrap" "$T"; ev "e2 admin API: delete /wrap with the protected group inside" 120
  call DELETE "$KC/admin/realms/$REALM/groups/$prot" "$T"; ev "e2 admin API: delete /prot" 120
  log "e3. a group holding a realm role that is a composite of a realm-management role is also admin? (composite role)"
  adm POST /roles '{"name":"composite-probe"}'
  adm GET "/clients/$RM/roles/view-users"
  adm POST "/roles/composite-probe/composites" "[$BODY_OUT]"
  agroup compo ""; local compo=$R
  adm GET "/roles/composite-probe"
  adm POST "/groups/$compo/role-mappings/realm" "[$BODY_OUT]"
  scim "$T" GET "/Groups/$compo?attributes=members"; ev "e3 GET a group holding a composite realm role that contains view-users" 300
  scim_add "$T" "$compo" "$ALICE"; ev "e3 PATCH add alice" 200
  adm DELETE "/groups/$compo"; adm DELETE "/roles/composite-probe"
}

# ---------------------------------------------------------------------------------------------- f
sec_f() {
  cctok "$FULLC"
  local t0 t1
  log "f1. the token's group claim (claim 'groups', full path) before and after a member change of /tenants/example-team and of a top-level group"
  agroup example-top ""; local top=$R
  grant alice; t0=$ATOK
  log "  before:                      $(groups_claim "$ATOK")"
  local r0=$RTOK
  scim_add "$T" "$EX" "$ALICE"; ev "f1 SCIM PATCH add alice to /tenants/example-team" 100
  scim_add "$T" "$top" "$ALICE"; ev "f1 SCIM PATCH add alice to /example-top" 100
  log "  the OLD access token, decoded: $(groups_claim "$t0")   (a token never changes)"
  grant alice; t1=$ATOK
  log "  new token after the add:     $(groups_claim "$t1")"
  RTOK=$r0; refresh
  log "  refresh of the OLD session:  $(groups_claim "$ATOK")"
  log "  userinfo with the old token: $(curl -sS -m 30 -H "Authorization: Bearer $t0" "$KC/realms/$REALM/protocol/openid-connect/userinfo" | jq -c '{groups: (.groups // "claim absent"), error}' 2>/dev/null)"
  scim_remove "$T" "$EX" "$ALICE"; ev "f1 SCIM PATCH remove alice from /tenants/example-team" 100
  RTOK=$r0; refresh
  log "  refresh after the remove:    $(groups_claim "$ATOK")"
  grant alice
  log "  new token after the remove:  $(groups_claim "$ATOK")"
  log "  the old access token's expiry (seconds left): $(claims_of "$t0" | jq -r '(.exp - now) | floor')"
  scim_remove "$T" "$top" "$ALICE" >/dev/null
  adm DELETE "/groups/$top"
}

# ---------------------------------------------------------------------------------------------- d
sec_d() {
  local u
  log "d0. a second realm '$UPSTREAM' is the company login; two identity providers in '$REALM' point at it, with an Advanced Claim to Group"
  log "    mapper naming /tenants/example-team: 'up' re-applies it at every sign-in (FORCE), 'up-imp' only at the first (IMPORT)."
  admroot POST "" "$(jq -nc --arg r "$UPSTREAM" '{realm:$r,enabled:true}')"
  local keep=$REALM
  REALM=$UPSTREAM
  adm POST /clients "$(jq -nc --arg s "$BSECRET" '{clientId:"company-login",secret:$s,enabled:true,publicClient:false,standardFlowEnabled:true,redirectUris:["http://localhost:8080/realms/spike/broker/*"]}')"; ev "d0 client company-login in realm $UPSTREAM" 120
  for u in corp-alice:corp-alice@example.com corp-bob:corp-bob@example.com corp-erin:corp-erin@example.com corp-gina:corp-gina@example.com corp-frank:corp-frank@other.example; do mkuser "${u%%:*}" "${u#*:}"; done
  REALM=$keep
  local alias sync
  for alias in up up-imp; do
    sync=FORCE; [ "$alias" = up-imp ] && sync=IMPORT
    adm POST /identity-provider/instances "$(jq -nc --arg a "$alias" --arg s "$BSECRET" --arg y "$sync" --arg k "$KC/realms/$UPSTREAM/protocol/openid-connect" \
      '{alias:$a,providerId:"oidc",enabled:true,trustEmail:true,firstBrokerLoginFlowAlias:"first broker login",config:{clientId:"company-login",clientSecret:$s,authorizationUrl:($k+"/auth"),tokenUrl:($k+"/token"),clientAuthMethod:"client_secret_post",defaultScope:"openid email profile",validateSignature:"false",disableUserInfo:"true",syncMode:$y}}')"
    ev "d0 identity provider $alias ($sync)" 120
    adm POST "/identity-provider/instances/$alias/mappers" "$(jq -nc --arg a "$alias" --arg y "$sync" \
      '{name:"company-to-group",identityProviderAlias:$a,identityProviderMapper:"oidc-advanced-group-idp-mapper",config:{claims:"[{\"key\":\"email\",\"value\":\".*@example\\\\.com\"}]","are.claim.values.regex":"true",group:"/tenants/example-team",syncMode:$y}}')"
    ev "d0 mapper on $alias: email matches .*@example\\.com -> /tenants/example-team" 120
  done
  agroup all-staff "$TEN"
  adm POST "/identity-provider/instances/up-imp/mappers" "$(jq -nc '{name:"everyone-to-group",identityProviderAlias:"up-imp",identityProviderMapper:"oidc-hardcoded-group-idp-mapper",config:{group:"/tenants/all-staff",syncMode:"IMPORT"}}')"
  ev "d0 hardcoded-group mapper on up-imp (every sign-in of that provider, first one only)" 120
  cctok "$FULLC"
  local ca ce cf
  uid_of() { adm GET "/users?username=$1&exact=true"; R=$(jq -r '.[0].id // empty' <<<"$BODY_OUT"); }
  ismember() { members_of "$EX"; case ",$R," in *",$1,"*) echo yes ;; *) echo no ;; esac; }

  log "d1. FORCE provider: alice signs in the first time, is removed by hand, signs in again"
  signin up corp-alice; log "  sign-in 1 (corp-alice): $SIGNIN"; log "  corp-alice in /tenants/example-team: $(ismember corp-alice)"
  uid_of corp-alice; ca=$R
  scim_remove "$T" "$EX" "$ca"; log "  removed by hand: HTTP $ST"
  signin up corp-alice; log "  sign-in 2 (corp-alice): $SIGNIN"; log "  corp-alice in the group again: $(ismember corp-alice)   <- FORCE: a removed person comes back"
  log "d2. IMPORT provider: erin"
  signin up-imp corp-erin; log "  sign-in 1 (corp-erin): $SIGNIN"; log "  corp-erin in the group: $(ismember corp-erin)"
  uid_of corp-erin; ce=$R
  scim_remove "$T" "$EX" "$ce"; log "  removed by hand: HTTP $ST"
  signin up-imp corp-erin; log "  sign-in 2 (corp-erin): $SIGNIN"; log "  corp-erin in the group again: $(ismember corp-erin)   <- IMPORT: the mapper does not run again"
  log "d3. FORCE provider: frank (email outside the rule) is added by hand, then signs in again"
  signin up corp-frank; log "  sign-in 1 (corp-frank): $SIGNIN"; log "  corp-frank in the group: $(ismember corp-frank)"
  uid_of corp-frank; cf=$R
  scim_add "$T" "$EX" "$cf"; log "  added by hand: HTTP $ST"
  signin up corp-frank; log "  sign-in 2 (corp-frank): $SIGNIN"; log "  corp-frank still in the group: $(ismember corp-frank)   <- FORCE: a person the rule does not cover is taken out"

  log "d4. the group the mappers name is DELETED (through SCIM, by id). Then sign-ins through both providers."
  local logmark; logmark=$(docker logs kc 2>&1 | wc -l)
  scim "$T" DELETE "/Groups/$EX"; ev "d4 DELETE /tenants/example-team while mappers on 'up' and 'up-imp' name it" 200
  adm GET "/identity-provider/instances/up/mappers"; log "  the mapper on 'up' still says: $(jq -c '[.[]|{name,group:.config.group}]' <<<"$BODY_OUT")"
  signin up corp-alice; log "  existing user corp-alice via 'up' (FORCE): $SIGNIN"
  signin up corp-bob; log "  NEW user corp-bob via 'up' (FORCE): $SIGNIN"
  signin up-imp corp-gina; log "  NEW user corp-gina via 'up-imp' (IMPORT): $SIGNIN"
  signin up-imp corp-erin; log "  existing user corp-erin via 'up-imp': $SIGNIN"
  adm GET "/users?username=corp-bob&exact=true"; log "  corp-bob exists in the realm afterwards: $(jq -r 'length' <<<"$BODY_OUT")"
  adm GET "/users?username=corp-gina&exact=true"; log "  corp-gina exists in the realm afterwards: $(jq -r 'length' <<<"$BODY_OUT")"
  log "  server log lines about the missing group since the delete: $(docker logs kc 2>&1 | tail -n +"$((logmark + 1))" | grep -c 'Unable to find group')"
  docker logs kc 2>&1 | tail -n +"$((logmark + 1))" | grep 'Unable to find group' | head -2 | cut -c1-260 | sed 's/^/    /'
  log "d5. the group is created again with the same name (a new id): is a person put back at the next sign-in?"
  agroup example-team "$TEN"; EX=$R
  signin up corp-alice; log "  corp-alice via 'up': $SIGNIN"; log "  corp-alice in the re-created group: $(ismember corp-alice)"
  scim "$T" DELETE "/Groups/$EX" >/dev/null
}

# ---------------------------------------------------------------------------------------------- d (SAML)
sec_d2() {
  local u gs cs
  log "d6. the same with a SAML provider 'saml-up' (the upstream realm acts as SAML identity provider), Advanced Attribute to Group -> /tenants/saml-team"
  local keep=$REALM
  REALM=$UPSTREAM
  adm POST /clients "$(jq -nc '{clientId:"spike-sp",protocol:"saml",enabled:true,redirectUris:["http://localhost:8080/realms/spike/broker/saml-up/endpoint"],attributes:{"saml_assertion_consumer_url_post":"http://localhost:8080/realms/spike/broker/saml-up/endpoint","saml.authnstatement":"true","saml.server.signature":"true","saml.client.signature":"false","saml_force_name_id_format":"true","saml_name_id_format":"username","saml.force.post.binding":"true"},protocolMappers:[{name:"email",protocol:"saml",protocolMapper:"saml-user-property-mapper",config:{"user.attribute":"email","attribute.name":"email","friendly.name":"email","attribute.nameformat":"Basic"}},{name:"firstName",protocol:"saml",protocolMapper:"saml-user-property-mapper",config:{"user.attribute":"firstName","attribute.name":"firstName","friendly.name":"firstName","attribute.nameformat":"Basic"}},{name:"lastName",protocol:"saml",protocolMapper:"saml-user-property-mapper",config:{"user.attribute":"lastName","attribute.name":"lastName","friendly.name":"lastName","attribute.nameformat":"Basic"}}]}')"
  ev "d6 SAML client spike-sp in realm $UPSTREAM" 160
  for u in corp-s-alice:corp-s-alice@example.com corp-s-bob:corp-s-bob@example.com corp-s-frank:corp-s-frank@other.example; do mkuser "${u%%:*}" "${u#*:}"; done
  REALM=$keep
  adm POST /identity-provider/instances "$(jq -nc --arg k "$KC/realms/$UPSTREAM/protocol/saml" \
    '{alias:"saml-up",providerId:"saml",enabled:true,trustEmail:true,firstBrokerLoginFlowAlias:"first broker login",config:{entityId:"spike-sp",singleSignOnServiceUrl:$k,wantAuthnRequestsSigned:"false",validateSignature:"false",postBindingResponse:"true",postBindingAuthnRequest:"false",nameIDPolicyFormat:"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",principalType:"SUBJECT",syncMode:"FORCE"}}')"
  ev "d6 SAML identity provider saml-up (FORCE)" 160
  agroup saml-team "$TEN"; gs=$R
  # a SAML provider imports nothing by itself: the profile fields come from attribute importer mappers
  local at
  for at in email firstName lastName; do
    adm POST "/identity-provider/instances/saml-up/mappers" "$(jq -nc --arg a "$at" '{name:("import-"+$a),identityProviderAlias:"saml-up",identityProviderMapper:"saml-user-attribute-idp-mapper",config:{"attribute.name":$a,"user.attribute":$a,syncMode:"INHERIT"}}')"
  done
  ev "d6 attribute importer mappers (email, firstName, lastName) on saml-up" 120
  adm POST "/identity-provider/instances/saml-up/mappers" "$(jq -nc \
    '{name:"company-to-group",identityProviderAlias:"saml-up",identityProviderMapper:"saml-advanced-group-idp-mapper",config:{attributes:"[{\"key\":\"email\",\"value\":\".*@example\\\\.com\"}]","are.attribute.values.regex":"true",group:"/tenants/saml-team",syncMode:"FORCE"}}')"
  ev "d6 SAML mapper: attribute email matches .*@example\\.com -> /tenants/saml-team" 160
  cctok "$FULLC"
  ismemb() { members_of "$gs"; case ",$R," in *",$1,"*) echo yes ;; *) echo no ;; esac; }
  uid_of() { adm GET "/users?username=$1&exact=true"; R=$(jq -r '.[0].id // empty' <<<"$BODY_OUT"); }
  signin saml-up corp-s-alice; log "  sign-in 1 (corp-s-alice): $SIGNIN"; log "  corp-s-alice in /tenants/saml-team: $(ismemb corp-s-alice)"
  uid_of corp-s-alice; cs=$R
  scim_remove "$T" "$gs" "$cs"; log "  removed by hand: HTTP $ST"
  signin saml-up corp-s-alice; log "  sign-in 2: $SIGNIN"; log "  corp-s-alice in the group again: $(ismemb corp-s-alice)   <- FORCE: a removed person comes back"
  signin saml-up corp-s-frank; log "  corp-s-frank (outside the rule) sign-in 1: $SIGNIN"; uid_of corp-s-frank; cs=$R
  scim_add "$T" "$gs" "$cs"; log "  added by hand: HTTP $ST ; in the group: $(ismemb corp-s-frank)"
  signin saml-up corp-s-frank; log "  sign-in 2: $SIGNIN"; log "  corp-s-frank in the group: $(ismemb corp-s-frank)   <- FORCE: a person the rule does not cover is taken out"
  local logmark; logmark=$(docker logs kc 2>&1 | wc -l)
  scim "$T" DELETE "/Groups/$gs"; ev "d6 DELETE /tenants/saml-team while the SAML mapper names it" 120
  signin saml-up corp-s-alice; log "  existing user corp-s-alice via saml-up: $SIGNIN"
  signin saml-up corp-s-bob; log "  NEW user corp-s-bob via saml-up: $SIGNIN"
  adm GET "/users?username=corp-s-bob&exact=true"; log "  corp-s-bob exists afterwards: $(jq -r 'length' <<<"$BODY_OUT")"
  log "  server log lines about the missing group since the delete: $(docker logs kc 2>&1 | tail -n +"$((logmark + 1))" | grep -c 'Unable to find group')"
  docker logs kc 2>&1 | tail -n +"$((logmark + 1))" | grep 'Unable to find group' | head -2 | cut -c1-260 | sed 's/^/    /'
}

# ---------------------------------------------------------------------------------------------- d, e (rules listing, users of a provider)
sec_e2() {
  cctok "$FULLC"
  log "d7. the mapper types this server has that put people into groups"
  admtok; call GET "$KC/admin/serverinfo" "$ADMTOK"
  log "  $(jq -c '[.. | objects | select(has("id") and ((.id|tostring) | test("group";"i"))) | .id] | unique' <<<"$BODY_OUT")"
  log "d8. rules as the contract wants them (provider, attribute, value, match, decides), built from the providers and their mappers"
  adm GET "/identity-provider/instances"
  local aliases a idp n=0
  aliases=$(jq -r '.[].alias' <<<"$BODY_OUT")
  log "  1 call lists the providers: HTTP $ST, $(jq 'length' <<<"$BODY_OUT") providers; one more call per provider lists its mappers"
  for a in $aliases; do
    adm GET "/identity-provider/instances/$a"; idp=$BODY_OUT
    adm GET "/identity-provider/instances/$a/mappers"; n=$((n + 1))
    jq -c --arg alias "$a" --argjson idp "$idp" '
      .[] | select(.identityProviderMapper | test("group")) |
      (.config.syncMode // "INHERIT") as $m | ($idp.config.syncMode // "LEGACY") as $i |
      {provider: {name: $alias, displayName: ($idp.displayName // "")},
       mapper: .identityProviderMapper, group: .config.group,
       match: (if (.identityProviderMapper | test("hardcoded")) then "everyone"
               elif (.config["are.claim.values.regex"] == "true" or .config["are.attribute.values.regex"] == "true") then "pattern" else "exact" end),
       conditions: ((.config.claims // .config.attributes // "[]") | fromjson | map({attribute: .key, value: .value})),
       decides: (($m == "FORCE") or ($m == "INHERIT" and $i == "FORCE")),
       mapperSyncMode: $m, providerSyncMode: ($idp.config.syncMode // "unset")}' <<<"$BODY_OUT" | sed 's/^/    /'
  done
  log "  (decides = the rule is applied at every sign-in: mapper syncMode FORCE, or INHERIT with the provider on FORCE; IMPORT = first sign-in only)"
  log "e1. which users are linked to a provider, one call"
  adm GET "/users?idpAlias=up&max=100"; log "  GET /users?idpAlias=up -> HTTP $ST: $(jq -c '[.[].username]|sort' <<<"$BODY_OUT")"
  adm GET "/users?idpAlias=up-imp&max=100"; log "  GET /users?idpAlias=up-imp -> HTTP $ST: $(jq -c '[.[].username]|sort' <<<"$BODY_OUT")"
  adm GET "/users?idpAlias=saml-up&max=100"; log "  GET /users?idpAlias=saml-up -> HTTP $ST: $(jq -c '[.[].username]|sort' <<<"$BODY_OUT")"
  adm GET "/users?idpAlias=up&max=1&briefRepresentation=true"; log "  briefRepresentation keys: $(jq -c '.[0]|keys' <<<"$BODY_OUT")"
  adm GET "/users/count?idpAlias=up"; log "  GET /users/count?idpAlias=up -> HTTP $ST $(printf '%s' "$BODY_OUT" | squash 80) (a cheap count by provider?)"
  adm GET "/users?idpAlias=up&idpUserId=nonexistent"; log "  idpUserId filter with an unknown id: HTTP $ST $(jq -c 'length' <<<"$BODY_OUT" 2>/dev/null)"
  local lu; adm GET "/users?username=corp-alice&exact=true"; lu=$(jq -r '.[0].id' <<<"$BODY_OUT")
  adm GET "/users/$lu/federated-identity"; log "  one user's links: $(jq -c '[.[]|{identityProvider}]' <<<"$BODY_OUT")"
}

# ---------------------------------------------------------------------------------------------- one token for both APIs
sec_aud() {
  log "k1. one token for SCIM and the admin API: the client $FULLC has the kc-admin-api scope and the SCIM audience mapper"
  cctok "$FULLC"
  log "  token claims (no token printed): $(claims_of "$T" | jq -c '{iss, aud, azp, scope, roles: [.resource_access // {} | to_entries[] | {client: .key, roles: .value.roles}]}')"
  scim "$T" GET "/Groups?count=1&attributes=displayName"; log "  SCIM with it: HTTP $ST"
  call GET "$KC/admin/realms/$REALM/groups?max=1&briefRepresentation=true" "$T"; log "  admin API with it: HTTP $ST"
  log "k2. what the kc-admin-api client scope is, and whether a new client gets it by default"
  adm GET "/client-scopes"
  log "  realm client scopes named like it: $(jq -c '[.[]|select(.name|test("admin";"i"))|{name,protocol,attributes:(.attributes|{"include.in.token.scope","display.on.consent.screen"}),mappers:[.protocolMappers[]?|{name,protocolMapper,config}]}]' <<<"$BODY_OUT" | squash 900)"
  adm GET "/default-default-client-scopes"; log "  default scopes of NEW clients: $(jq -c '[.[].name]' <<<"$BODY_OUT")"
  adm GET "/default-optional-client-scopes"; log "  optional scopes of NEW clients: $(jq -c '[.[].name]' <<<"$BODY_OUT")"
  log "k3. can the SCIM audience come from a client scope instead of a mapper on every client? (a realm-wide scope with the audience mapper)"
  adm POST /client-scopes "$(jq -nc --arg a "$SCIMBASE" '{name:"scim-api",protocol:"openid-connect",attributes:{"include.in.token.scope":"true"},protocolMappers:[{name:"scim-audience",protocol:"openid-connect",protocolMapper:"oidc-audience-mapper",config:{"included.custom.audience":$a,"access.token.claim":"true","id.token.claim":"false"}}]}')"
  ev "k3 create client scope scim-api" 120
  local sid; adm GET "/client-scopes"; sid=$(jq -r '[.[]|select(.name=="scim-api")][0].id' <<<"$BODY_OUT")
  WITH_ADMIN_SCOPE=1 mkclient scope-only manage-users
  # drop the per-client SCIM audience mapper: only the scope gives it
  adm GET "/clients?clientId=scope-only"; local cu; cu=$(jq -r '.[0].id' <<<"$BODY_OUT")
  adm GET "/clients/$cu/protocol-mappers/models"; local mid; mid=$(jq -r '[.[]|select(.name=="scim-audience")][0].id' <<<"$BODY_OUT")
  adm DELETE "/clients/$cu/protocol-mappers/models/$mid"
  adm PUT "/clients/$cu/default-client-scopes/$sid"
  cctok scope-only
  log "  claims: $(claims_of "$T" | jq -c '{aud, scope}')"
  scim "$T" GET "/Groups?count=1&attributes=displayName"; log "  SCIM with the audience from the scope: HTTP $ST"
  call GET "$KC/admin/realms/$REALM/groups?max=1&briefRepresentation=true" "$T"; log "  admin API with the same token: HTTP $ST"
}

# ---------------------------------------------------------------------------------------------- f: least roles for everything
sec_f2() {
  log "f2. least roles for everything a service needs. Every client has the kc-admin-api scope and the SCIM audience."
  log "    columns: SCIM list/create/add/remove/delete ; admin API: read nested, create nested, describe, delete nested ; providers list, mappers list, users by provider"
  printf '    %-62s %-5s %-6s %-4s %-6s %-6s | %-5s %-6s %-8s %-6s | %-5s %-7s %-6s\n' "roles of realm-management" list create add remove delete read create describe delete idps mappers byidp
  local n=0 roles
  for roles in "manage-users" "manage-users view-users query-groups" "manage-users view-identity-providers" "manage-users query-users view-identity-providers" \
               "manage-users view-users query-groups view-identity-providers" "view-users query-groups view-identity-providers" "view-users view-identity-providers" "view-users"; do
    n=$((n + 1))
    # shellcheck disable=SC2086
    mkclient "f2-$n" $roles
    final_battery "f2-$n" "$n" "$roles"
  done
  log "    (the second row is what the realm chart gives the client today)"
}
final_battery() { # CLIENT N LABEL
  local c=$1 n=$2 label=$3 fx pre sl sc sa sr sd rd cr de dl il ml bi crid fxs
  agroup "ff-$n" "$TEN"; pre=$R
  agroup "ffs-$n" ""; fxs=$R
  cctok "$c"
  scim "$T" GET "/Groups?count=5&attributes=displayName"; sl=$ST
  scim "$T" POST "/Groups" "$(jq -nc --arg s "$GROUPSCHEMA" --arg n "ffc-$n" '{schemas:[$s],displayName:$n}')"; sc=$ST; crid=$(jq -r '.id // empty' <<<"$BODY_OUT")
  scim_add "$T" "$fxs" "$ALICE"; sa=$ST
  ok || adm PUT "/users/$ALICE/groups/$fxs"
  scim_remove "$T" "$fxs" "$ALICE"; sr=$ST
  scim "$T" DELETE "/Groups/$fxs"; sd=$ST
  call GET "$KC/admin/realms/$REALM/groups/$pre" "$T"; rd=$ST
  call POST "$KC/admin/realms/$REALM/groups/$TEN/children" "$T" "$(jq -nc --arg n "ffn-$n" '{name:$n}')"; cr=$ST; fx=$(locid)
  call PUT "$KC/admin/realms/$REALM/groups/$pre" "$T" "$(jq -nc --arg n "ff-$n" '{name:$n,description:"d"}')"; de=$ST
  call DELETE "$KC/admin/realms/$REALM/groups/$pre" "$T"; dl=$ST
  call GET "$KC/admin/realms/$REALM/identity-provider/instances" "$T"; il=$ST
  call GET "$KC/admin/realms/$REALM/identity-provider/instances/up/mappers" "$T"; ml=$ST
  call GET "$KC/admin/realms/$REALM/users?idpAlias=up&max=5" "$T"; bi=$ST
  printf '    %-62s %-5s %-6s %-4s %-6s %-6s | %-5s %-6s %-8s %-6s | %-5s %-7s %-6s\n' "$label" "$sl" "$sc" "$sa" "$sr" "$sd" "$rd" "$cr" "$de" "$dl" "$il" "$ml" "$bi"
  [ "$dl" = 204 ] || adm DELETE "/groups/$pre"
  [ -z "$crid" ] || adm DELETE "/groups/$crid"
  [ -z "$fx" ] || adm DELETE "/groups/$fx"
  [ "$sd" = 204 ] || adm DELETE "/groups/$fxs"
  adm DELETE "/users/$ALICE/groups/$fxs" >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------------------------------------- run
log "SCIM and nested-group spike, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
start_keycloak || { log "cannot start Keycloak"; exit 1; }
hdr "fixtures"
fixtures || { log "fixtures failed"; exit 1; }
section "a. SCIM switch, roles" sec_a
section "g. nested groups through the admin API" sec_g
section "b. top-level groups, paging" sec_b
section "c. nested groups through SCIM" sec_c
section "h. description kept across the two APIs" sec_h
section "e. protected groups" sec_e
section "f. token claim" sec_f
section "d. identity-provider mapper and a deleted group" sec_d
section "d. the same with SAML" sec_d2
section "d, e. rules listing, users of a provider" sec_e2
section "k. one token for SCIM and the admin API" sec_aud
section "f. least roles for everything" sec_f2
hdr "done"
[ -z "$FAILED_SECTIONS" ] || { log "sections that stopped early:$FAILED_SECTIONS"; exit 1; }
log "all sections ran to the end"
