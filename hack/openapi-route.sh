#!/usr/bin/env bash
# The services' OpenAPI documents through the chart's own routes, on a real gateway: each is reachable where the
# other addresses of its service are. For a throwaway cluster that already holds the release "il" in
# krateo-system with those services: installs Envoy Gateway, turns their routes on, asks through the gateway,
# and puts both back. One PASS or FAIL line per row and, as its last act, "DONE <n> rows" (openapi-rows.sh): an
# early exit has no such line.
#
# usage: openapi-route.sh CHART-DIR VALUES-FILE [SERVICE=PREFIX ...]
# Without a SERVICE: the access-request intake, whose document needs no sign-in. With them (groups, people): those
# services under their prefixes; OPENAPI_TOKEN and OPENAPI_OTHER_TOKEN as openapi-served.py takes them.
set -uo pipefail
CHART=$1 VALUES=$2
shift 2
SERVICES=("$@")
HERE=$(cd "$(dirname "$0")" && pwd)
NS=krateo-system GW_NS=envoy-gateway-system HOSTNAME_=cmp.e2e.invalid PORT=18092
EG_VERSION=${EG_VERSION:-v1.9.5}
W=$(mktemp -d); PF=""
rows=0 via=""
# The rows of openapi-served.py say "openapi ...": those are renamed, so that they tell which way they went.
pass() { rows=$((rows+1)); local r=$1; [ -z "$via" ] || r="openapi $via${r#openapi }"; echo "PASS $r"; }
fail() { rows=$((rows+1)); local r=$1; [ -z "$via" ] || r="openapi $via${r#openapi }"; echo "FAIL $r"; }
# shellcheck source=hack/openapi-rows.sh
. "$HERE/openapi-rows.sh"
trap '[ -z "$PF" ] || kill "$PF" 2>/dev/null; rm -rf "$W"' EXIT

helm install eg oci://docker.io/envoyproxy/gateway-helm --version "$EG_VERSION" -n "$GW_NS" --create-namespace --wait --timeout 5m > "$W/eg.log" 2>&1 \
  || { fail "openapi route: Envoy Gateway did not install: $(tail -3 "$W/eg.log")"; exit 1; }
kubectl apply -f - >/dev/null <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: openapi
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: openapi
  namespace: $GW_NS
spec:
  gatewayClassName: openapi
  listeners:
    - name: http
      protocol: HTTP
      port: 80
      allowedRoutes:
        namespaces:
          from: All
YAML
if [ ${#SERVICES[@]} = 0 ]; then
cat > "$W/route.yaml" <<YAML
accessRequest:
  intake:
    route:
      enabled: true
      hostname: $HOSTNAME_
      parentRef:
        name: openapi
        namespace: $GW_NS
    networkPolicy:
      extraFrom:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: $GW_NS
YAML
else
: > "$W/route.yaml"
for s in "${SERVICES[@]}"; do
cat >> "$W/route.yaml" <<YAML
${s%%=*}:
  route:
    enabled: true
    hostname: $HOSTNAME_
    parentRef:
      name: openapi
      namespace: $GW_NS
YAML
done
fi
helm upgrade il "$CHART" -n "$NS" -f "$VALUES" -f "$W/route.yaml" --wait --timeout 5m > "$W/up.log" 2>&1 \
  || { fail "openapi route: upgrade with the route: $(tail -3 "$W/up.log")"; exit 1; }
svc=""
for _ in $(seq 1 60); do
  svc=$(kubectl -n "$GW_NS" get svc -l gateway.envoyproxy.io/owning-gateway-name=openapi -o name | head -1)
  [ -n "$svc" ] && break
  sleep 2
done
kubectl -n "$GW_NS" wait --for=condition=Programmed gateway/openapi --timeout=30s >/dev/null 2>&1
kubectl -n "$GW_NS" wait --for=condition=Ready pod -l gateway.envoyproxy.io/owning-gateway-name=openapi --timeout=300s >/dev/null 2>&1
kubectl -n "$GW_NS" port-forward "$svc" "$PORT:80" > "$W/pf.log" 2>&1 & PF=$!
code() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $HOSTNAME_" "http://127.0.0.1:$PORT$1"; }
served() { # served DOCUMENT-PATH FILE LABEL
  via="through the gateway: $3"
  openapi_rows "served" env OPENAPI_HOST="$HOSTNAME_" python3 "$HERE/openapi-served.py" "http://127.0.0.1:$PORT" "$1" "$HERE/../internal/$2/openapi.json"
  via=""
}
matches() { kubectl -n "$NS" get httproute -o json | jq --arg s "-$1" '[.items[]|select(.metadata.name|endswith($s))|.spec.rules[].matches[]]|length'; }
if [ ${#SERVICES[@]} = 0 ]; then
  for _ in $(seq 1 60); do [ "$(code /request-access/api/v1/config)" = 200 ] && break; sleep 2; done
  got=$(code /request-access/api/v1/config)
  [ "$got" = 200 ] && pass "openapi route: the config route answers through the gateway" || fail "openapi route: config through the gateway: $got"
  served /request-access/api/v1/openapi.json intake ""
  n=$(matches intake)
  [ "$n" = 1 ] && pass "openapi route: one route match, the pages' own" || fail "openapi route: $n matches in the intake's route"
else
  for s in "${SERVICES[@]}"; do
    name=${s%%=*} prefix=${s#*=}
    # Without a sign-in the document answers 401: that is the service, not the gateway.
    for _ in $(seq 1 60); do [ "$(code "$prefix/openapi.json")" = 401 ] && break; sleep 2; done
    served "$prefix/openapi.json" "$name" "$name: "
    n=$(matches "$name")
    [ "$n" = 1 ] && pass "openapi route: one route match for $name, the service's prefix" || fail "openapi route: $n matches in the route of $name"
  done
fi
got=$(code /openapi.json)
[ "$got" = 404 ] && pass "openapi route: outside the route's prefix the gateway has nothing" || fail "openapi route: outside the prefix: $got"

kill "$PF" 2>/dev/null; PF=""
helm upgrade il "$CHART" -n "$NS" -f "$VALUES" --wait --timeout 5m > "$W/back.log" 2>&1 \
  && pass "openapi route: the installation is back to its values" || fail "openapi route: upgrade back: $(tail -3 "$W/back.log")"
kubectl -n "$GW_NS" delete gateway openapi >/dev/null 2>&1; kubectl delete gatewayclass openapi >/dev/null 2>&1
helm uninstall eg -n "$GW_NS" >/dev/null 2>&1
echo "DONE $rows rows"
