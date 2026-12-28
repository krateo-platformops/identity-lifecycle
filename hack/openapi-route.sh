#!/usr/bin/env bash
# The intake's OpenAPI document through the chart's own route, on a real gateway: it is reachable where the
# other addresses of the request-access pages are. For a throwaway cluster that already holds the release
# "il" in krateo-system with the intake: installs Envoy Gateway, turns accessRequest.intake.route on, asks
# through the gateway, and puts both back. One PASS or FAIL line per row and, as its last act, "DONE <n> rows"
# (openapi-rows.sh): an early exit has no such line.
#
# usage: openapi-route.sh CHART-DIR VALUES-FILE
set -uo pipefail
CHART=$1 VALUES=$2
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
for _ in $(seq 1 60); do [ "$(code /request-access/api/v1/config)" = 200 ] && break; sleep 2; done
got=$(code /request-access/api/v1/config)
[ "$got" = 200 ] && pass "openapi route: the config route answers through the gateway" || fail "openapi route: config through the gateway: $got"
via="through the gateway: "
openapi_rows "served" env OPENAPI_HOST="$HOSTNAME_" python3 "$HERE/openapi-served.py" "http://127.0.0.1:$PORT" /request-access/api/v1/openapi.json "$HERE/../internal/intake/openapi.json"
via=""
got=$(code /openapi.json)
[ "$got" = 404 ] && pass "openapi route: outside the route's prefix the gateway has nothing" || fail "openapi route: outside the prefix: $got"
n=$(kubectl -n "$NS" get httproute -o json | jq '[.items[]|select(.metadata.name|endswith("-intake"))|.spec.rules[].matches[]]|length')
[ "$n" = 1 ] && pass "openapi route: one route match, the pages' own" || fail "openapi route: $n matches in the intake's route"

kill "$PF" 2>/dev/null; PF=""
helm upgrade il "$CHART" -n "$NS" -f "$VALUES" --wait --timeout 5m > "$W/back.log" 2>&1 \
  && pass "openapi route: the installation is back to its values" || fail "openapi route: upgrade back: $(tail -3 "$W/back.log")"
kubectl -n "$GW_NS" delete gateway openapi >/dev/null 2>&1; kubectl delete gatewayclass openapi >/dev/null 2>&1
helm uninstall eg -n "$GW_NS" >/dev/null 2>&1
echo "DONE $rows rows"
