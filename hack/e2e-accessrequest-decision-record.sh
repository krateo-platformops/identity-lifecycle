#!/usr/bin/env bash
# The record of a decision keeps its request id. Sourced by hack/e2e-accessrequest.sh (not in the upgrade arm), never run alone.
step "14.1. the record of a decision: one request id, noted in the status before the record is accepted"
OTEL_IMAGE="${OTEL_IMAGE:-ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0}"
READER_IMAGE="${READER_IMAGE:-busybox:1.37}"
. "$ROOT/hack/audit-lines.sh"
kubectl -n idp apply -f - >/dev/null <<EOF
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
      debug:
        verbosity: basic
    service:
      pipelines:
        logs:
          receivers: [otlp]
          exporters: [file/logs]
        traces:
          receivers: [otlp]
          exporters: [debug]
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
EOF
kubectl -n idp rollout status deploy/otel --timeout=300s >/dev/null && pass "OTLP collector up" || fail "OTLP collector"
dr_endpoint() { helm upgrade il "$W/identity-lifecycle" -n krateo-system --reuse-values --set-json "extraEnv=[{\"name\":\"OTEL_ENABLED\",\"value\":\"true\"},{\"name\":\"OTEL_EXPORTER_OTLP_ENDPOINT\",\"value\":\"$1\"}]" --wait --timeout 5m > "$W/dr.log" 2>&1 || { fail "upgrade for the OTLP endpoint"; tail -5 "$W/dr.log"; }; }
dr_lines() { kubectl -n idp exec deploy/otel -c reader -- cat /data/logs.json 2>/dev/null | audit_lines | jq -s -c '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?
  | ((.attributes // []) | map({(.key): (.value | to_entries[0].value)}) | add // {}) | select(.["krateo.action"]=="accessrequest.decision")]'; }
dr_id() { ar "$1" '{.status.audit.decisionRequestId}'; }
dr_at() { ar "$1" '{.status.audit.decisionRecordedAt}'; }
dr_has() { [ -n "$($1 "$2")" ]; }
dr_reject() { file "$1" "$2"; decide "$(arname "$1")" Rejected >/dev/null; }
# The lines of one request's decision: the collector also gets what other requests of this run still had to record.
dr_of() { local uid; uid=$(ar "$1" '{.metadata.uid}'); dr_lines | jq -c --arg uid "$uid" '[.[]|select(any(.[]; . == $uid))]'; }
dr_endpoint http://otel.idp.svc.cluster.local:4318

dr_reject dr1@e2e.example.invalid e2edr1; DR1=$(arname dr1@e2e.example.invalid)
waitFor 90 dr_has dr_at "$DR1" && pass "the decision is recorded" || fail "no decisionRecordedAt: $(ar "$DR1" '{.status.audit}')"
ID1=$(dr_id "$DR1"); [ -n "$ID1" ] && pass "status.audit.decisionRequestId is set" || fail "no decisionRequestId"
sleep 4; L=$(dr_of "$DR1")
expect "$(jq -c '[.[]|[.["krateo.audit.record_phase"],.["krateo.audit.outcome"],.["krateo.audit.request_id"]]]|unique' <<<"$L")" "[[\"result\",\"success\",\"$ID1\"]]" "one record, a result with outcome success, under that id"

kubectl -n idp scale deploy/otel --replicas=0 >/dev/null; kubectl -n idp wait --for=delete pod -l app=otel --timeout=120s >/dev/null
dr_reject dr2@e2e.example.invalid e2edr2; DR2=$(arname dr2@e2e.example.invalid)
waitFor 90 dr_has dr_id "$DR2" && pass "collector away: the request id is noted" || fail "no decisionRequestId: $(ar "$DR2" '{.status}')"
ID2=$(dr_id "$DR2"); sleep 20
expect "$(dr_at "$DR2")" "" "collector away: decisionRecordedAt is not set"
kubectl -n idp scale deploy/otel --replicas=1 >/dev/null; kubectl -n idp rollout status deploy/otel --timeout=300s >/dev/null
waitFor 180 dr_has dr_at "$DR2" && pass "collector back: the decision is recorded" || fail "no decisionRecordedAt: $(ar "$DR2" '{.status.audit}')"
expect "$(dr_id "$DR2")" "$ID2" "the request id is the one noted before"
sleep 6; L=$(dr_of "$DR2")
[ "$(jq length <<<"$L")" -ge 1 ] && pass "the collector has lines of the decision" || fail "no line of the decision in the collector"
expect "$(jq -c '[.[]|.["krateo.audit.request_id"]]|unique' <<<"$L")" "[\"$ID2\"]" "every line of the decision carries that same id"
dr_endpoint http://127.0.0.1:4318
