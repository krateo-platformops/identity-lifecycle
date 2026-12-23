#!/usr/bin/env bash
# Switch the consent texts of the held e2e installation: switch.sh 1|2|3 (see README.md).
# Needs CONSENT_FORM_DIR (the directory the held run printed) and the KUBECONFIG of its cluster.
set -euo pipefail
D="${CONSENT_FORM_DIR:?the directory the held run printed}"
HERE="$(cd "$(dirname "$0")" && pwd)"
case "${1:-}" in
  1) f=values-1-normal.yaml ;;
  2) f=values-2-new-version.yaml ;;
  3) f=values-3-newsletter-away.yaml ;;
  *) echo "usage: switch.sh 1|2|3" >&2; exit 2 ;;
esac
export HELM_CONFIG_HOME="$D/helm/config" HELM_CACHE_HOME="$D/helm/cache" HELM_DATA_HOME="$D/helm/data"
helm upgrade il "$D/identity-lifecycle" -n krateo-system -f "$D/values.yaml" -f "$HERE/$f" --wait --timeout 5m
for d in identity-lifecycle-controller identity-lifecycle-intake; do
  kubectl -n krateo-system rollout status "deploy/$d" --timeout=180s
done
# The intake pod is new: the held port-forward to it is restarted by its supervisor within a second or two.
for _ in $(seq 1 30); do
  if curl -sf http://localhost:18090/request-access/api/v1/config | jq -e '.consent' >/dev/null 2>&1; then
    curl -s http://localhost:18090/request-access/api/v1/config | jq '.consent | {defaultLanguage, processing: {current: .processing.current, versions: [.processing.texts[].version]}, newsletter: (if .newsletter then {current: .newsletter.current} else "not offered" end)}'
    exit 0
  fi
  sleep 2
done
echo "the config route does not serve consent yet" >&2; exit 1
