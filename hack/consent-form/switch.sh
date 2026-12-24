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
helm upgrade il "$D/identity-lifecycle" -n krateo-system -f "$D/values.yaml" -f "$HERE/$f" ${EXTRA_VALUES:+-f "$EXTRA_VALUES"} --wait --timeout 5m
for d in identity-lifecycle-controller identity-lifecycle-intake; do
  kubectl -n krateo-system rollout status "deploy/$d" --timeout=180s
done
# The expected state comes from the chosen values file (its two `current:` lines: processing, then newsletter;
# an empty newsletter current means the newsletter is not offered). Return only when /config shows exactly that
# three times in a row: right after the upgrade the old pod or an old connection may still answer.
cur() { awk -v n="$1" '/^ *current:/ { c++; if (c == n) { gsub(/^ *current: *"?|"? *$/, ""); print; exit } }' "$HERE/$f"; }
want_p=$(cur 1); want_n=$(cur 2)
CFG=http://localhost:18090/request-access/api/v1/config
seen() { curl -s -m 5 "$CFG" | jq -c '(.consent // null) | if . == null then "no consent key" else {processing: .processing.current, newsletter: (.newsletter.current // "not offered"), versions: [.processing.texts[].version]} end' 2>/dev/null || echo "no answer"; }
want="{\"processing\":\"$want_p\",\"newsletter\":\"${want_n:-not offered}\"}"
ok=0; last=""
for _ in $(seq 1 60); do
  last=$(seen)
  if [ "$(jq -c 'if type == "object" then {processing, newsletter} else . end' <<<"$last" 2>/dev/null)" = "$want" ]; then
    ok=$((ok + 1)); [ "$ok" -ge 3 ] && { echo "$last"; exit 0; }
  else
    ok=0
  fi
  sleep 2
done
echo "after 120 s /config does not show case $1 (wanted $want); last seen: $last" >&2
exit 1
