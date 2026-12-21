#!/usr/bin/env bash
# Self-test of audit_lines (hack/audit-lines.sh): no cluster needed.
set -uo pipefail
. "$(cd "$(dirname "$0")" && pwd)/audit-lines.sh"
rc=0
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 (want $3, got '$2')"; rc=1; fi; }
V1='{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"1"}]}]}]}'
V2='{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"2"}]}]}]}'
PARTIAL='{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"3"'
count() { audit_lines | jq -s '[.[] | .resourceLogs[]? | .scopeLogs[]? | .logRecords[]?] | length'; }
# positive: two valid lines then a truncated one (no trailing newline, as mid-append) yield exactly two records
check "audit_lines: truncated last line is skipped, the two complete records are kept" \
  "$(printf '%s\n%s\n%s' "$V1" "$V2" "$PARTIAL" | count)" 2
# control: only valid lines yield all of them
check "audit_lines control: all valid lines are kept" "$(printf '%s\n%s\n' "$V1" "$V2" | count)" 2
# wait_count: a count that becomes positive on the 3rd poll is waited for; one that never does gives up at the bound with 0
export AUDIT_WAIT_STEP=1
CNT=$(mktemp); : > "$CNT"
late() { echo x >> "$CNT"; [ "$(wc -l < "$CNT")" -ge 3 ] && echo 1 || echo 0; }
check "wait_count: a record that lags two polls is waited for" "$(wait_count 10 late)" 1
never() { echo 0; }
check "wait_count control: a record that never arrives is 0 after the bound, not an endless wait" "$(wait_count 2 never)" 0
now() { echo 4; }
check "wait_count: an immediate count is returned as it is" "$(wait_count 10 now)" 4
rm -f "$CNT"
exit $rc
