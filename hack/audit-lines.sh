# Sourced by the e2e scripts. The OTLP file exporter appends one JSON object per line to /data/logs.json
# while the e2e reads it, so the last line may be only partly written. `jq -s` over such a stream fails as a
# whole and every record reads as absent. audit_lines parses line by line and drops only a line that is not
# valid JSON; the callers poll, so the record is read on the next poll, once its line is complete.
audit_lines() { jq -cR 'fromjson? // empty'; }

# wait_count <seconds> <command...>: runs the command (it prints a record count) until it prints 1 or more, or the time is
# up, and prints the last count. The collector writes the sink's file in batches, so a record lags the event it describes:
# EVERY check that expects a record to be present reads its count through this, one mechanism, never a bare count.
# A check that expects NO record must not use it (it would only wait for nothing): it needs its own guard, a later record
# or a timestamp that proves the collector has caught up. AUDIT_WAIT_STEP (seconds, default 2) is the poll interval.
wait_count() {
  local t=$1 n=0 i=0
  shift
  while :; do
    n=$("$@" 2>/dev/null) || true
    if [ "${n:-0}" -ge 1 ] 2>/dev/null || [ "$i" -ge "$t" ]; then break; fi
    sleep "${AUDIT_WAIT_STEP:-2}"; i=$(( i + ${AUDIT_WAIT_STEP:-2} ))
  done
  echo "${n:-0}"
}
