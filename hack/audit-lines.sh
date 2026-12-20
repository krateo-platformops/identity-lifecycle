# Sourced by the e2e scripts. The OTLP file exporter appends one JSON object per line to /data/logs.json
# while the e2e reads it, so the last line may be only partly written. `jq -s` over such a stream fails as a
# whole and every record reads as absent. audit_lines parses line by line and drops only a line that is not
# valid JSON; the callers poll, so the record is read on the next poll, once its line is complete.
audit_lines() { jq -cR 'fromjson? // empty'; }
