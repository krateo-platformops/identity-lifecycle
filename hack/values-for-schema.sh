#!/usr/bin/env bash
# Usage: values-for-schema.sh <values.yaml> <values.schema.json>
# Prints, on stdout, the values file reduced to the keys the given chart's values.schema.json accepts, and on
# stderr one "KEPT <path>" / "DROPPED <path>" line per leaf. For a released chart whose schema is closed
# (additionalProperties: false) and predates keys of this tree, so that the release under upgrade can be
# installed from the same full values file, whatever its version. A key is dropped only where the schema
# forbids undeclared keys; where it allows them (no additionalProperties: false) every key is kept.
set -euo pipefail
values=${1:?values.yaml}; schema=${2:?values.schema.json}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
yq -o=json '.' "$values" > "$tmp/in.json"
jq --slurpfile s "$schema" '
  $s[0] as $root
  | def deref($sc): if ($sc | type) == "object" and ($sc | has("$ref")) then ($sc["$ref"] | ltrimstr("#/") | split("/")) as $p | ($root | getpath($p)) else $sc end;
  def prune($sc0):
    deref($sc0) as $sc
    | if (type == "object") and ($sc | type) == "object" then
      ($sc.properties // {}) as $props
      | ($sc.additionalProperties) as $ap
      | with_entries(
          .key as $k
          | if ($props | has($k)) then .value |= prune($props[$k])
            elif $ap == false then empty
            elif ($ap | type) == "object" then .value |= prune($ap)
            else . end)
    elif (type == "array") and (($sc | type) == "object") and (($sc.items | type) == "object") then map(prune($sc.items))
    else . end;
  prune($root)' "$tmp/in.json" > "$tmp/out.json"
leaves() { jq -r '[paths(scalars or (type == "array") or (type == "object" and length == 0)) | map(tostring) | join(".")] | .[]' "$1" | sort; }
leaves "$tmp/in.json" > "$tmp/in.l"; leaves "$tmp/out.json" > "$tmp/out.l"
sed 's/^/KEPT /' "$tmp/out.l" >&2
comm -23 "$tmp/in.l" "$tmp/out.l" | sed 's/^/DROPPED /' >&2
yq -P '.' "$tmp/out.json"
