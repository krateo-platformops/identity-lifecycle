# shellcheck shell=bash
# put_again <jq filter> <kind> <name> <kubectl options...>: read an object, change it, and write it back with a PUT (kubectl replace), as the
# identity and in the namespace of the kubectl options. Prints the API server's answer to the last PUT; its exit status is kubectl's.
# The object can be written by its controller between the read and the PUT. The API server then answers 409 Conflict BEFORE any policy has judged the
# change, which says nothing about the change: only then is the object read and written again, ten times at most. Every other answer is final.
put_again() {
  local filter=$1 kind=$2 name=$3 obj out rc i; shift 3
  for i in 1 2 3 4 5 6 7 8 9 10; do
    obj=$(kubectl "$@" get "$kind" "$name" -o json) || { echo "could not read $kind/$name"; return 1; }
    obj=$(jq "$filter" <<<"$obj") || { echo "could not change $kind/$name"; return 1; }
    out=$(kubectl "$@" replace -f - 2>&1 <<<"$obj"); rc=$?
    [ "$rc" -ne 0 ] && [[ $out == *"Error from server (Conflict):"* ]] || { echo "$out"; return "$rc"; }
    [ "$i" = 10 ] || sleep 0.2
  done
  echo "ten conflicts in a row, never judged: $out"; return "$rc"
}
