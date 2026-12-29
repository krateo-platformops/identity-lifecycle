#!/usr/bin/env bash
# Counts how many existing AccessRequests, AccountInvitations and UserLifecycles the lists
# usernames.refusedPrefixes and usernames.refusedParts would name. It only reads (kubectl get),
# in every namespace of the current context, and prints numbers only: no name, no address.
#
#   hack/count-refused-names.sh [--prefix TEXT]... [--part TEXT]... [-- KUBECTL_OPTION...]
#
# At least one --prefix or --part is needed. "without an account" are the requests (not
# rejected) and the invitations (not failed) that have no account yet: the objects the lists
# would refuse from now on. Anything that cannot be read ends the script with an error and no
# count. Needs kubectl, jq and sha256sum or shasum.
set -euo pipefail

die() { echo "count-refused-names: $*" >&2; exit 2; }

prefixes=() parts=()
while [ $# -gt 0 ]; do
  case $1 in
    --prefix | --part)
      [ $# -ge 2 ] || die "$1 needs a value"
      [[ $2 =~ ^[a-z0-9-]+$ ]] && [ ${#2} -le 56 ] || die "$1 takes 1 to 56 of a-z, 0-9 and '-'"
      if [ "$1" = --prefix ]; then prefixes+=("$2"); else parts+=("$2"); fi
      shift 2
      ;;
    --) shift; break ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ $((${#prefixes[@]} + ${#parts[@]})) -gt 0 ] || die "the lists are empty: nothing to count (give --prefix or --part)"
kubectl_options=("$@")

for tool in kubectl jq; do command -v "$tool" >/dev/null || die "$tool is not installed"; done
if command -v sha256sum >/dev/null; then sha=(sha256sum)
elif command -v shasum >/dev/null; then sha=(shasum -a 256)
else die "neither sha256sum nor shasum is installed"; fi

# label is plumbing's usernames.Bounded(name, 56) for a name the platform accepts: the name,
# or with "--" in it its first 42 characters, "--" and 12 hex digits of its SHA-256.
label() {
  local name=$1 sum
  if [ ${#name} -le 56 ] && [[ $name != *--* ]]; then
    printf '%s' "$name"
    return
  fi
  sum=$(printf '%s' "$name" | "${sha[@]}") || die "cannot hash a name"
  printf '%s--%s' "${name:0:42}" "${sum:0:12}"
}

named() {
  local l p
  l=$(label "$1") || exit 2
  for p in ${prefixes[@]+"${prefixes[@]}"}; do [[ $l == "$p"* ]] && return 0; done
  for p in ${parts[@]+"${parts[@]}"}; do [[ $l == *"$p"* ]] && return 0; done
  return 1
}

# count KIND RESOURCE JQ_WITHOUT_ACCOUNT ("" where every object has one)
count() {
  local kind=$1 resource=$2 open=$3 json rows total=0 matched=0 without=0 name flag
  json=$(kubectl ${kubectl_options[@]+"${kubectl_options[@]}"} get "$resource.identity.krateo.io" --all-namespaces -o json) ||
    die "cannot read the ${kind}: no count"
  rows=$(jq -r "if (.items | type) != \"array\" then error(\"no items\") else .items[] |
    [(if ${open:-false} then \"1\" else \"0\" end), (.spec.username // error(\"an object without spec.username\"))] | @tsv end" <<<"$json") ||
    die "cannot read the answer for the ${kind}: no count"
  while IFS=$'\t' read -r flag name; do
    [ -n "$flag" ] || continue
    total=$((total + 1))
    if named "$name"; then
      matched=$((matched + 1))
      [ "$flag" = 1 ] && without=$((without + 1))
    fi
  done <<<"$rows"
  if [ -n "$open" ]; then
    echo "$kind: read $total, named by the lists $matched, of them without an account $without"
  else
    echo "$kind: read $total, named by the lists $matched"
  fi
}

# All three are read before anything is printed: a partial answer is not a count.
requests=$(count AccessRequests accessrequests '((.status.keycloakUserId // "") == "" and .spec.decision != "Rejected")')
invitations=$(count AccountInvitations accountinvitations '((.status.keycloakUserId // "") == "" and .status.phase != "Failed")')
lifecycles=$(count UserLifecycles userlifecycles "")
printf '%s\n' "$requests" "$invitations" "$lifecycles"
