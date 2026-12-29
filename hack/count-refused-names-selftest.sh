#!/usr/bin/env bash
# count-refused-names.sh against a stand-in for kubectl: the counts, and no count at all when
# something cannot be read. Needs jq.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"

cat >"$tmp/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
while [ $# -gt 0 ] && [ "$1" != get ]; do shift; done
resource=${2%%.*}
[ "${BROKEN:-}" != "$resource" ] || { echo "stub: forbidden" >&2; exit 1; }
[ "${GARBLED:-}" != "$resource" ] || { echo 'not json'; exit 0; }
item() { printf '{"spec":{"username":"%s","decision":"%s"},"status":{"keycloakUserId":"%s","phase":"%s"}}' "$1" "$2" "$3" "$4"; }
case $resource in
  accessrequests) printf '{"items":[%s,%s,%s,%s,%s]}' "$(item t-ray Pending "" Pending)" "$(item max-t-meier Approved id Onboarded)" \
    "$(item anna--t Rejected "" Rejected)" "$(item max-tavern Pending "" Pending)" "$(item cut-met Pending "" Pending)" ;;
  accountinvitations) printf '{"items":[%s,%s]}' "$(item t-one "" "" Creating)" "$(item t-two "" "" Failed)" ;;
  userlifecycles) printf '{"items":[]}' ;;
esac
STUB
chmod +x "$tmp/bin/kubectl"
export PATH="$tmp/bin:$PATH"

fails=0
expect() { # what, got, want
  if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi
}
script="$here/count-refused-names.sh"

got=$("$script" --prefix t- --part -t-)
expect counts "$got" "AccessRequests: read 5, named by the lists 3, of them without an account 1
AccountInvitations: read 2, named by the lists 2, of them without an account 1
UserLifecycles: read 0, named by the lists 0"
expect "no name in the output" "$(grep -c 'ray\|meier\|anna' <<<"$got" || true)" 0

# anna--t is compared as its label: "anna--t--" and a hash.
got=$("$script" --part t-- | head -1)
expect "the label of a name with --" "$got" "AccessRequests: read 5, named by the lists 1, of them without an account 0"

for case in "no lists:" "an empty entry:--prefix=" "a pattern:--part t.*" "a missing value:--prefix"; do
  read -r -a args <<<"${case#*:}"
  rc=0
  got=$("$script" ${args[@]+"${args[@]}"} 2>/dev/null) || rc=$?
  expect "${case%%:*}: fails and prints no count" "$rc|$got" "2|"
done
rc=0
got=$("$script" --prefix "" 2>/dev/null) || rc=$?
expect "an empty value: fails and prints no count" "$rc|$got" "2|"

for resource in accessrequests accountinvitations userlifecycles; do
  for how in BROKEN GARBLED; do
    rc=0
    got=$(env "$how=$resource" "$script" --prefix t- 2>/dev/null) || rc=$?
    expect "$how $resource: fails and prints no count" "$rc|$got" "2|"
  done
done
[ "$fails" = 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
