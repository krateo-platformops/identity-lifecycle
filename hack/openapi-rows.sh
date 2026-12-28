# openapi_rows LABEL COMMAND...: takes the rows of a command that prints "PASS <row>" and "FAIL <row>" lines
# and, as its very last act, "DONE <n> rows". Each row goes to pass() or fail() of the caller. A command that
# prints no such last line, or counts no row, is a failure: a crash or silence is never a pass.
openapi_rows() {
  local label=$1 out line last=""
  shift
  out=$("$@" 2>&1)
  while IFS= read -r line; do
    case $line in
      "PASS "*) pass "${line#PASS }" ;;
      "FAIL "*) fail "${line#FAIL }" ;;
      "DONE "*) ;;
      *) [ -z "$line" ] || echo "$line" ;;
    esac
    last=$line
  done <<<"$out"
  [[ $last =~ ^DONE\ [1-9][0-9]*\ rows$ ]] || fail "openapi rows ($label) did not finish: ${last:-no output}"
}
