#!/usr/bin/env bash
# Runs end-to-end scenarios outside GitHub, on a DISPOSABLE Ubuntu machine (it installs packages and changes sysctls):
#
#   hack/run-scenarios.sh <workflow> [<workflow>...]     e.g. e2e-endofaccess e2e-accountdeletion
#
# Each scenario is the fresh arm of its workflow in .github/workflows: the same run steps, in a kind cluster of its own.
# A scenario passes when its own check step passes, it printed no FAIL line, and every row listed below for it printed a
# PASS line: a row that did not run is a failure. With WAIT_NEXT=<dir>, a red run waits up to 40 minutes for
# <dir>/go, takes the tree from <dir>/src.bundle (branch NEXT_BRANCH) and runs the red scenarios again.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${OUT_DIR:-/tmp/out}; W=${WORK_DIR:-/tmp/scenarios}; mkdir -p "$OUT" "$W"
[ $# -gt 0 ] || { echo "usage: $0 <workflow>..." >&2; exit 2; }
die() { echo "FATAL: $*"; exit 1; }

# The rows that must have passed, one fixed piece of each PASS line.
required() {
  case "$1" in
    e2e-endofaccess) cat <<'R'
D: back after five minutes: the list is complete
D: a restart does not start the two minutes again
way back: the object is written without the new field
F: upgraded: NotKept, and taken out
F: after the upgrade restartperson is not put back
R
      ;;
    e2e-accountdeletion) cat <<'R'
row 9b: with the account the list is gone
row 9c: the account that exists is left enabled
row 9d: again1: and names the other UserLifecycle
row 9d: again2: deactivate: the account is disabled
R
      ;;
    e2e-groupmembership) cat <<'R'
E3. listed, with what declares it, and dated
E3. declared again: il-back is back in /org-a/dev
E3. the entry is gone from the list
E4. a Secret of another namespace: Ready False, SecretNamespaceNotAllowed
E4. a Secret of the object's own namespace: il-own is in /il-flat
E5. AccountEnabled is False, AccountDisabled
d2. audit: no membership.leave record while the other declares it
d2. audit: exactly one membership.leave record
d3. the case was met: a delete was issued on a report from before the join
R
      ;;
    e2e-groups) cat <<'R'
audit: one group.read record for the refused read
audit: twelve refused reads within the hour leave ten records
two copies, add+delete at once: every round is one after the other
two copies, add+add at once: every round is one after the other
both orders were met: the deletion first, and the addition first
a change waits until the Lease has run out, and is made
R
      ;;
    e2e-accessrequest) cat <<'R'
status.audit.decisionRequestId is set
collector away: the request id is noted
every line of the decision carries that same id
GrantsRemoved is False, reason NamespaceOwnerUnproven
marked by hand: GrantsRemoved is True
without authn the account is disabled all the same
without authn: GrantsRemoved is False, reason IdentityNotChecked
authn is back: GrantsRemoved is False, reason NamespaceOwnerUnproven
R
      ;;
    *) return 1 ;;
  esac
}
for s in "$@"; do required "$s" >/dev/null || die "no rows listed for $s"; done

LOG="$W/setup.log"
echo "== tools $(date -u +%H:%M:%SZ)"
{ sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-buildx jq curl git openssl python3-yaml make; } > "$LOG" 2>&1 || die "apt: $(tail -3 "$LOG")"
sudo systemctl start docker && sudo chmod 666 /var/run/docker.sock || die docker
sudo sysctl -q -w fs.inotify.max_user_watches=524288 fs.inotify.max_user_instances=512
curl -fsSL -o "$W/kind" https://kind.sigs.k8s.io/dl/v0.33.0/kind-linux-amd64 && sudo install -m755 "$W/kind" /usr/local/bin/kind || die kind
KV=$(curl -fsSL https://dl.k8s.io/release/stable.txt) && curl -fsSL -o "$W/kubectl" "https://dl.k8s.io/release/$KV/bin/linux/amd64/kubectl" \
  && sudo install -m755 "$W/kubectl" /usr/local/bin/kubectl || die kubectl
curl -fsSL https://get.helm.sh/helm-v3.19.0-linux-amd64.tar.gz | tar -xz -C "$W" && sudo install -m755 "$W/linux-amd64/helm" /usr/local/bin/helm || die helm
curl -sfL -o "$W/go.tgz" https://github.com/actions/go-versions/releases/download/1.26.12-48338781608/go-1.26.12-linux-x64.tar.gz || die "go download"
mkdir -p "$W/go" && tar -xzf "$W/go.tgz" -C "$W/go" || die "go unpack"
PATH="$(dirname "$(find "$W/go" -path '*/bin/go' -type f | head -1)"):$PATH"; export PATH

# steps <workflow> <directory>: the fresh arm's run steps as files, its env, with the workflow expressions filled in.
steps() {
  python3 -I - "$ROOT/.github/workflows/$1.yaml" "$2" <<'P'
import re, shlex, sys, pathlib, yaml
wf, out = sys.argv[1], pathlib.Path(sys.argv[2])
job = yaml.safe_load(open(wf))["jobs"]["e2e"]
inc = (job.get("strategy", {}).get("matrix", {}).get("include") or [])
m = next((e for e in inc if e.get("arm") == "fresh"), {"arm": "fresh"})
def value(expr):
    if expr == "runner.temp": return "${RUNNER_TEMP}"
    if expr == "matrix.arm": return "fresh"
    if expr in ("matrix.from", "matrix.keycloak || ''", "matrix.from && (inputs.from_version || matrix.from) || ''"): return ""
    if expr == "matrix.min_pass": return str(m["min_pass"])
    g = re.fullmatch(r"inputs\.\w+ \|\| '([^']*)'", expr)
    if g: return g.group(1)
    g = re.fullmatch(r"matrix\.arm == 'fresh' && '(\d+)' \|\| '\d+'", expr)
    if g: return g.group(1)
    raise SystemExit("unknown expression: " + expr)
def fill(s): return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", lambda g: value(g.group(1)), str(s))
def exports(env): return "".join('export %s="%s"\n' % (k, fill(v)) for k, v in (env or {}).items())
out.mkdir(parents=True)
(out / "env").write_text(exports(job.get("env")))
for i, s in enumerate(job["steps"]):
    if "run" in s:
        if s["run"].strip() == "docker build -t identity-lifecycle:e2e .":
            continue  # image() below builds it
        if "pip install" in s["run"]:
            continue  # the distribution's python3-yaml is installed below; its Python refuses pip
        (out / f"{i:02d}.sh").write_text(exports(s.get("env")) + fill(s["run"]))
        (out / f"{i:02d}.name").write_text(s.get("name", "step"))
P
}

# image: the controller of this tree as identity-lifecycle:e2e. The program is built with Go and put into an image from a base of Docker
# Hub, which every machine these scenarios run on can reach; the released image's own base is not, everywhere. The Dockerfile is
# therefore not what these scenarios check (the test workflow builds it).
image() {
  local d="$W/image"; rm -rf "$d"; mkdir -p "$d" || return 1
  (cd "$ROOT" && CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY='https://proxy.golang.org|https://goproxy.io|direct' go build -o "$d/manager" main.go) || return 1
  printf 'FROM alpine:3.20\nRUN apk add --no-cache ca-certificates\nCOPY manager /bin/manager\nUSER 65532:65532\nENTRYPOINT ["/bin/manager"]\n' > "$d/Dockerfile"
  docker build -t identity-lifecycle:e2e "$d"
}

scenario() { # scenario <workflow>
  local name=$1 d="$W/$1" s step row red=0 log="$OUT/$1.log"
  cd "$W" && rm -rf "$d" && mkdir -p "$d/tmp" || return 1
  steps "$name" "$d/steps" || return 1
  : > "$d/github.env"; : > "$log"
  echo "######## $name $(date -u +%H:%M:%SZ)"
  for s in "$d"/steps/*.sh; do
    step=$(cat "${s%.sh}.name")
    if ( cd "$ROOT" && export RUNNER_TEMP="$d/tmp" GITHUB_ENV="$d/github.env" && set -a && . "$d/steps/env" && . "$d/github.env" && set +a && bash -eo pipefail "$s" ) >> "$log" 2>&1; then
      echo "ok   $step"
    else red=1; echo "RED  $step"; fi
  done
  if grep -E '^FAIL|^UPGRADE FAIL' "$log" | cut -c1-400 | awk 'NR<=30' | grep .; then red=1; fi
  while IFS= read -r row; do
    # no grep -q behind a pipe: with pipefail the writer it stops would make a row that is there look missing
    [ -n "$(grep -E '^PASS ' "$log" | grep -F -- "$row")" ] || { echo "RED  no PASS line for: $row"; red=1; }
  done < <(required "$name")
  echo "PASS lines $(grep -c '^PASS ' "$log"), FAIL lines $(grep -c '^FAIL' "$log"), exit $red"
  [ $red = 0 ] || tail -25 "$log" | cut -c1-300
  cp -r "$d/tmp/out" "$OUT/$name-out" 2>/dev/null
  return $red
}

todo=("$@")
while :; do
  again=()
  # The image of this tree, once per round.
  if ! image > "$W/build.log" 2>&1; then
    echo "RED  image build"; tail -30 "$W/build.log"; again=("${todo[@]}")
  else
    for s in "${todo[@]}"; do scenario "$s" || again+=("$s"); done
  fi
  [ ${#again[@]} -gt 0 ] || { echo "######## GREEN $(date -u +%H:%M:%SZ)"; exit 0; }
  echo "######## RED: ${again[*]} $(date -u +%H:%M:%SZ)"
  [ -n "${WAIT_NEXT:-}" ] || exit 1
  for _ in $(seq 240); do [ -f "$WAIT_NEXT/go" ] && break; sleep 10; done
  [ -f "$WAIT_NEXT/go" ] || { echo "no corrected tree came"; exit 1; }
  cd "$ROOT" && git fetch -q "$WAIT_NEXT/src.bundle" "${NEXT_BRANCH:?}" && git reset -q --hard FETCH_HEAD || die "the corrected tree does not apply"
  rm -f "$WAIT_NEXT/go" "$WAIT_NEXT/src.bundle"
  echo "######## tree $(git -C "$ROOT" rev-parse HEAD)"
  todo=("${again[@]}")
done
