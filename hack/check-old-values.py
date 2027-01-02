#!/usr/bin/env python3
"""CI gate: the chart renders with the values.yaml of its previous releases.

WHY. An upgrade that carries the old release's values (helm upgrade --reuse-values, or a values file kept from the
release it was written for) does not get the new chart's defaults. A template that refuses, or reads, a key that
an earlier release shipped as a default breaks the upgrade of a deployment that never used the feature (the
`accessRequest.hubspot` block, enabled false in every release, was refused at render once it was renamed).

WHAT. For EVERY plain-SemVer release tag from FIRST_TAG up to the last release this commit contains (read from git, so a
release is covered the moment it is tagged), render the current chart with its values.yaml REPLACED by that tag's, plus the
settings the chart requires
(hack/ci-values.yaml), and require success. Two arms: the feature-off arm (as the values file ships) and the accessRequest-on arm
(accessRequest.enabled with only the settings the chart requires for it, ACCESS_REQUEST_SETS), which catches a key the
templates read under accessRequest that an earlier release's values.yaml does not have (a nil pointer in the render). A tag below FIRST_TAG is not covered: 0.12.0's bare accessRequest.group
is refused on purpose. A tag above the last release this commit contains is a later release, not a previous one: nobody
upgrades from it to a repair of an older release. A repair release made beside this commit's history, with a number below
that last release, is covered.
SELF-TESTS (the gate must be able to fail): a template that refuses a key an earlier release ships as a default
must fail the render; a missing tag must be an error, not an empty pass; a later release must be left out, and a repair
release beside the history kept.
"""
import re, shutil, subprocess, sys, tempfile
from pathlib import Path

CHART = "helm/identity-lifecycle"
FIRST_TAG = "0.13.0"
REQUIRED = ["-f", "hack/ci-values.yaml"]
# What accessRequest.enabled requires, and nothing else (an old release's values supply the rest).
ACCESS_REQUEST_SETS = [
    "accessRequest.enabled=true",
    "accessRequest.authn.usernameCheckCRDVerified=true",
    "accessRequest.keycloak.url=https://kc.example.com",
    "accessRequest.keycloak.realm=krateo",
    "accessRequest.keycloak.issuer=https://kc.example.com/realms/krateo",
    "accessRequest.keycloak.clientId=il",
    "accessRequest.keycloak.clientSecretRef.name=kc",
    "accessRequest.keycloak.clientSecretRef.key=secret",
    "accessRequest.confirmation.linkBaseUrl=https://cmp.example.com/request-access/confirm",
    "accessRequest.smtp.host=smtp.example.com",
    "accessRequest.smtp.mailbox=noreply@example.com",
    "accessRequest.smtp.clientId=app",
    "accessRequest.smtp.token.url=https://idp.example.com/oauth2/token",
    "accessRequest.smtp.token.scope=smtp.send",
]
# The same, with the optional blocks that read more of the values switched on: the public intake (its own Deployment, route
# and NetworkPolicy) and retention (which needs the audit plane env). Each is read only when on, so each is an arm.
ARMS = {
    "accessRequest on": ACCESS_REQUEST_SETS,
    "accessRequest on with the intake": ACCESS_REQUEST_SETS + [
        "accessRequest.intake.enabled=true", "accessRequest.intake.trustedProxies={10.0.0.0/8}"],
    "accessRequest on with retention": ACCESS_REQUEST_SETS + [
        "accessRequest.retention.afterDecision=720h", "extraEnv[0].name=OTEL_ENABLED", "str:extraEnv[0].value=true",
        "extraEnv[1].name=OTEL_EXPORTER_OTLP_ENDPOINT", "extraEnv[1].value=http://otel:4318"],
}


def key(t):
    return tuple(int(p) for p in t.split("."))


def semver_tags(*which):
    out = subprocess.run(["git", "tag", "-l", *which], capture_output=True, text=True, check=True).stdout.split()
    return [t for t in out if t.count(".") == 2 and all(p.isdigit() for p in t.split("."))]


def previous(tags, contained, first):
    """The releases from first up to the highest one in contained, in order."""
    last = max(map(key, contained))
    return sorted((t for t in tags if key(first) <= key(t) <= last), key=key)


def release_tags(first):
    contained = semver_tags("--merged", "HEAD")
    if first not in contained:
        sys.exit(f"::error::release tags not found (need {first} and later; is the checkout shallow? fetch-depth: 0)")
    return previous(semver_tags(), contained, first)


def render(values_text, extra_template=None, sets=()):
    work = Path(tempfile.mkdtemp(prefix="oldvalues-"))
    try:
        dst = work / "c"
        shutil.copytree(CHART, dst)
        for f in ("Chart.yaml", "values.yaml"):
            (dst / f).write_text((dst / f).read_text().replace("CHART_VERSION", "0.0.0-ci"))
        if values_text is not None:
            (dst / "values.yaml").write_text(values_text)
        if extra_template:
            (dst / "templates" / "zz-selftest.yaml").write_text(extra_template)
        p = subprocess.run(["helm", "template", "r", str(dst), "-n", "krateo-system", *REQUIRED, *[a for s in sets for a in (("--set-string", s[4:]) if s.startswith("str:") else ("--set", s))]], capture_output=True, text=True)
        return p.returncode, p.stderr, p.stdout
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    # Self-test: 0.4.0 is later than a commit that contains 0.3.1, and 0.2.1 was made beside its history.
    if previous(["0.4.0", "0.10.0", "0.3.1", "0.2.1", "0.2.0", "0.1.0"], ["0.1.0", "0.2.0", "0.3.1"], "0.2.0") != ["0.2.0", "0.2.1", "0.3.1"]:
        sys.exit("::error::self-test: the previous releases are not chosen right; the gate is broken")
    tags = release_tags(FIRST_TAG)
    rc, err, _ = render(None)
    if rc != 0:
        sys.exit(f"::error::{CHART} does not render with its own defaults: {err.strip()[-300:]}")
    # Self-test: refusing a key that a release ships as a default (accessRequest.hubspot, present since before 0.13.0)
    # must fail the render under that release's values.
    refusing = '{{ if hasKey .Values.accessRequest "hubspot" }}{{ fail "selftest: a shipped default key is refused" }}{{ end }}\n'
    old = subprocess.run(["git", "show", f"{tags[0]}:{CHART}/values.yaml"], capture_output=True, text=True)
    if old.returncode != 0 or render(old.stdout, refusing)[0] == 0:
        sys.exit("::error::self-test: a template refusing a key shipped as a default rendered; the gate is broken")
    # Self-test of the accessRequest-on arm: a template that reads a key an old values.yaml lacks (an unset key under
    # accessRequest.smtp) and requires it must fail the render with accessRequest on.
    reading = '{{ if .Values.accessRequest.enabled }}{{ required "selftest: a key added since" .Values.accessRequest.smtp.zzKeyAddedLater }}{{ end }}\n'
    if render(old.stdout, reading, ACCESS_REQUEST_SETS)[0] == 0:
        sys.exit("::error::self-test: a template requiring a key absent from the old values rendered with accessRequest on; the gate is broken")
    errors = []
    for tag in tags:
        old = subprocess.run(["git", "show", f"{tag}:{CHART}/values.yaml"], capture_output=True, text=True)
        if old.returncode != 0:
            errors.append(f"cannot read values.yaml at tag {tag}: {old.stderr.strip()[:200]}")
            continue
        rc, err, _ = render(old.stdout)
        if rc != 0:
            errors.append(f"the chart does not render under {tag}'s values.yaml: {err.strip()[-300:]}")
        for arm, sets in ARMS.items():
            rc, err, out = render(old.stdout, None, sets)
            if rc != 0:
                errors.append(f"the chart does not render with {arm} under {tag}'s values.yaml: {err.strip()[-300:]}")
            else:
                # A key an old values.yaml lacks must not reach the controller as an empty value: the SMTP env is all non-empty.
                empty = re.findall(r"name: (IDENTITY_LIFECYCLE_AR_SMTP_\w+)\n\s+value:[ ]*(?:\"\")?[ ]*\n", out)
                if empty:
                    errors.append(f"with {arm} under {tag}'s values.yaml these render an empty value: {', '.join(empty)}")
    for e in errors:
        print(f"::error::{e}")
    if errors:
        sys.exit(1)
    print(f"Checked: the chart renders under the values.yaml of {len(tags)} releases ({tags[0]} to {tags[-1]}), with accessRequest off and on.")


main()
