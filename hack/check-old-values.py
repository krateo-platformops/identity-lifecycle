#!/usr/bin/env python3
"""CI gate: the chart renders with the values.yaml of its previous releases.

WHY. An upgrade that carries the old release's values (helm upgrade --reuse-values, or a values file kept from the
release it was written for) does not get the new chart's defaults. A template that refuses, or reads, a key that
an earlier release shipped as a default breaks the upgrade of a deployment that never used the feature (the
`accessRequest.hubspot` block, enabled false in every release, was refused at render once it was renamed).

WHAT. For EVERY plain-SemVer release tag from FIRST_TAG on (read from git, so a release is covered the moment it is
tagged), render the current chart with its values.yaml REPLACED by that tag's, plus the settings the chart requires
(hack/ci-values.yaml), and require success. A tag below FIRST_TAG is not covered: 0.12.0's bare accessRequest.group
is refused on purpose.
SELF-TESTS (the gate must be able to fail): a template that refuses a key an earlier release ships as a default
must fail the render; a missing tag must be an error, not an empty pass.
"""
import shutil, subprocess, sys, tempfile
from pathlib import Path

CHART = "helm/identity-lifecycle"
FIRST_TAG = "0.13.0"
REQUIRED = ["-f", "hack/ci-values.yaml"]


def key(t):
    return tuple(int(p) for p in t.split("."))


def release_tags(first):
    out = subprocess.run(["git", "tag", "-l"], capture_output=True, text=True, check=True).stdout.split()
    semver = [t for t in out if t.count(".") == 2 and all(p.isdigit() for p in t.split("."))]
    tags = sorted((t for t in semver if key(t) >= key(first)), key=key)
    if not tags or tags[0] != first:
        sys.exit(f"::error::release tags not found (need {first} and later; is the checkout shallow? fetch-depth: 0)")
    return tags


def render(values_text, extra_template=None):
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
        p = subprocess.run(["helm", "template", "r", str(dst), "-n", "krateo-system", *REQUIRED], capture_output=True, text=True)
        return p.returncode, p.stderr
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    tags = release_tags(FIRST_TAG)
    rc, err = render(None)
    if rc != 0:
        sys.exit(f"::error::{CHART} does not render with its own defaults: {err.strip()[:300]}")
    # Self-test: refusing a key that a release ships as a default (accessRequest.hubspot, present since before 0.13.0)
    # must fail the render under that release's values.
    refusing = '{{ if hasKey .Values.accessRequest "hubspot" }}{{ fail "selftest: a shipped default key is refused" }}{{ end }}\n'
    old = subprocess.run(["git", "show", f"{tags[0]}:{CHART}/values.yaml"], capture_output=True, text=True)
    if old.returncode != 0 or render(old.stdout, refusing)[0] == 0:
        sys.exit("::error::self-test: a template refusing a key shipped as a default rendered; the gate is broken")
    errors = []
    for tag in tags:
        old = subprocess.run(["git", "show", f"{tag}:{CHART}/values.yaml"], capture_output=True, text=True)
        if old.returncode != 0:
            errors.append(f"cannot read values.yaml at tag {tag}: {old.stderr.strip()[:200]}")
            continue
        rc, err = render(old.stdout)
        if rc != 0:
            errors.append(f"the chart does not render under {tag}'s values.yaml: {err.strip()[:300]}")
    for e in errors:
        print(f"::error::{e}")
    if errors:
        sys.exit(1)
    print(f"Checked: the chart renders under the values.yaml of {len(tags)} releases ({tags[0]} to {tags[-1]}).")


main()
