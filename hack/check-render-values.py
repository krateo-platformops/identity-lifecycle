#!/usr/bin/env python3
"""CI gate for the chart's krateo.io/render-values annotation (core-provider >= 2.13.172): the Chart.yaml names a file, relative
to the chart root, that core-provider passes as user values (as `helm template -f`) when it renders the chart to record its images,
because the chart's defaults alone are refused (groupMemberships.kog.configurationRef is required).

Packages the chart as the release does and requires:
  - the annotation exists and is a relative path with no `..`, and the file is IN the package (.helmignore must not drop it);
  - rendering the unpacked package with only that file succeeds and yields EVERY workload the chart can ship (WORKLOADS: the
    controller, and the AccessRequest intake that only an enabled accessRequest.intake adds), each running the chart's image, and
    no workload that is not listed (a new image-bearing feature must be enabled in render-values.yaml and listed here);
  - control: the same package WITHOUT the file is refused with the configurationRef message (so the file is what makes the
    render pass, not an accident of the defaults), and the file's values differ from the defaults.
Usage: hack/check-render-values.py   (from the repo root; needs helm and pyyaml)
"""
import shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path
import yaml

CHART = Path("helm/identity-lifecycle")
NAME = "identity-lifecycle"
# Every workload (kind, name) the chart can ship, each with the image it must run (values.yaml image.repository:tag, or its
# own override). core-provider records the images of the render-values render, so a workload missing from it is never mapped.
WORKLOADS = {("Deployment", "identity-lifecycle-controller"), ("Deployment", "identity-lifecycle-intake")}
WORKLOAD_KINDS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet")
REFUSAL = "groupMemberships.kog.configurationRef.name is required"
errors = []
work = Path(tempfile.mkdtemp(prefix="render-values-"))


def helm(*args):
    p = subprocess.run(["helm", *args], capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def images(node):
    """Every container image of a rendered pod template."""
    found = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "image" and isinstance(v, str):
                found.append(v)
            found += images(v)
    elif isinstance(node, list):
        for v in node:
            found += images(v)
    return found


try:
    src = work / "src"
    shutil.copytree(CHART, src)
    for f in ("Chart.yaml", "values.yaml"):
        (src / f).write_text((src / f).read_text().replace("CHART_VERSION", "0.0.0-ci"))
    rel = (yaml.safe_load((src / "Chart.yaml").read_text()).get("annotations") or {}).get("krateo.io/render-values")
    if not rel:
        sys.exit("::error::Chart.yaml has no krateo.io/render-values annotation")
    if rel.startswith("/") or ".." in Path(rel).parts:
        sys.exit(f"::error::krateo.io/render-values {rel!r} must be a relative path inside the package")
    rc, _, err = helm("package", str(src), "--destination", str(work / "out"))
    if rc:
        sys.exit(f"::error::helm package failed: {err[:300]}")
    tgz = next((work / "out").glob("*.tgz"))
    with tarfile.open(tgz) as t:
        names = t.getnames()
        t.extractall(work / "unpacked", filter="data")
    if f"{NAME}/{rel}" not in names:
        errors.append(f"krateo.io/render-values {rel!r} is not in the package (.helmignore?)")
    else:
        pkg = work / "unpacked" / NAME
        values = yaml.safe_load((pkg / rel).read_text())
        defaults = yaml.safe_load((pkg / "values.yaml").read_text())
        if not isinstance(values, dict) or values == defaults or values.get("groupMemberships") == defaults.get("groupMemberships"):
            errors.append("the render-values file must be a map that differs from the defaults (it supplies groupMemberships.kog.configurationRef)")
        rc, out, err = helm("template", "r", str(pkg), "-f", str(pkg / rel))
        docs = [d for d in yaml.safe_load_all(out) if d] if rc == 0 else []
        if rc != 0 or not docs:
            errors.append(f"the packaged chart does not render with {rel}: rc={rc} {err.strip()[:300]}")
        else:
            seen = {(d["kind"], d["metadata"]["name"]): sorted(set(images(d))) for d in docs if d.get("kind") in WORKLOAD_KINDS}
            want_image = f"{defaults['image']['repository']}:{defaults['image']['tag']}"
            if set(seen) != WORKLOADS:
                errors.append(f"the render must ship exactly the workloads {sorted(WORKLOADS)}, got {sorted(seen)}")
            for key, imgs in seen.items():
                if imgs != [want_image]:
                    errors.append(f"{key[0]} {key[1]} must run exactly {want_image}, got {imgs}")
            if not errors:
                print(f"render-values: {rel} is packaged; {len(docs)} objects, workloads {sorted(n for _, n in seen)} run {want_image}")
        # control: without the file the defaults alone are refused, with the specific message
        rc, _, err = helm("template", "r", str(pkg))
        if rc == 0:
            errors.append("the chart renders WITHOUT the render-values file: the control did not run (defaults must stay refused)")
        elif REFUSAL not in err:
            errors.append(f"the defaults were refused, but not by the configurationRef guard: {err.strip()[:300]}")
        else:
            print("control: the defaults alone are refused:", next(l for l in err.splitlines() if REFUSAL in l)[:140])
finally:
    shutil.rmtree(work, ignore_errors=True)

if errors:
    for e in errors:
        print(f"::error::{e}")
    sys.exit(1)
print("krateo.io/render-values: OK")
