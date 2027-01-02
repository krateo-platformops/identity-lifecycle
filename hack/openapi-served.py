#!/usr/bin/env python3
"""Compares a running service with the OpenAPI document it serves and with the file in the tree.

usage: openapi-served.py BASE-URL DOCUMENT-PATH FILE

DOCUMENT-PATH may be under another prefix than the file is written with (groups.prefix): the file's paths are
then read under it. Prints one PASS or FAIL line per row and, as its last act, "DONE <n> rows" (openapi-rows.sh). OPENAPI_HOST is sent as the Host header, for a call
through a gateway. OPENAPI_OFF names paths of the file, by their end and separated by commas, that
this installation has switched off: the served document must not have them. OPENAPI_TOKEN is a token that may read the document, when it needs a
sign-in; OPENAPI_OTHER_TOKEN one of a person who may not. No request carries a body, so nothing is changed.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request

METHODS = ("get", "post", "put", "patch", "delete")
NOT_ROUTED_METHOD = "PUT"  # no operation of either document


def call(method, url, token=None):
    request = urllib.request.Request(url, method=method)
    if os.environ.get("OPENAPI_HOST"):
        request.add_header("Host", os.environ["OPENAPI_HOST"])
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, timeout=20) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


ROWS = []


def row(ok, label, got=""):
    ROWS.append(ok)
    print("PASS openapi " + label if ok else "FAIL openapi %s (%s)" % (label, got), flush=True)


def methods(item):
    return {m.upper() for m in item if m in METHODS}


def main():
    base, at, file = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
    token, other = os.environ.get("OPENAPI_TOKEN"), os.environ.get("OPENAPI_OTHER_TOKEN")
    status, headers, body = call("GET", base + at, token)
    ok = status == 200 and headers.get("content-type", "").startswith("application/json")
    row(ok, "%s is served" % at, "%s %s" % (status, headers.get("content-type")))
    if not ok:
        return
    served = json.loads(body)
    with open(file, encoding="utf-8") as f:
        written = json.load(f)
    version = served["info"].pop("version")
    placeholder = written["info"].pop("version")
    row(version not in ("", placeholder), "%s carries the program's version (%s)" % (at, version), version)
    name = "/openapi.json"
    own = [p for p in written["paths"] if p.endswith(name)]
    if len(own) == 1:
        was, now = own[0][: -len(name)], at[: -len(name)]
        written["paths"] = {(now + p[len(was):] if p.startswith(was) else p): i for p, i in written["paths"].items()}
    for end in filter(None, os.environ.get("OPENAPI_OFF", "").split(",")):
        off = [p for p in written["paths"] if p.endswith(end)]
        row(len(off) == 1, "%s: the file has the switched-off path %s" % (at, end), off)
        for p in off:
            del written["paths"][p]
    row(served == written, "%s is the file of this tree" % at, "they differ")
    paths = served["paths"]
    row(len(paths) > 0, "%s has paths" % at, "none")

    for path, item in paths.items():
        instance = re.sub(r"\{[^}]+\}", "no-such-one", path)
        # Without a sign-in and without a body: the route answers, with a status its operation documents.
        for method in sorted(methods(item)):
            got = call(method, base + instance)[0]
            documented = item[method.lower()]["responses"]
            row(str(got) in documented and got != 404, "%s %s is routed (%s)" % (method, path, got), "%s, documented %s" % (got, sorted(documented)))
        # A method that is not routed: the answer names those that are, which are the document's.
        want = set()
        for template, other_item in paths.items():
            if re.fullmatch(re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(template)), instance):
                want |= methods(other_item)
        got, answer, _ = call(NOT_ROUTED_METHOD, base + instance)
        allow = {m.strip() for m in answer.get("allow", "").split(",") if m.strip()} - {"HEAD"}
        row(got == 405 and allow == want, "%s takes only %s" % (path, ", ".join(sorted(want))), "%s, Allow %s" % (got, sorted(allow)))

    # The control: a path that is not there is told apart from the ones above.
    unknown = at.rsplit("/", 1)[0] + "/no/such/path/here"
    got = call("GET", base + unknown)[0]
    row(got == 404 and unknown not in paths, "an unknown path is 404", got)

    if token:
        # Without the right to read it, the document answers as the list beside it does.
        collection = at.rsplit("/", 1)[0]
        for who, t in (("without a sign-in", None), ("for a person without the right", other)):
            if who != "without a sign-in" and not t:
                continue
            a, b = call("GET", base + at, t), call("GET", base + collection, t)
            same = a[0] == b[0] and a[2] == b[2] and all(a[1].get(h) == b[1].get(h) for h in ("content-type", "cache-control", "www-authenticate"))
            row(same and a[0] in (401, 403), "%s answers %s as the list does (%s)" % (at, who, a[0]), "%s and %s" % (a[0], b[0]))


main()
print("DONE %d rows" % len(ROWS), flush=True)
