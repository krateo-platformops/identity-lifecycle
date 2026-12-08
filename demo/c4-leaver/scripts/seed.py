"""Create the two disposable users' initial passwords and the reader client's secret as Secrets, inside the cluster.

Writes three Secrets through the Kubernetes API with this pod's ServiceAccount and prints only their names.
The values are generated here, never printed, and never leave the cluster. An existing Secret is left
untouched (HTTP 409), so a re-run never rotates a password Keycloak already holds.
"""
import base64
import json
import os
import secrets
import ssl
import sys
import urllib.error
import urllib.request

NS = open("/var/run/secrets/kubernetes.io/serviceaccount/namespace").read().strip()
TOKEN = open("/var/run/secrets/kubernetes.io/serviceaccount/token").read().strip()
CTX = ssl.create_default_context(cafile="/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
API = "https://%s:%s" % (os.environ["KUBERNETES_SERVICE_HOST"], os.environ.get("KUBERNETES_SERVICE_PORT", "443"))


def create_secret(name, key):
    # token_urlsafe never meets a realm password policy that wants a digit, upper, lower and special
    # character by chance: the suffix guarantees one of each.
    body = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "labels": {"app.kubernetes.io/part-of": "c4-leaver-demo"}},
        "type": "Opaque",
        "data": {key: base64.b64encode((secrets.token_urlsafe(24) + "Aa1!").encode()).decode()},
    }
    req = urllib.request.Request(
        "%s/api/v1/namespaces/%s/secrets" % (API, NS),
        data=json.dumps(body).encode(),
        method="POST",
        headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"},
    )
    try:
        urllib.request.urlopen(req, context=CTX).read()
        print("created  secret/%s (key: %s)" % (name, key))
    except urllib.error.HTTPError as e:
        if e.code == 409:
            print("kept     secret/%s (already exists, not rotated)" % name)
        else:
            print("FAILED   secret/%s: HTTP %d" % (name, e.code))
            sys.exit(1)


create_secret("c4-leaver-target-user", "password")
create_secret("c4-leaver-control-user", "password")
create_secret("c4-leaver-reader-client", "secret")
