"""The in-cluster check of the leaver demo. Prints booleans and counts only.

MODE=before: baseline. Both users enabled, one session each, both RoleBindings present, no UserLifecycle
             event for either.
MODE=after:  the target is disabled, has 0 sessions, no RoleBinding and the audit Events of the steps taken (one
             each: IdentityProviderUserDisabled, BackChannelLogoutFired, GrantRevoked, plus IdentityDeprovisioned
             only when the UserLifecycle lists an identity resource, EXPECT_IDENTITY=1); the control is untouched
             (enabled, 1 session, RoleBinding present, no event).

Keycloak is read with the demo's own read-only client leaver-reader (client_credentials, its secret mounted
read-only; its service account holds realm-management view-users only), GET requests only. The Kubernetes side is read with this pod's ServiceAccount (events, UserLifecycles, the
RoleBindings of the test namespace). A read that fails prints "<read failed>" and fails the check: it is never
reported as 0 or false.
"""
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

MODE = os.environ["MODE"]
KC = os.environ["KC_URL"].rstrip("/")
REALM = os.environ["REALM"]
TARGET = os.environ["TARGET"]
CONTROL = os.environ["CONTROL"]
UL = os.environ["UL_NAME"]
TEST_NS = os.environ["TEST_NS"]
EVENTS_NS = os.environ.get("EVENTS_NS", "default")
# IdentityDeprovisioned is the event of an identity custom resource deleted (spec.identityResources); with
# RoleBindings only it is expected 0 times.
EXPECT_IDENTITY = os.environ.get("EXPECT_IDENTITY", "0") == "1"
print("expectation: identity resource listed = %s -> %d Events (%s)" % (
    "yes" if EXPECT_IDENTITY else "no", 4 if EXPECT_IDENTITY else 3,
    "with IdentityDeprovisioned" if EXPECT_IDENTITY else "demo shape: RoleBinding only"))
EVENTS = {
    "IdentityProviderUserDisabled": 1,
    "BackChannelLogoutFired": 1,
    "GrantRevoked": 1,
    "IdentityDeprovisioned": 1 if EXPECT_IDENTITY else 0,
}

K8S = "https://%s:%s" % (os.environ["KUBERNETES_SERVICE_HOST"], os.environ.get("KUBERNETES_SERVICE_PORT", "443"))
KCTX = ssl.create_default_context(cafile="/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
KTOKEN = open("/var/run/secrets/kubernetes.io/serviceaccount/token").read().strip()
results = []


def check(name, got, want):
    ok = got == want
    results.append(ok)
    print("%s  %s = %s%s" % ("PASS" if ok else "FAIL", name, got, "" if ok else " (want %s)" % (want,)))


def http_json(url, headers=None, data=None, ctx=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    return json.loads(urllib.request.urlopen(req, timeout=30, context=ctx).read())


def kube(path):
    return http_json(K8S + path, {"Authorization": "Bearer " + KTOKEN}, ctx=KCTX)


def kc_token():
    secret = open("/secrets/reader/secret").read()
    body = urllib.parse.urlencode(
        {"grant_type": "client_credentials", "client_id": os.environ["READER_CLIENT_ID"], "client_secret": secret}
    ).encode()
    return http_json("%s/realms/%s/protocol/openid-connect/token" % (KC, REALM), data=body)["access_token"]


try:
    TOK = kc_token()
except Exception as e:
    print("FAIL  keycloak read path: token request failed (%s)" % type(e).__name__)
    sys.exit(1)


def kc_get(path):
    return http_json("%s/admin/realms/%s/%s" % (KC, REALM, path), {"Authorization": "Bearer " + TOK})


def kc_state(user):
    """(enabled, sessions) of a user, or ("<read failed>", "<read failed>")."""
    try:
        users = kc_get("users?username=%s&exact=true" % urllib.parse.quote(user))
        if len(users) != 1:
            return "absent" if not users else "<read failed>", "<read failed>"
        sessions = kc_get("users/%s/sessions" % users[0]["id"])
        return users[0]["enabled"], len(sessions)
    except Exception as e:
        print("read of %s failed: %s" % (user, type(e).__name__))
        return "<read failed>", "<read failed>"


def rolebinding_present(name):
    try:
        items = kube("/apis/rbac.authorization.k8s.io/v1/namespaces/%s/rolebindings" % TEST_NS)["items"]
        return any(i["metadata"]["name"] == name for i in items)
    except Exception as e:
        print("read of rolebindings failed: %s" % type(e).__name__)
        return "<read failed>"


def event_reasons(ul_name):
    sel = urllib.parse.quote("involvedObject.kind=UserLifecycle,involvedObject.name=%s" % ul_name)
    try:
        return [e["reason"] for e in kube("/api/v1/namespaces/%s/events?fieldSelector=%s" % (EVENTS_NS, sel))["items"]]
    except Exception as e:
        print("read of events failed: %s" % type(e).__name__)
        return None


t_enabled, t_sessions = kc_state(TARGET)
c_enabled, c_sessions = kc_state(CONTROL)
t_rb = rolebinding_present(TARGET)
c_rb = rolebinding_present(CONTROL)
t_events = event_reasons(TARGET)
c_events = event_reasons(CONTROL)

print("== %s: target" % MODE)
if MODE == "before":
    check("target.enabled", t_enabled, True)
    check("target.sessions", t_sessions, 1)
    check("target.rolebinding_present", t_rb, True)
    check("target.events", None if t_events is None else len(t_events), 0)
else:
    check("target.enabled", t_enabled, False)
    check("target.sessions", t_sessions, 0)
    check("target.rolebinding_present", t_rb, False)
    for r, want in EVENTS.items():
        check("target.event.%s" % r, None if t_events is None else t_events.count(r), want)
    try:
        st = kube("/apis/identity.krateo.io/v1alpha1/userlifecycles/%s" % UL).get("status", {})
        check("userlifecycle.phase", st.get("phase"), "Deprovisioned")
        check("userlifecycle.sessionsRevocation", st.get("sessionsRevocation"), "Revoked")
    except Exception as e:
        print("read of the UserLifecycle failed: %s" % type(e).__name__)
        check("userlifecycle.read", "<read failed>", "ok")
print("== %s: control" % MODE)
check("control.enabled", c_enabled, True)
check("control.sessions", c_sessions, 1)
check("control.rolebinding_present", c_rb, True)
check("control.events", None if c_events is None else len(c_events), 0)

print("RESULT %d/%d checks passed (%s)" % (sum(results), len(results), MODE))
sys.exit(0 if all(results) else 1)
