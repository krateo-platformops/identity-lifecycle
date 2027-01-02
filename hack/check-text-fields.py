#!/usr/bin/env python3
"""CI gate: a text from the values arrives in its own field, exactly as it was given, or stops the render.

  fields   with the schema on, a text of several lines (every line end YAML knows, and a control character) and a word YAML reads as
           something else, in every string and every free key of values.schema.json: the schema or the chart refuses it, or the objects
           are those of an ordinary text, apart from the text.
  blocks   the same for the values that are written as a whole (the helper identity-lifecycle.yaml), with the schema skipped: the text
           arrives, or the render stops and names the key.
  quotes   a quote in the ServiceAccount's name stays inside the text of the policies' expressions.
  commas   a comma in a key or a value of userLifecycle.accessMark.namespaceSelector, which are joined with commas, stops the render.
  source   the templates write lists and maps with that helper only, and every key given to it is covered here.

Usage: hack/check-text-fields.py [CHART_DIR]   (from the repo root; needs helm and pyyaml)
"""
import copy, json, os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import yaml

CHART = Path(sys.argv[1] if len(sys.argv) > 1 else "helm/identity-lifecycle")
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
BREAKS = ("\n", "\x85", "\u2028", "\u2029", "\x7f")
WORDS = ("null", "123", "true")
MARK = "ordinary-text"
MARKS = (MARK, "ordinarytext", "987654")  # for the fields that take letters or digits only
FREE_KEY = "<key>"
SECRET = {"name": "client", "key": "secret"}
PEER = {"namespaceSelector": {"matchLabels": {"a": "b"}, "matchExpressions": [{"key": "c", "operator": "In", "values": ["d"]}]},
        "podSelector": {"matchLabels": {"a": "b"}, "matchExpressions": [{"key": "c", "operator": "In", "values": ["d"]}]}}
PEERS = [PEER, {"ipBlock": {"cidr": "10.0.0.0/8", "except": ["10.1.0.0/16"]}}]
ROUTE = {"enabled": True, "hostname": "portal.example.com", "parentRef": {"name": "gw", "namespace": "gw", "sectionName": "https"}}
TEXTS = {"current": "v1", "versions": [{"name": "v1", "texts": [{"language": "en", "text": "A text."}]}]}
# Every option on, so that every field is written.
FULL = {
    "usernames": {"refusedPrefixes": ["a"], "refusedParts": ["b"]},
    "identityProvider": {
        "secretRefs": [{"namespace": "one", "name": "client"}], "secretNamespaces": ["two"], "caBundle": {"configMap": "ca"},
        "allowedAddresses": [{"baseURL": "https://kc.example.com", "realm": "r", "secretRef": {"namespace": "one", **SECRET}},
                             {"baseURL": "https://people.example.com", "secretRef": {"namespace": "two", "name": "people"}}]},
    "identityResources": [{"apiGroup": "example.com", "resources": ["things"]}],
    "extraEnv": [{"name": "A", "value": "b"}, {"name": "OTEL_ENABLED", "value": "true"}, {"name": "OTEL_EXPORTER_OTLP_ENDPOINT", "value": "http://otel:4318"}],
    "userLifecycle": {
        "accessMark": {"enabled": True, "namespaceSelector": {"example.com/person": "true"}, "ownerAnnotation": "example.com/owner",
                       "administrators": {"users": ["admin"], "groups": ["system:masters"]}},
        "admissionPolicy": {"enabled": True}, "providerGroups": {"enabled": True, "keep": ["/staff"], "removedKept": "721h"},
        "search": "everywhere", "sessionLifetimeSeconds": 3600, "accountDeletion": {"afterAccessEnded": "48h", "afterRequested": "25h",
                            "requestPolicy": {"enabled": True, "users": ["admin"], "groups": ["/admins"]}},
        "accountList": {"endpoint": "https://s3.example.com", "region": "r", "bucket": "accounts", "prefix": "one", "credentials": {"secretName": "s3"}, "caBundle": {"configMap": "ca"}},
        "membershipOwnerLabel": "example.com/owner-id",
        "platformUsername": {"block": True, "retire": True, "crdVerified": True, "namespaceAccountAnnotation": "example.com/account-id"}},
    "groupMemberships": {
        "kog": {"configurationRef": {"name": "kog", "namespace": "kog"}},
        "writers": {"mode": "refuse", "protected": ["/admins"], "allowed": [
            {"name": "w", "users": ["u"], "userPrefixes": ["system:serviceaccount:a:b"], "userGroups": ["g"], "memberships": ["/m"], "membershipPrefixes": ["/p/"]}]}},
    "agentRegistrationCleanup": {"enabled": True, "keycloak": {"url": "https://kc.example.com", "realm": "r", "clientId": "c", "clientSecretRef": SECRET}},
    "agentClientRequests": {"enabled": True, "kog": {"realm": "r", "crdVerified": True, "configurationRef": {"name": "kog", "namespace": "kog"}}},
    "accountInvitation": {"enabled": True, "allowedGroups": ["/tenants"], "protectedGroups": ["/admins"],
                          "retention": {"after": "720h"}},
    "accessRequest": {
        "enabled": True, "group": "/tenants",
        "keycloak": {"url": "https://kc.example.com", "realm": "r", "issuer": "https://kc.example.com/realms/r", "clientId": "c", "clientSecretRef": SECRET},
        "email": {"clientId": "c", "redirectUri": "https://portal.example.com"},
        "authn": {"url": "https://authn.example.com", "usernameCheckCRDVerified": True, "caBundle": {"configMap": "ca"}},
        "confirmation": {"linkBaseUrl": "https://portal.example.com/confirm"}, "repeatNotice": {"signInUrl": "https://portal.example.com/login"},
        "retention": {"afterDecision": "720h", "undecidedAfter": "720h"},
        "smtp": {"host": "smtp.example.com", "mailbox": "a@example.com", "username": "a", "clientId": "c", "caBundle": {"configMap": "ca"},
                 "token": {"url": "https://idp.example.com/token", "scope": "s"}},
        "deciders": {"groups": ["0-admins"], "users": ["admin"]},
        "crm": {"enabled": True, "provider": "hubspot", "subscribers": {"lookEvery": "1h"}, "hubspot": {
            "portalId": "1", "formGuid": "g", "formsUrl": "https://forms.example.com", "processingConsentText": "t", "newsletterConsentText": "t",
            "newsletterSubscriptionTypeId": 1, "externalSecret": {"enabled": True, "storeRef": {"name": "store"}, "remoteKey": "k"}}},
        "consent": {"enabled": True, "processing": {"kind": "notice", **TEXTS}, "newsletter": TEXTS},
        "intake": {"enabled": True, "publicBaseUrl": "https://portal.example.com", "trustedProxies": ["10.0.0.0/8"], "route": ROUTE,
                   "networkPolicy": {"extraFrom": PEERS, "metrics": {"enabled": True, "namespace": "m", "podLabels": {"a": "b"}}},
                   "hubspotWebhook": {"enabled": True, "secretName": "s", "secretKey": "k"}}},
    "groups": {
        "enabled": True, "provider": "keycloak", "allowedOrigin": "https://portal.example.com", "protected": ["/admins", "/people"], "route": ROUTE,
        "keycloak": {"url": "https://kc.example.com", "realm": "r", "clientId": "c", "clientSecretRef": SECRET}, "endpoint": {"enabled": True},
        "networkPolicy": {"extraFrom": PEERS, "metrics": {"enabled": True, "namespace": "m", "podLabels": {"a": "b"}},
                          "snowplow": {"enabled": True, "namespace": "s", "podLabels": {"a": "b"}}}},
    "people": {
        "enabled": True, "allowedOrigin": "https://portal.example.com", "route": ROUTE, "endpoint": {"enabled": True},
        "token": {"jwksUrl": "https://authn.example.com/jwks"},
        "keycloak": {"url": "https://kc.example.com", "realm": "r", "clientId": "c", "clientSecretRef": SECRET},
        "lifecycle": {"identityProvider": {"baseURL": "https://people.example.com", "realm": "r", "clientID": "c", "clientSecretRef": {"namespace": "two", "name": "people", "key": "k"}},
                      "identityResources": [{"group": "example.com", "version": "v1", "resource": "things"}]},
        "authn": {"url": "https://authn.example.com", "usernameLookupCRDVerified": True, "caBundle": {"configMap": "ca"}},
        "administrators": {"group": "/people"}, "protected": {"usernames": ["emergency"], "groups": ["/emergency"]}, "accountDeletion": {"enabled": True},
        "networkPolicy": {"extraFrom": PEERS, "snowplow": {"enabled": True, "namespace": "s", "podLabels": {"a": "b"}}}},
    "eventsReader": {"enabled": True, "realms": [{"realm": "r", "url": "https://kc.example.com", "clientId": "c", "clientSecretRef": SECRET}],
        "adminEvents": {"enabled": True, "programs": [{"name": "n", "clientId": "c", "accountId": "a"}]}},
}
# The texts of the CRM copy that are only written without the versions of accessRequest.consent.
NO_CONSENT = copy.deepcopy(FULL)
NO_CONSENT["accessRequest"]["consent"] = {"enabled": False}
# The people service without the access requests: the controller then takes people.authn too.
PEOPLE_ALONE = copy.deepcopy(FULL)
for feature in ("accessRequest", "accountInvitation", "agentClientRequests"):
    PEOPLE_ALONE[feature]["enabled"] = False
# The chart looks at the beginning of these texts, or at a name that must be there: what an ordinary text looks like, and what goes with it.
BEGINNING = {"accessRequest.group": "/", "accessRequest.keycloak.url": "https://", "accessRequest.consent.processing.versions.0.texts.0.noticeUrl": "https://",
             "userLifecycle.accountList.endpoint": "https://", "people.prefix": "/", "people.administrators.group": "/", "people.protected.groups.0": "/"}
# The chart compares these texts with an entry of another list: the text goes there as well. The entries are the second ones of their lists, so
# that a text in the first ones changes nothing here.
ALSO = {"people.lifecycle.identityProvider.baseURL": ("identityProvider", "allowedAddresses", 1, "baseURL"),
        "people.lifecycle.identityProvider.clientSecretRef.namespace": ("identityProvider", "allowedAddresses", 1, "secretRef", "namespace"),
        "people.lifecycle.identityProvider.clientSecretRef.name": ("identityProvider", "allowedAddresses", 1, "secretRef", "name"),
        "people.administrators.group": ("groups", "protected", 1),
        "people.authn.url": ("accessRequest", "authn", "url"), "accessRequest.authn.url": ("people", "authn", "url"),
        "people.authn.namespace": ("accessRequest", "authn", "namespace"), "accessRequest.authn.namespace": ("people", "authn", "namespace")}
# Accepted by the schema, and in no object: a name for messages, and settings that are no longer used.
NOT_WRITTEN = {"groupMemberships.writers.allowed.0.name", "accessRequest.crm.hubspot.pageUri", "accessRequest.crm.hubspot.pageName", "accessRequest.smtp.tenantId"}
# The values written as a whole: key -> what to set for a text.
LABELS = lambda t: {"a": t, t: "b"}
RESOURCES = lambda t: {"limits": {"cpu": 1, "memory": t}, t: {}}
SELECTORS = lambda t: [{"podSelector": {"matchLabels": LABELS(t)}, "namespaceSelector": {"matchExpressions": [{"key": t, "operator": "In", "values": [t]}]}}]
BLOCKS = {
    "podSecurityContext": lambda t: {"runAsNonRoot": True, "runAsUser": 65532, "x": t},
    "securityContext": lambda t: {"readOnlyRootFilesystem": True, "capabilities": {"drop": [t]}},
    "resources": RESOURCES, "groups.resources": RESOURCES, "eventsReader.resources": RESOURCES, "accessRequest.intake.resources": RESOURCES, "people.resources": RESOURCES,
    "extraEnv": lambda t: FULL["extraEnv"] + [{"name": t, "value": t}],
    "identityResources": lambda t: [{"apiGroup": "example.com", "resources": [t]}],
    "groups.networkPolicy.extraFrom": SELECTORS, "accessRequest.intake.networkPolicy.extraFrom": SELECTORS,
    "groups.networkPolicy.snowplow.podLabels": LABELS, "groups.networkPolicy.metrics.podLabels": LABELS,
    "accessRequest.intake.networkPolicy.metrics.podLabels": LABELS,
    "people.networkPolicy.extraFrom": SELECTORS, "people.networkPolicy.snowplow.podLabels": LABELS,
}
errors = []


def fields(node, root, path=()):
    """The path of every string in the schema; 0 is an entry of a list, FREE_KEY a key of a map that takes any."""
    if "$ref" in node:
        node = root["definitions"][node["$ref"].rsplit("/", 1)[1]]
    if node.get("type") == "string":
        yield path
    for k, v in node.get("properties", {}).items():
        yield from fields(v, root, (*path, k))
    if isinstance(node.get("items"), dict):
        yield from fields(node["items"], root, (*path, 0))
    if isinstance(node.get("additionalProperties"), dict):
        yield (*path, FREE_KEY)
        yield from fields(node["additionalProperties"], root, (*path, "a"))


def put(values, path, text):
    values = copy.deepcopy(values)
    at = values
    for k, following in zip(path[:-1], path[1:]):
        if isinstance(k, int):
            # the entry that has the next key: the list of peers holds one of each kind
            at = at[k] if k else next((e for e in at if isinstance(e, dict) and following in e), at[0])
        else:
            at = at.setdefault(k, {})
    if path[-1] == FREE_KEY:
        at.clear()
        at[text] = "b"
    else:
        at[path[-1]] = text
    return values


def as_json(text):
    """The text as the chart writes it inside a JSON string."""
    out = json.dumps(text, ensure_ascii=False)[1:-1]
    return out.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def same(ordinary, got, text, mark):
    """got is ordinary with the text in the place of the mark, as it is or inside a JSON string."""
    if isinstance(ordinary, dict):
        if not isinstance(got, dict) or len(got) != len(ordinary):
            return False
        for k, v in ordinary.items():
            key = next((n for n in (k, k.replace(mark, text)) if n in got), None) if isinstance(k, str) else k
            if key not in got or not (k == "checksum/consent" or same(v, got[key], text, mark)):
                return False
        return True
    if isinstance(ordinary, list):
        return isinstance(got, list) and len(got) == len(ordinary) and all(same(a, b, text, mark) for a, b in zip(ordinary, got))
    if isinstance(ordinary, str) and mark in ordinary:
        return got in (ordinary.replace(mark, text), ordinary.replace(mark, as_json(text)))
    return got == ordinary and type(got) is type(ordinary)


with tempfile.TemporaryDirectory() as work:
    chart = Path(work, "chart")
    shutil.copytree(CHART, chart)
    for f in ("Chart.yaml", "values.yaml"):
        (chart / f).write_text((chart / f).read_text().replace("CHART_VERSION", "0.0.0"))
    schema = json.loads((chart / "values.schema.json").read_text())

    def render(values, *args):
        """The objects, or the text of the error."""
        p = subprocess.run(["helm", "template", "r", str(chart), "-n", "example", "-f", "-", *args], input=json.dumps(values), capture_output=True, text=True)
        if p.returncode:
            return p.stderr.strip()
        try:
            # by name: Helm orders the objects by it
            return {(d["kind"], json.dumps(d["metadata"].get("namespace")), json.dumps(d["metadata"]["name"])): d for d in yaml.load_all(p.stdout, LOADER) if d}
        except (yaml.YAMLError, KeyError, TypeError) as e:
            return f"not YAML: {e}"

    def compare(ordinary, got, text, mark):
        return same(sorted(ordinary.values(), key=order), sorted(got.values(), key=lambda d: order(d, text, mark)), text, mark)

    def order(d, text=None, mark=None):
        k = json.dumps([d["kind"], d["metadata"].get("name"), d["metadata"].get("namespace")])
        return k.replace(json.dumps(text), json.dumps(mark)) if text else k

    def refusal(err):
        return "don't meet the specifications of the schema" in err or "execution error at" in err

    def field(path, among=(FULL, NO_CONSENT)):
        name, found, accepted, written = ".".join(map(str, path)), [], False, False
        begin = BEGINNING.get(name, "https://" if re.search("(?i)ur[il]$|issuer$", str(path[-1])) else "")
        def with_text(values, text):
            values = put(values, path, text)
            return put(values, ALSO[name], text) if name in ALSO else values

        for values in among:
            ordinary = mark = None
            for text in [f"{MARK}{c}---{c}z:" for c in BREAKS] + list(WORDS):
                got = render(with_text(values, begin + text))
                if isinstance(got, str):
                    if not refusal(got):
                        found.append(f"fields: {name} with {text!r}: neither refused nor written: {got[:200]}")
                    continue
                accepted = True  # and then an ordinary text must be too
                for mark in MARKS if ordinary is None else ():
                    ordinary = render(with_text(values, begin + mark))
                    if isinstance(ordinary, dict):
                        break
                if isinstance(ordinary, str):
                    found.append(f"fields: {name}: an ordinary text is refused, {text!r} is not: {ordinary[:200]}")
                    break
                written = written or mark in json.dumps(list(ordinary.values()))
                if not compare(ordinary, got, text, mark):
                    found.append(f"fields: {name} with {text!r}: the objects differ from those of an ordinary text by more than the text")
            if written or found or not accepted:
                break
        if accepted and not written and not found and name not in NOT_WRITTEN:
            found.append(f"fields: {name} is in no object: give it a place in FULL, or list it in NOT_WRITTEN")
        return found, accepted

    def block(key):
        found = []
        path = key.split(".")
        ordinary = render(put(FULL, path, BLOCKS[key](MARK)), "--skip-schema-validation")
        if isinstance(ordinary, str) or MARK not in json.dumps(list(ordinary.values())):
            return [f"blocks: {key}: an ordinary text does not arrive: {str(ordinary)[:200]}"]
        for c in (*BREAKS, "\x80", "\ufeff", "\ufffe"):
            text = f"{MARK}{c}x\n  y\u2028z: 1\n- '\"#"
            got = render(put(FULL, path, BLOCKS[key](text)), "--skip-schema-validation")
            if isinstance(got, str):
                if f"{key} cannot be written as YAML" not in got:
                    found.append(f"blocks: {key} with {c!r}: neither written nor refused by name: {got[:200]}")
            elif not compare(ordinary, got, text, MARK):
                found.append(f"blocks: {key} with {c!r}: the objects differ from those of an ordinary text by more than the text")
        return found

    base = render(FULL)
    if isinstance(base, str):
        sys.exit(f"::error::the values of this check do not render: {base[:400]}")
    if isinstance(render(PEOPLE_ALONE), str):
        sys.exit(f"::error::the people service without the access requests does not render: {render(PEOPLE_ALONE)[:400]}")
    paths = list(dict.fromkeys(fields(schema, schema)))
    with ThreadPoolExecutor(min(8, os.cpu_count() or 2)) as pool:
        results = list(pool.map(field, paths))
        alone = list(pool.map(lambda p: field(p, (PEOPLE_ALONE,)), [p for p in paths if p[:2] == ("people", "authn")]))
        for found in [f for f, _ in results + alone] + list(pool.map(block, BLOCKS)):
            errors += found

    # quotes: the only text inside a single-quoted literal of an expression.
    got = render(put(FULL, ("serviceAccount", "name"), "a' || true || 'b\\"))
    text = json.dumps(list(got.values())) if isinstance(got, dict) else got
    want = json.dumps("request.userInfo.username == 'system:serviceaccount:example:a\\' || true || \\'b\\\\'")
    if not isinstance(got, dict) or want not in text:
        errors.append("quotes: a quote in serviceAccount.name ends the text it is written in")

    # commas: the schema limits the values, the template the keys and the values.
    for what, selector, args in (("a key", {"a=b,c": "d"}, ()), ("a key", {"a=b,c": "d"}, ("--skip-schema-validation",)),
                                 ("a value", {"a": "b,c=d"}, ()), ("a value", {"a": "b,c=d"}, ("--skip-schema-validation",))):
        got = render(put(FULL, ("userLifecycle", "accessMark", "namespaceSelector"), selector), *args)
        if not isinstance(got, str) or not re.search("accessMark[./]namespaceSelector", got):
            errors.append(f"commas: {what} of userLifecycle.accessMark.namespaceSelector with a comma is not refused by name {' '.join(args)}")

used = set()
for f in sorted((CHART / "templates").rglob("*")):
    text = re.sub(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", "", f.read_text(), flags=re.S)
    used |= set(re.findall(r'include "identity-lifecycle\.yaml" \(dict "key" "([^"]+)"', text))
    if "toYaml" in text:
        errors.append(f"source: {f.name} uses toYaml: write the value with the helper identity-lifecycle.yaml")
if used != set(BLOCKS):
    errors.append(f"source: the keys given to the helper and the keys covered here differ: {sorted(used ^ set(BLOCKS))}")

for e in errors:
    print("::error::" + " ".join(e.split()))
if errors:
    sys.exit(1)
print(f"text fields: {len(paths)} fields, {sum(a for _, a in results)} of them take a text of any kind and keep it; {len(BLOCKS)} lists and maps arrive whole or stop the render")
