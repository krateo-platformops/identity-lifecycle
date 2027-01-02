#!/usr/bin/env python3
"""The identity provider events reader with the ADMIN events, end to end on a disposable kind cluster.

usage: KUBECONFIG=<disposable kind cluster> IL_IMAGE=<image already loaded into the cluster> hack/e2e-admin-events.py

Keycloak and the audit plane (OTLP/HTTP to an OpenTelemetry Collector that writes a file) are real; the reader is the image of this tree with
this tree's chart. Counts are DISTINCT event ids in Keycloak against the ids found in the received records. Each row is PASS or FAIL.

  1. OFF: with the switch off no record of an admin event is written, while the realm stores them.
  2. ON LATER: switched on after the reader, everything Keycloak still holds is caught up with Keycloak's own time, and no sign-in is written again.
  3. WHO: an administrator of the realm by name; one of the administration realm by name and realm; a listed program as a program; a program that is
     not listed is recorded all the same, and nobody but the listed one is called a program.
  4. WHAT ABOUT: person and group by id and name; the groups of an account made together with its groups; a person and a group that are gone.
  5. IMPORT of PEOPLE accounts with a group (default 5000), with a restart while records are still to be written: nothing missing, nothing twice, and at every look no event
     older than the stored position is without its record.
  6. TAKEN OVER: an administrator opens a session as another person; that record and the one of a sign-in to an application in the same session name
     the administrator, and the two have the same session hash.
  7. STORING OFF and on again; CLEARED events: the metrics and the log say so.
  8. PRIVACY: the realm stores the content of the changes; none of it is in a record or in the log, with a control that Keycloak does hold it.
  9. OFF AGAIN and on: the sign-ins go on meanwhile, the changes made meanwhile are caught up, nothing twice.
 10. REFUSALS: none in all the steps above; then the reader's client loses view-users, and the same look finds the refusal.
Secrets are made per run, live only in this process and in the cluster, and are never printed.
"""
import json, os, secrets, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

KUBECONFIG, IMAGE = os.environ["KUBECONFIG"], os.environ["IL_IMAGE"]
KC_IMAGE = os.environ.get("KC_IMAGE", "quay.io/keycloak/keycloak:26.8.3")
OTEL_IMAGE = os.environ.get("OTEL_IMAGE", "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0")
READER_IMAGE = os.environ.get("READER_IMAGE", "busybox:1.37")
PEOPLE = int(os.environ.get("PEOPLE", "5000"))
REALM, NS, PORT = "ev", "krateo-system", 18192
KC = f"http://localhost:{PORT}"
APP = "https://app.example.com/back"
ROOT = Path(__file__).resolve().parent.parent
W = Path(tempfile.mkdtemp(prefix="e2e-admin-"))
BOOT, CS, UPW = secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(12) + "Aa1!"
# Planted in what an administrator writes: it is in the content Keycloak stores, and must be in no record and no log.
PLANT = "PLANTED-" + secrets.token_hex(6)
P = "krateo.audit."
IDP = P + "identity_provider."
fails, tunnel = 0, None


def row(ok, text):
    global fails
    fails += not ok
    print(("PASS  " if ok else "FAIL  ") + text, flush=True)
    return ok


def step(text):
    print(f"\n== {time.strftime('%H:%M:%SZ', time.gmtime())} {text} ==", flush=True)


def sh(*args, data=None, check=True):
    p = subprocess.run(args, input=data, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(args[:5])}...: {p.stderr.strip()[-600:]}")
    return p.stdout


def kubectl(*args, **kw):
    return sh("kubectl", *args, **kw)


def until(seconds, fn, every=3):
    """The first truthy answer of fn, or its last one when the time is up."""
    end = time.time() + seconds
    while True:
        try:
            got = fn()
        except (OSError, RuntimeError, ValueError):
            got = None
        if got or time.time() > end:
            return got
        time.sleep(every)


def forward():
    global tunnel
    if tunnel and tunnel.poll() is None:
        return
    tunnel = subprocess.Popen(["kubectl", "-n", "idp", "port-forward", "svc/keycloak", f"{PORT}:8080"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


def http(method, path, token=None, body=None, form=None, timeout=900, cookie=None):
    headers, data = {}, None
    if cookie:
        headers["Cookie"] = cookie
    if token:
        headers["Authorization"] = "Bearer " + token
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
    elif body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    for turn in range(4):
        forward()
        try:
            r = urllib.request.build_opener(NoRedirect).open(urllib.request.Request(KC + path, data=data, method=method, headers=headers), timeout=timeout)
            return r.status, r.read().decode(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), e.headers
        except OSError:
            # Only the tunnel is opened again. A question may be asked twice, a change may not.
            if method != "GET" or turn == 3:
                raise
            time.sleep(3)


def grant(realm, **form):
    status, text, _ = http("POST", f"/realms/{realm}/protocol/openid-connect/token", form=form)
    if status != 200:
        raise RuntimeError(f"no token in {realm}: {status} {text[:200]}")
    return json.loads(text)["access_token"]


held = [0.0, ""]


def boot():
    """A token of the first administrator. Kept for half a minute: each new one is a sign-in that Keycloak stores."""
    if time.time() - held[0] > 30:
        held[:] = time.time(), grant("master", grant_type="password", client_id="admin-cli", username="admin", password=BOOT)
    return held[1]


def admin(realm, name="chief"):
    """A token of an administrator of that realm, new for every call."""
    return grant(realm, grant_type="password", client_id="admin-cli", username=name, password=UPW)


def program(client):
    return grant(REALM, grant_type="client_credentials", client_id=client, client_secret=CS)


def api(method, path, body=None, who=boot, want=(200, 201, 204)):
    status, text, headers = http(method, "/admin/realms" + path, token=who(), body=body)
    if status not in want:
        raise RuntimeError(f"{method} {path.split('?')[0]}: {status} {text[:300]}")
    made = headers.get("Location")
    return made.rsplit("/", 1)[1] if method == "POST" and made else (json.loads(text) if text else None)


def pages(path):
    out, first = [], 0
    while True:
        page = api("GET", f"{path}{'&' if '?' in path else '?'}first={first}&max=1000")
        out += page
        if len(page) < 1000:
            return out
        first += len(page)


def changes(realm=REALM):
    return pages(f"/{realm}/admin-events")


def signins(realm=REALM):
    return pages(f"/{realm}/events?type=LOGIN&type=LOGIN_ERROR&type=IMPERSONATE")


def raw():
    return kubectl("-n", "idp", "exec", "deploy/otel", "-c", "reader", "--", "cat", "/data/logs.json")


def value(v):
    k, x = next(iter(v.items()))
    return [value(y) for y in x.get("values", [])] if k == "arrayValue" else x


def records():
    out = []
    for line in raw().splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue  # the last line may be only half written
        for rl in o.get("resourceLogs", []):
            for sl in rl.get("scopeLogs", []):
                for r in sl.get("logRecords", []):
                    a = {x["key"]: value(x["value"]) for x in r.get("attributes", [])}
                    a["_ms"] = int(r.get("timeUnixNano", 0)) // 1_000_000
                    if a.get(P + "source_event.id"):
                        out.append(a)
    return out


def ids(rs, admins=None):
    return [a[P + "source_event.id"] for a in rs if admins is None or a["krateo.action"].startswith("idp.admin.") == admins]


def settled(realms, seconds):
    """Waits until every event that is stored now has its record. Returns what is missing, and how many ids are there twice. What is
    stored is read once: looking is itself a sign-in now and then."""
    want = {e["id"] for r in realms for e in changes(r)} | {e["id"] for r in realms for e in signins(r)}
    state = {"stored": len(want)}

    def look():
        got = ids(records())
        state.update(missing=want - set(got), twice=len(got) - len(set(got)))
        return bool(want) and not state["missing"]
    until(seconds, look, every=5)
    return state


def position():
    data = json.loads(kubectl("-n", NS, "get", "cm", "il-events-position", "-o", "json")).get("data") or {}
    return {k: json.loads(v) for k, v in data.items()}


def metric(name):
    pod = json.loads(kubectl("-n", NS, "get", "pods", "-o", "json"))["items"]
    pod = [p["metadata"]["name"] for p in pod if p["metadata"]["name"].startswith("identity-lifecycle-events-") and p["status"].get("phase") == "Running" and not p["metadata"].get("deletionTimestamp")]
    text = kubectl("get", "--raw", f"/api/v1/namespaces/{NS}/pods/{pod[0]}:9092/proxy/metrics")
    return {line.rsplit(" ", 1)[0][len(name):]: float(line.rsplit(" ", 1)[1]) for line in text.splitlines() if line.startswith(name + "{")}


past_logs = []


def log():
    return kubectl("-n", NS, "logs", "deploy/identity-lifecycle-events") + kubectl("-n", NS, "logs", "deploy/identity-lifecycle-events", "--previous", check=False)


def keep_log():
    """Keeps the log of the reader that is about to be replaced."""
    past_logs.append(kubectl("-n", NS, "logs", "deploy/identity-lifecycle-events", check=False))


def whole_log():
    """What every reader of this run has logged."""
    return "\n".join(past_logs) + log()


def refusals():
    """Every sign of a question the provider refused or failed: in the log of all readers, and in the metrics of the running one."""
    said = whole_log()
    given_up = sum(v for kind in ("", "admin_") for v in metric(f"identity_provider_{kind}events_lookups_given_up_total").values())
    return {**{t: said.count(t) for t in ("answered status 401", "answered status 403", "could not be looked up")}, "given up": int(given_up)}


KEYCLOAK = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: keycloak
spec:
  progressDeadlineSeconds: 900
  selector:
    matchLabels:
      app: keycloak
  template:
    metadata:
      labels:
        app: keycloak
    spec:
      containers:
        - name: keycloak
          image: %s
          args:
            - start-dev
          env:
            - name: KC_BOOTSTRAP_ADMIN_USERNAME
              value: admin
            - name: KC_BOOTSTRAP_ADMIN_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: kc-admin
                  key: password
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /realms/master
              port: 8080
            periodSeconds: 5
            failureThreshold: 120
---
apiVersion: v1
kind: Service
metadata:
  name: keycloak
spec:
  selector:
    app: keycloak
  ports:
    - port: 8080
      targetPort: 8080
""" % KC_IMAGE

COLLECTOR = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: otel-config
data:
  config.yaml: |
    receivers:
      otlp:
        protocols:
          http:
            endpoint: 0.0.0.0:4318
    exporters:
      file/logs:
        path: /data/logs.json
        flush_interval: 1s
        append: true
    service:
      pipelines:
        logs:
          receivers:
            - otlp
          exporters:
            - file/logs
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: otel
spec:
  selector:
    matchLabels:
      app: otel
  template:
    metadata:
      labels:
        app: otel
    spec:
      securityContext:
        fsGroup: 10001
      volumes:
        - name: data
          emptyDir: {}
        - name: config
          configMap:
            name: otel-config
      containers:
        - name: collector
          image: %s
          args:
            - --config=/etc/otel/config.yaml
          volumeMounts:
            - name: data
              mountPath: /data
            - name: config
              mountPath: /etc/otel
        - name: reader
          image: %s
          command:
            - sleep
            - "86400"
          volumeMounts:
            - name: data
              mountPath: /data
---
apiVersion: v1
kind: Service
metadata:
  name: otel
spec:
  selector:
    app: otel
  ports:
    - port: 4318
      targetPort: 4318
""" % (OTEL_IMAGE, READER_IMAGE)

VALUES = {
    "image": {"repository": IMAGE.rsplit(":", 1)[0], "tag": IMAGE.rsplit(":", 1)[1], "pullPolicy": "Never"},
    "groupMemberships": {"enabled": False},
    "extraEnv": [{"name": "OTEL_ENABLED", "value": "true"}, {"name": "OTEL_EXPORTER_OTLP_ENDPOINT", "value": "http://otel.idp.svc:4318"}],
    "eventsReader": {"enabled": True, "poll": "5s", "overlap": "5m", "behindAfter": "1m", "maxAgeDays": 3, "realms": [
        {"realm": r, "url": "http://keycloak.idp.svc:8080", "clientId": "identity-lifecycle-events", "clientSecretRef": {"name": "events-idp", "key": "clientSecret"}} for r in (REALM, "master")]},
}


def release(admin_events):
    v = json.loads(json.dumps(VALUES))
    if admin_events:
        v["eventsReader"]["adminEvents"] = admin_events
    (W / "values.json").write_text(json.dumps(v))
    keep_log()
    sh("helm", "upgrade", "--install", "il", str(W / "chart"), "-n", NS, "-f", str(W / "values.json"), "--wait", "--timeout", "5m")
    kubectl("-n", NS, "rollout", "status", "deploy/identity-lifecycle-events", "--timeout=180s")


def service_client(realm, name, owner, roles):
    """A confidential client with a service account that holds these roles of the realm's management client. Returns both ids."""
    cid = api("POST", f"/{realm}/clients", {"clientId": name, "publicClient": False, "serviceAccountsEnabled": True, "standardFlowEnabled": False, "directAccessGrantsEnabled": False, "secret": CS})
    account = api("GET", f"/{realm}/clients/{cid}/service-account-user")["id"]
    give(realm, account, owner, roles)
    scope = [s["id"] for s in api("GET", f"/{realm}/client-scopes") if s["name"] == "kc-admin-api"]
    if scope:
        api("PUT", f"/{realm}/clients/{cid}/default-client-scopes/{scope[0]}")
    return cid, account


def give(realm, account, owner, roles, method="POST"):
    oid = api("GET", f"/{realm}/clients?clientId={owner}")[0]["id"]
    api(method, f"/{realm}/users/{account}/role-mappings/clients/{oid}", [api("GET", f"/{realm}/clients/{oid}/roles/{r}") for r in roles])


def person(name, **more):
    return {"username": name, "enabled": True, "email": f"{name}@example.com", "emailVerified": True, "firstName": name, "lastName": PLANT, **more}


def login(name):
    return {"credentials": [{"type": "password", "value": UPW, "temporary": False}]} if name else {}


def sign_in_as(target, who):
    """An administrator opens a session as another person and goes to the application with it. Returns the id of the sign-in's event."""
    status, text, headers = http("POST", f"/admin/realms/{REALM}/users/{target}/impersonation", token=who(), body={})
    if status != 200:
        raise RuntimeError(f"impersonation: {status} {text[:200]}")
    cookies = "; ".join(x.split(";", 1)[0] for x in headers.get_all("Set-Cookie") or [] if "max-age=0" not in x.lower())
    query = urllib.parse.urlencode({"client_id": "app", "response_type": "code", "scope": "openid", "redirect_uri": APP})
    status, _, headers = http("GET", f"/realms/{REALM}/protocol/openid-connect/auth?{query}", cookie=cookies)
    if status != 302 or "code=" not in headers.get("Location", ""):
        raise RuntimeError(f"the session does not open the application: {status}")
    return until(30, lambda: [e["id"] for e in api("GET", f"/{REALM}/events?type=LOGIN&client=app&user={target}")])[0]


def one(rs, **want):
    """The one record that has these fields (the names without their prefix)."""
    full = {"action": "krateo.action", "path": IDP + "resource_path", "kind": IDP + "resource_type", "actor": "user.id", "id": P + "source_event.id"}
    hits = [a for a in rs if all(a.get(full[k]) == v for k, v in want.items())]
    return hits[0] if len(hits) == 1 else {"_hits": len(hits)}


def not_behind(stop):
    """Reads the position, then Keycloak, then the records: an event older than the position without a record means the position ran ahead."""
    worst, looks = 0, 0
    while not stop():
        pos = position().get(REALM + ".admin-events")
        if pos:
            old = {e["id"] for e in changes() if e["time"] < pos["t"]}
            worst, looks = max(worst, len(old - set(ids(records())))), looks + 1
        time.sleep(2)
    return worst, looks


def main():
    step(f"1. Keycloak ({KC_IMAGE}) and the audit plane")
    for ns in ("idp", NS):
        kubectl("create", "ns", ns)
    kubectl("-n", "idp", "create", "secret", "generic", "kc-admin", f"--from-literal=password={BOOT}")
    kubectl("-n", NS, "create", "secret", "generic", "events-idp", f"--from-literal=clientSecret={CS}")
    kubectl("-n", "idp", "apply", "-f", "-", data=KEYCLOAK)
    kubectl("-n", "idp", "apply", "-f", "-", data=COLLECTOR)
    kubectl("-n", "idp", "rollout", "status", "deploy/keycloak", "--timeout=900s")
    kubectl("-n", "idp", "rollout", "status", "deploy/otel", "--timeout=300s")
    row(bool(until(60, lambda: http("GET", "/realms/master")[0] == 200)), "Keycloak and the collector are up")

    step("2. The realm stores both kinds of events, WITH the content of the changes; the administration realm stores both too")
    store = {"eventsEnabled": True, "eventsExpiration": 864000, "enabledEventTypes": ["LOGIN", "LOGIN_ERROR", "IMPERSONATE"], "adminEventsEnabled": True, "adminEventsDetailsEnabled": True}
    api("POST", "", {"realm": REALM, "enabled": True, **store})
    reader = {}
    for r in (REALM, "master"):
        uid = api("POST", f"/{r}/users", person("chief", **login("chief")))
        if r == REALM:
            give(r, uid, "realm-management", ["realm-admin"])
        else:
            api("POST", f"/{r}/users/{uid}/role-mappings/realm", [api("GET", f"/{r}/roles/admin")])
        reader[r] = service_client(r, "identity-lifecycle-events", "realm-management" if r == REALM else "master-realm", ["view-events", "view-users"])
    listed = service_client(REALM, "configurator", "realm-management", ["manage-users", "view-users"])
    unlisted = service_client(REALM, "other-program", "realm-management", ["manage-users", "view-users"])
    api("POST", f"/{REALM}/clients", {"clientId": "app", "publicClient": True, "standardFlowEnabled": True, "redirectUris": [APP]})
    api("PUT", "/master", {"realm": "master", **store})
    chief = {r: api("GET", f"/{r}/users?username=chief&exact=true")[0]["id"] for r in (REALM, "master")}
    here, main_admin = (lambda: admin(REALM)), (lambda: admin("master"))
    team = api("POST", f"/{REALM}/groups", {"name": "team"}, who=here)
    brief = api("POST", f"/{REALM}/groups", {"name": "brief"}, who=here)

    step("3. The reader WITHOUT the admin events")
    shutil.copytree(ROOT / "helm/identity-lifecycle", W / "chart")
    shutil.copytree(ROOT / "helm/identity-lifecycle-crds", W / "crds")
    for f in [*W.glob("*/Chart.yaml"), *W.glob("*/values.yaml")]:
        f.write_text(f.read_text().replace("CHART_VERSION", "0.0.0-e2e").replace("APP_VERSION", "0.0.0-e2e"))
    sh("helm", "install", "il-crds", str(W / "crds"), "-n", NS, "--wait")
    release(None)
    ada = api("POST", f"/{REALM}/users", person("ada", groups=["/team"], **login("ada")), who=here)
    gone = api("POST", f"/{REALM}/users", person("gone", groups=["/team"]), who=here)
    api("PUT", f"/{REALM}/users/{ada}/groups/{brief}", who=main_admin)
    api("PUT", f"/{REALM}/users/{ada}/reset-password", {"type": "password", "value": UPW, "temporary": False}, who=here)
    api("DELETE", f"/{REALM}/users/{gone}", who=here)
    api("DELETE", f"/{REALM}/groups/{brief}", who=here)
    by_listed = api("POST", f"/{REALM}/users", person("bert"), who=lambda: program("configurator"))
    by_other = api("POST", f"/{REALM}/users", person("nina"), who=lambda: program("other-program"))
    grant(REALM, grant_type="password", client_id="admin-cli", username="ada", password=UPW)
    known = {e["id"] for r in (REALM, "master") for e in signins(r)}
    row(bool(until(90, lambda: known <= set(ids(records())))), "off: every sign-in of both realms is recorded")
    rs = records()
    row(bool(ids(rs, False)) and not ids(rs, True) and len(changes()) > 10, f"off: {len(ids(rs, False))} sign-ins recorded, none of the {len(changes())} stored changes")
    before = set(ids(rs))
    row(list(position()) != [] and not [k for k in position() if k.endswith(".admin-events")], "off: no position of admin events")

    step("4. Switched ON later")
    switch = {"enabled": True, "programs": [{"name": "configurator", "clientId": listed[0], "accountId": listed[1]}]}
    release(switch)
    st = settled((REALM, "master"), 240)
    row(not st["missing"] and not st["twice"], f"caught up: {st['stored']} stored events of both realms, {len(st['missing'])} missing, {st['twice']} twice (so no sign-in again)")
    rs = records()
    stored = {e["id"]: e for r in (REALM, "master") for e in changes(r)}
    late = [a for a in rs if a[P + "source_event.id"] in stored and a["_ms"] != stored[a[P + "source_event.id"]]["time"]]
    row(len(before) > 0 and not late, f"every change has Keycloak's own time ({len(late)} differ)")

    step("5. Who, and about what")
    a = one(rs, path=f"users/{ada}", action="idp.admin.create")
    row(a.get("user.id") == chief[REALM] and a.get("user.name") == "chief" and not a.get(IDP + "actor_realm"), "an administrator of the realm: id and name, no other realm")
    row(a.get(P + "affected_user.uid") == ada and a.get(P + "affected_user.name") == "ada" and a.get(IDP + "groups_at_reading") == ["/team"], f"an account made together with a group: the person, and the groups it has: {a.get(IDP + 'groups_at_reading')}")
    a = one(rs, path=f"users/{ada}/groups/{brief}", action="idp.admin.create")
    row(a.get("user.id") == chief["master"] and a.get("user.name") == "chief" and a.get(IDP + "actor_realm") == "master", "an administrator of the administration realm: id, name and realm")
    row(a.get(P + "affected_user.uid") == ada and a.get(IDP + "group_id") == brief and not a.get(P + "membership.group"), "a person put into a group that is gone: the group's id, no path")
    a = one(rs, path=f"users/{gone}", action="idp.admin.create")
    row(a.get(P + "affected_user.uid") == gone and not a.get(P + "affected_user.name") and a.get(IDP + "groups_at_reading") is None, "an account that is gone: its id, no name, and not a word that it had no groups")
    row("_hits" not in one(rs, path=f"users/{gone}", action="idp.admin.delete") and "_hits" not in one(rs, path=f"users/{ada}/reset-password", action="idp.admin.action"), "a deletion and a password set are there, once each")
    a, b = one(rs, path=f"users/{by_listed}", action="idp.admin.create"), one(rs, path=f"users/{by_other}", action="idp.admin.create")
    row(a.get(P + "actor_class") == "service" and a.get("user.id") == listed[1], "the listed program is recorded as a program")
    row(b.get("user.id") == unlisted[1] and b.get(P + "actor_class") != "service", f"a program that is not listed is recorded too, and not called one (class: {b.get(P + 'actor_class', 'not stated')})")
    services = {a["user.id"] for a in rs if a["krateo.action"].startswith("idp.admin.") and a.get(P + "actor_class") == "service"}
    row(services == {listed[1]}, "nobody else is called a program")
    seen = metric("identity_provider_admin_events_program_seen")
    row(list(seen.values()) == [1.0], f"the metric says that the listed program was seen: {seen}")

    step(f"6. An import of {PEOPLE} people with a group, and a restart while records are still to be written")
    import threading
    t0, done, result = time.time(), threading.Event(), {}
    n, restarted = 0, False
    watcher = threading.Thread(target=lambda: result.update(zip(("worst", "looks"), not_behind(done.is_set))))
    watcher.start()
    while n < PEOPLE:
        part = min(1000, PEOPLE - n)
        status, text, _ = http("POST", f"/admin/realms/{REALM}/partialImport", token=here(), body={"ifResourceExists": "FAIL", "users": [person(f"mass-{n + i}", groups=["/team"]) for i in range(part)]})
        if status != 200:
            row(False, f"the import: {status} {text[:300]}")
            break
        n += part
        if not restarted and n >= PEOPLE / 2:
            restarted = True
            left = len({e["id"] for e in changes()} - set(ids(records())))
            keep_log()
            kubectl("-n", NS, "rollout", "restart", "deploy/identity-lifecycle-events")
            row(left > 0, f"restarted after {n} people, when {left} changes had no record yet")
    print(f"INFO  {n} people imported in {time.time() - t0:.0f} s", flush=True)
    kubectl("-n", NS, "rollout", "status", "deploy/identity-lifecycle-events", "--timeout=180s")
    st = settled((REALM, "master"), 1500)
    done.set()
    watcher.join()
    print(f"INFO  caught up {time.time() - t0:.0f} s after the import began", flush=True)
    row(st["stored"] > PEOPLE and not st["missing"] and not st["twice"], f"{st['stored']} stored, {len(st['missing'])} missing, {st['twice']} twice")
    row(result.get("looks", 0) >= 3 and result.get("worst") == 0, f"at {result.get('looks')} looks the position was never ahead of the records (at most {result.get('worst')} events older than it without one)")
    mass = [a for a in records() if str(a.get(P + "affected_user.name", "")).startswith("mass-")]
    row(len(mass) == PEOPLE and all(a.get(IDP + "groups_at_reading") == ["/team"] and a.get(IDP + "resource_type") for a in mass), f"each of the {len(mass)} has its group; kind {sorted({str(a.get(IDP + 'resource_type')) for a in mass})}")
    print("INFO  refused or left out by the audit library: " + json.dumps({k: metric("identity_provider_admin_events_" + k) for k in ("refused_total", "omitted_keys_total")}), flush=True)

    step("7. A session taken over")
    later = sign_in_as(ada, main_admin)
    st = settled((REALM, "master"), 120)
    a = one(records(), action="idp.account.impersonated")
    row(a.get("user.id") == chief["master"] and a.get(P + "affected_user.uid") == ada and "master" in (a.get(IDP + "actor_realm"), a.get(IDP + "impersonator.realm")), f"the administrator is the actor, the person is what it is about: {'one record' if '_hits' not in a else str(a['_hits']) + ' records'}")
    username = api("GET", f"/{REALM}/users/{ada}")["username"]
    row(a.get(P + "affected_user.name") == username == "ada", f"that record has the person's username: {a.get(P + 'affected_user.name')}")
    b = one(records(), id=later)
    who = {k: b.get(IDP + "impersonator." + k) for k in ("id", "name", "realm")}
    row(b.get("krateo.action") == "idp.signin" and b.get("user.id") == ada and (who["id"], who["name"]) == (chief["master"], "chief"), f"the sign-in to an application in that session is the person's and names the administrator: {who}")
    row(bool(b.get(IDP + "session_sha256")) and b.get(IDP + "session_sha256") == a.get(IDP + "session_sha256"), "both records have the same session hash")

    step("8. Storing switched off and on again, and events cleared")
    row(all(v == 1 for v in metric("identity_provider_admin_events_storing").values()), "before: the metric says that both realms store")
    conf = api("GET", f"/{REALM}/events/config")
    api("PUT", f"/{REALM}/events/config", dict(conf, adminEventsEnabled=False))
    off = lambda: [k for k, v in metric("identity_provider_admin_events_storing").items() if v == 0]
    row(bool(until(60, off)) and len(off()) == 1 and "does not store these events" in log(), f"off: the metric and the log say so: {off()}")
    api("PUT", f"/{REALM}/events/config", dict(conf, adminEventsEnabled=True))
    row(bool(until(60, lambda: not off())) and "stores these events again" in log(), "on again: the metric and the log say so")
    api("POST", f"/{REALM}/groups", {"name": "later"}, who=here)
    st = settled((REALM, "master"), 120)
    row(not st["missing"] and not st["twice"], "what was changed after that is recorded")
    removed = lambda: sum(metric("identity_provider_admin_events_removals_total").values())
    had = removed()
    api("DELETE", f"/{REALM}/admin-events")
    row(had == 0 and bool(until(60, removed)) and sum(metric("identity_provider_admin_events_missing").values()) > 0 and "no longer stored" in log(), "cleared: the metrics and the log say so, and nothing said so before")
    api("POST", f"/{REALM}/groups", {"name": "after-clearing"}, who=here)
    st = settled((REALM, "master"), 120)
    row(not st["missing"] and not st["twice"], "what is changed after the clearing is recorded, nothing twice")

    step("9. Switched off and on again")
    release(None)
    quiet = api("POST", f"/{REALM}/groups", {"name": "while-off"}, who=here)
    grant(REALM, grant_type="password", client_id="admin-cli", username="ada", password=UPW)
    known = {e["id"] for e in signins()}
    row(bool(until(90, lambda: known <= set(ids(records())))) and one(records(), path=f"groups/{quiet}").get("_hits") == 0, "off: the sign-ins go on, the change is not recorded")
    release(switch)
    st = settled((REALM, "master"), 120)
    row(not st["missing"] and not st["twice"] and "_hits" not in one(records(), path=f"groups/{quiet}"), "on again: the change made meanwhile is recorded, nothing twice")

    step("10. Privacy, and the log")
    everything, said = raw(), log()
    content = http("GET", f"/admin/realms/master/admin-events?max=1000", token=boot())[1] + http("GET", f"/admin/realms/{REALM}/admin-events?max=1000", token=boot())[1]
    api("PUT", f"/{REALM}/users/{ada}", person("ada", attributes={}), who=here)
    content += http("GET", f"/admin/realms/{REALM}/admin-events?max=10", token=boot())[1]
    row(PLANT in content and "idp.admin.create" in everything and "identity provider events reader" in said, "control: Keycloak holds the planted content, and the records and the log could be read")
    time.sleep(15)
    everything, said = raw(), whole_log()
    for what, v in (("the planted content", PLANT), ("an address", "@example.com"), ("a password", UPW), ("the clients' secret", CS)):
        row(v not in everything and v not in said, f"{what} is in no record and not in the log")
    row("chief" not in said and "mass-" not in said, "no person's name in the log")

    step("11. Refusals: none so far, and the same look finds one")
    seen = refusals()
    # Not seen: the last lines of a reader that was replaced (its log is kept just before the restart) and what only its metrics said.
    row("identity provider events reader" in said and not any(seen.values()), f"the provider refused the reader nothing, in all that was kept: {seen}")
    give(REALM, reader[REALM][1], "realm-management", ["view-users"], method="DELETE")
    time.sleep(35)  # the reader's token is used for half a minute
    api("POST", f"/{REALM}/users", person("dora"), who=here)
    found = until(120, lambda: refusals()["answered status 403"])
    row(bool(found), f"control: without view-users the same look finds the refusal: {refusals()}")
    give(REALM, reader[REALM][1], "realm-management", ["view-users"])
    st = settled((REALM, "master"), 400)
    row(not st["missing"] and not st["twice"], "the right is back: what waited is recorded, nothing twice")


try:
    main()
except Exception as e:  # noqa: BLE001
    row(False, f"stopped: {type(e).__name__}: {e}")
finally:
    if fails:
        print("--- diagnostics\n" + kubectl("-n", NS, "get", "pods", "-o", "wide", check=False) + kubectl("-n", NS, "logs", "deploy/identity-lifecycle-events", "--tail=60", check=False), flush=True)
    if tunnel:
        tunnel.kill()
    shutil.rmtree(W, ignore_errors=True)
print("\nALL PASS" if not fails else f"\n{fails} FAILED")
sys.exit(1 if fails else 0)
