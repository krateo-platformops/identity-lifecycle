#!/usr/bin/env python3
"""Two changes of one group at once, each at another copy of the groups service, many rounds. Used by e2e-groups.sh.

Two kinds of rounds. add+delete: one adds a person, the other deletes the group for the number of people it had before. One
after the other means: the deletion was first (the group is gone and the person was not added), or the addition was first
(the deletion is refused, the person is in the group). add+add: two people; both are in the group.

How much later the second call starts is taken from measured durations, not from a fixed number: first an addition and a deletion
are made alone, a few times, and then one call starts anywhere from "the other is just over" to "the other just starts", in both
directions, in even steps over the rounds. Any moment of one call can so meet any moment of the other. The steps come from
SEED alone, so two versions of the service get the same ones, each on its own durations.

The environment: COPIES (two addresses of the service with its prefix, separated by a space), TOKEN, ORIGIN, KC (the realm's
admin address), KC_TOKEN_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD, USERS (four usernames), ROUNDS (of each kind), SEED, and
CONNECT_TO when Keycloak's own host name does not lead to it from here: HOST:PORT:ADDRESS:PORT, as curl's --connect-to (http only).
Prints one JSON object: of each kind how many rounds, what they answered, the first and the last lag ("span") and every round's lag
with its answers ("each"), in milliseconds."""
import concurrent.futures, json, os, random, statistics, sys, threading, time, urllib.error, urllib.parse, urllib.request

E = os.environ
COPIES, ROUNDS = E["COPIES"].split(), int(E["ROUNDS"])
rnd = random.Random(int(E.get("SEED", "1")))


via = E.get("CONNECT_TO", "").rsplit(":", 2)
if via != [""] and (len(via) != 3 or not all(E[k].startswith("http://%s/" % via[0]) for k in ("KC", "KC_TOKEN_URL"))):
    sys.exit("CONNECT_TO %s does not fit %s" % (E["CONNECT_TO"], E["KC"]))


def http(method, url, headers, data=None):
    if len(via) == 3 and url.startswith("http://%s/" % via[0]):  # the request still names Keycloak's own host
        url, headers = "http://%s:%s" % (via[1], via[2]) + url[len("http://" + via[0]):], {**headers, "Host": via[0]}
    req = urllib.request.Request(url, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=100) as r:
            return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers


admin = {"at": 0.0, "token": ""}


def kc(method, path, body=None):
    if time.time() - admin["at"] > 30:  # a token of admin-cli lives 60 s
        form = {"grant_type": "password", "client_id": "admin-cli", "username": E["KC_ADMIN_USER"], "password": E["KC_ADMIN_PASSWORD"]}
        s, t, _ = http("POST", E["KC_TOKEN_URL"], {}, urllib.parse.urlencode(form).encode())
        if s != 200:
            sys.exit("no administrator token: %d" % s)
        admin.update(at=time.time(), token=json.loads(t)["access_token"])
    data = json.dumps(body).encode() if body is not None else None
    return http(method, E["KC"] + path, {"Authorization": "Bearer " + admin["token"], "Content-Type": "application/json"}, data)


def change(copy, method, path, body=None):
    h = {"Authorization": "Bearer " + E["TOKEN"], "Origin": E["ORIGIN"], "Content-Type": "application/json"}
    s, t, _ = http(method, COPIES[copy] + path, h, json.dumps(body).encode() if body is not None else None)
    try:
        return s, json.loads(t).get("message", "")[:60] if t else ""
    except ValueError:
        return s, t[:60]


def both(a, b, lag):
    """a and b at once, b later by lag seconds (or a, when it is negative)."""
    gate = threading.Barrier(2)

    def one(call, wait):
        gate.wait(30)
        time.sleep(wait)
        return change(*call)
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        x, y = ex.submit(one, a, max(0, -lag)), ex.submit(one, b, max(0, lag))
        return x.result(), y.result()


def serial(add, delete, there, member):
    if delete == 204:
        return add != 200 and not there
    return delete == 409 and add == 200 and there and member


def group(name):
    s, _, h = kc("POST", "/groups", {"name": name})
    if s != 201:
        sys.exit("the group was not made: %d" % s)
    return h["Location"].rsplit("/", 1)[1]


def people(gid):
    """None when the group is gone."""
    if kc("GET", "/groups/" + gid)[0] == 404:
        return None
    return sorted(u["username"] for u in json.loads(kc("GET", "/groups/%s/members" % gid)[1]))


names = E["USERS"].split()
ids = {n: json.loads(kc("GET", "/users?exact=true&username=" + n)[1])[0]["id"] for n in names}


def alone(i):
    """How long an addition and a deletion take with nothing beside them, in seconds."""
    g, took = group("order-%s-alone-%d" % (E.get("SEED", "1"), i)), []
    for n in names[:2]:
        kc("PUT", "/users/%s/groups/%s" % (ids[n], g))
    for call, wanted in (((i % 2, "POST", "/%s/people" % g, {"username": names[2]}), 200), ((1 - i % 2, "DELETE", "/%s?people=3" % g), 204)):
        t = time.monotonic()
        s, m = change(*call)
        took.append(time.monotonic() - t)
        if s != wanted:
            sys.exit("%s alone: %d %s" % (call[1], s, m))
    return took


took = [alone(i) for i in range(6)][2:]  # the first one of each copy only warms up
ADD, DELETE = (statistics.median(t[k] for t in took) for k in (0, 1))
SPAN = {"add+delete": (-DELETE, ADD), "add+add": (-ADD, ADD)}  # the lag of the second call
out = {k: {"rounds": 0, "in order": 0, "answers": {}, "others": [], "span": [round(1000 * x) for x in SPAN[k]], "each": []} for k in SPAN}
steps = [(i + rnd.random()) / ROUNDS for i in range(ROUNDS)]
rnd.shuffle(steps)


def lag_of(kind, step):
    first, last = SPAN[kind]
    return first + step * (last - first)


def judge(kind, ok, answers, lag, detail):
    o = out[kind]
    o["each"].append([round(1000 * lag), answers])
    o["rounds"] += 1
    o["in order"] += ok
    o["answers"][answers] = o["answers"].get(answers, 0) + 1
    if not ok:
        o["others"].append("lag %d ms: %s" % (1000 * lag, detail))


for i in range(ROUNDS):
    copy, lag = i % 2, lag_of("add+delete", steps[i])
    g = group("order-%s-%d" % (E.get("SEED", "1"), i))
    for n in names[:2]:
        kc("PUT", "/users/%s/groups/%s" % (ids[n], g))
    (a, am), (d, dm) = both((copy, "POST", "/%s/people" % g, {"username": names[2]}), (1 - copy, "DELETE", "/%s?people=2" % g), lag)
    inside = people(g)
    ok = serial(a, d, inside is not None, names[2] in (inside or []))
    judge("add+delete", ok, "%d %d" % (a, d), lag, "add %d %s, delete %d %s, in the group %s" % (a, am, d, dm, inside))
    if inside is None:
        g = group("order-%s-%d-b" % (E.get("SEED", "1"), i))
    else:
        kc("DELETE", "/users/%s/groups/%s" % (ids[names[2]], g))
    lag = lag_of("add+add", steps[i])
    (a, am), (b, bm) = both((copy, "POST", "/%s/people" % g, {"username": names[2]}), (1 - copy, "POST", "/%s/people" % g, {"username": names[3]}), lag)
    inside = people(g) or []
    judge("add+add", (a, b) == (200, 200) and {names[2], names[3]} <= set(inside), "%d %d" % (a, b), lag, "add %d %s, add %d %s, in the group %s" % (a, am, b, bm, inside))
    kc("DELETE", "/groups/" + g)
print(json.dumps(out))
