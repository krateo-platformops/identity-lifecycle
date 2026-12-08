"""Open one Keycloak session per user (password grant on the dedicated test client).

Prints "session opened for <user>" or the failing HTTP status and Keycloak's `error` code. Never prints a
password or a token: the response body is parsed for its `error` field only, and a success body is discarded.
"""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

KC = os.environ["KC_URL"].rstrip("/")
REALM = os.environ["REALM"]
CLIENT = os.environ["CLIENT_ID"]
fails = 0
for pair in os.environ["USERS"].split(","):
    user, path = pair.split("=", 1)
    password = open(path).read()
    data = urllib.parse.urlencode(
        {"grant_type": "password", "client_id": CLIENT, "username": user, "password": password}
    ).encode()
    req = urllib.request.Request("%s/realms/%s/protocol/openid-connect/token" % (KC, REALM), data=data, method="POST")
    try:
        urllib.request.urlopen(req, timeout=20).read()
        print("session opened for %s" % user)
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read()).get("error", "?")
        except Exception:
            err = "?"
        print("session NOT opened for %s: HTTP %d error=%s" % (user, e.code, err))
        fails += 1
    except Exception as e:
        print("session NOT opened for %s: %s" % (user, type(e).__name__))
        fails += 1
sys.exit(1 if fails else 0)
