"""A stand-in for authn's internal username check, for the AccessRequest e2e only.

It answers authn's contract (POST /usernames/check {"username"} -> 200 {available[, reason]}, or an
authn Status body with details.causes[0].reason), and checks what a misconfigured caller would get
wrong: a bearer that is not a ServiceAccount token for audience "authn", or not the controller's
ServiceAccount. It does not verify the token's signature (it is a test double, not authn).
Control, for the harness only: POST /e2e/mode {"code", "cause"} forces an error answer (code 0
restores verdicts); POST /e2e/taken {"name", "reason"}; GET /e2e/last (the last caller's audience,
subject and trace header presence: never the token).
"""
import base64, json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CALLER = os.environ.get("EXPECT_SUBJECT", "system:serviceaccount:krateo-system:identity-lifecycle-controller")
state = {"code": 0, "cause": "", "taken": {}, "last": {}}


def claims(tok):
    try:
        part = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:
        return {}


class H(BaseHTTPRequestHandler):
    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def status(self, code, cause):
        self.reply(code, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": code,
                          "reason": cause, "details": {"causes": [{"reason": cause}]}})

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        if self.path == "/e2e/last":
            return self.reply(200, state["last"])
        if self.path == "/healthz":
            return self.reply(200, {"ok": True})
        self.reply(404, {})

    def do_POST(self):
        if self.path == "/e2e/mode":
            b = self.body(); state["code"], state["cause"] = int(b.get("code", 0)), b.get("cause", "")
            return self.reply(200, {"ok": True})
        if self.path == "/e2e/taken":
            b = self.body(); state["taken"][b["name"]] = b["reason"]
            return self.reply(200, {"ok": True})
        if self.path != "/usernames/check":
            return self.reply(404, {})
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return self.status(401, "MissingBearer")
        c = claims(auth[len("Bearer "):])
        aud = c.get("aud", [])
        aud = aud if isinstance(aud, list) else [aud]
        state["last"] = {"aud": aud, "sub": c.get("sub"), "traceparent": bool(self.headers.get("traceparent")),
                         "baggage": self.headers.get("baggage", "")}
        if "authn" not in aud:
            return self.status(403, "AudienceMismatch")
        if c.get("sub") != CALLER:
            return self.status(403, "NoMapping")
        if state["code"]:
            return self.status(state["code"], state["cause"])
        name = self.body().get("username", "")
        if not name:
            return self.status(400, "MissingUsername")
        if name in state["taken"]:
            return self.reply(200, {"available": False, "reason": state["taken"][name]})
        self.reply(200, {"available": True})

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", 8090), H).serve_forever()
