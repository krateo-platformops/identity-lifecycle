#!/usr/bin/env python3
"""A recording, controllable proxy for the end-to-end tests.

It stands between a controller and the services it calls (the identity provider and authn). It forwards every request,
keeps a log of method, path and the "username" of a JSON body (never the body itself, never a header), and obeys rules
set over a control port, so a test can ask "was there any request for this name?", make a call slow, or make the service
unreachable.

  proxy.py <listen port=target url> [<listen port=target url> ...]   and the control port 9000
  GET    /log?target=<name>      one line per request: <epoch> <name> <METHOD> <path> user=<username or ->
  GET    /status?target=<name>   one line per answer: <epoch> <name> <METHOD> <path> <status> [www=<WWW-Authenticate, first 200 characters>]
  POST   /rule                   {"target","method","path"(regex),"action":"pause|down|drop","ms","once","skip"(let so many matching requests pass first),"user"(the "username" in the JSON body, exact)}
  GET    /rules?target=<name>    how many rules are left (a "once" rule is gone when it was used)
  DELETE /rules[?target=<name>]  forget all rules (or only those of that target)
Actions: pause waits before forwarding; down closes the connection without forwarding; drop forwards the request, waits for the service's
complete answer, and then closes the connection without sending it (the service did the work, the caller never hears of it; the answer's status is
recorded in /status with the word "dropped").
Each forwarded request carries the Host header of its target, so links the service writes are the real ones.
"""
import http.server, json, re, socketserver, sys, threading, time, urllib.error, urllib.parse, urllib.request

LOG, STATUS, RULES, LOCK = [], [], [], threading.Lock()


def take_rule(target, method, path, user="-"):
    with LOCK:
        for r in RULES:
            if r["target"] == target and r["method"] in ("", method) and re.search(r["path"], path) and r.get("user", user) == user:
                if r.get("skip", 0) > 0:
                    r["skip"] -= 1
                    return None
                if r.get("once"):
                    RULES.remove(r)
                return dict(r)
    return None


def make_handler(name, base):
    host = urllib.parse.urlparse(base).netloc

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *a):
            pass

        def do_any(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            user = "-"
            try:
                user = str(json.loads(body).get("username", "-"))
            except Exception:
                pass
            with LOCK:
                LOG.append("%d %s %s %s user=%s" % (time.time(), name, self.command, self.path, user))
            rule = take_rule(name, self.command, self.path, user)
            if rule and rule["action"] == "down":
                self.connection.close()
                return
            if rule and rule["action"] == "pause":
                time.sleep(rule.get("ms", 1000) / 1000.0)
            req = urllib.request.Request(base + self.path, data=body if n else None, method=self.command)
            for k, v in self.headers.items():
                if k.lower() not in ("host", "content-length", "connection"):
                    req.add_header(k, v)
            req.add_header("Host", host)
            try:
                r = urllib.request.urlopen(req, timeout=120)
            except urllib.error.HTTPError as e:
                r = e
            except Exception:
                with LOCK:
                    STATUS.append("%d %s %s %s 502" % (time.time(), name, self.command, self.path))
                self.send_response(502)
                self.end_headers()
                return
            data = r.read()
            st = getattr(r, "status", None) or r.code
            www = r.headers.get("WWW-Authenticate") if st != 200 else None
            with LOCK:
                STATUS.append("%d %s %s %s %d%s%s" % (time.time(), name, self.command, self.path, st, (" www=" + www[:200]) if www else "",
                                                       " dropped" if rule and rule["action"] == "drop" else ""))
            if rule and rule["action"] == "drop":
                self.close_connection = True
                self.connection.close()
                return
            self.send_response(st)
            for k, v in r.headers.items():
                if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_any

    return H


class Control(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, text=""):
        b = text.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        t = q.get("target", [""])[0]
        if self.path.startswith("/rules"):
            with LOCK:
                self.reply(200, "%d" % sum(1 for r in RULES if not t or r["target"] == t))
            return
        src = STATUS if self.path.startswith("/status") else LOG
        with LOCK:
            self.reply(200, "".join(l + "\n" for l in src if (not t or (" %s " % t) in l)))

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        r = json.loads(self.rfile.read(n))
        r.setdefault("method", "")
        with LOCK:
            RULES.append(r)
        self.reply(200, "ok")

    def do_DELETE(self):
        t = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("target", [""])[0]
        with LOCK:
            if t:
                RULES[:] = [r for r in RULES if r["target"] != t]
            else:
                RULES.clear()
        self.reply(200, "ok")


class Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    request_queue_size = 64


if __name__ == "__main__":
    for spec in sys.argv[1:]:
        # <port>=<name>=<url>
        port, name, base = spec.split("=", 2)
        threading.Thread(target=Threaded(("0.0.0.0", int(port)), make_handler(name, base)).serve_forever, daemon=True).start()
    Threaded(("0.0.0.0", 9000), Control).serve_forever()
