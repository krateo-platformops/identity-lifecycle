"""A stand-in for a mail provider that signs senders in with an OAuth2 token (SMTP AUTH XOAUTH2). For tests only.

One process, three ports:
  8443  HTTPS  POST /token   the client-credentials token endpoint: answers a token only for the right grant type, client id,
                             client secret and scope; anything else is 401 and no token
  1025  SMTP   STARTTLS is required before AUTH; the only AUTH is XOAUTH2, and it takes only a token issued above, for USER
  8080  HTTP   GET /messages what arrived ([{"from","to","user"}]); GET /counts tokens issued and refused, sign-ins refused;
               GET /tokens the issued tokens, so that a test can look for them where they must not be

Environment: CLIENT_ID, SCOPE, USER (the SMTP user the token is good for). Files: /tls/tls.crt and /tls/tls.key (one certificate
for both TLS ports), /secret/client-secret. Everything is kept in memory.
"""
import base64
import json
import os
import re
import secrets
import socketserver
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

CLIENT_ID, SCOPE, USER = os.environ["CLIENT_ID"], os.environ["SCOPE"], os.environ["USER"]
with open("/secret/client-secret") as f:
    CLIENT_SECRET = f.read().strip()
lock = threading.Lock()
tokens, messages = [], []
counts = {"tokensIssued": 0, "tokensRefused": 0, "signInsRefused": 0}


def tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
    return context


TLS = tls_context()


def count(key):
    with lock:
        counts[key] += 1


class HTTP(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Token(HTTP):
    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        want = {"grant_type": ["client_credentials"], "client_id": [CLIENT_ID], "client_secret": [CLIENT_SECRET], "scope": [SCOPE]}
        wrong = [k for k in want if form.get(k) != want[k]]
        if self.path != "/token" or wrong:
            count("tokensRefused")
            print("token refused, wrong:", wrong or "path", flush=True)
            return self.answer(401, {"error": "invalid_client"})
        token = secrets.token_hex(24)
        with lock:
            tokens.append(token)
        count("tokensIssued")
        self.answer(200, {"access_token": token, "token_type": "Bearer", "expires_in": 3599})


class State(HTTP):
    def do_GET(self):
        with lock:
            body = {"/messages": list(messages), "/counts": dict(counts), "/tokens": list(tokens)}.get(self.path)
        self.answer(404 if body is None else 200, body)


class SMTP(socketserver.BaseRequestHandler):
    def say(self, line):
        self.sock.sendall(line.encode() + b"\r\n")

    def handle(self):
        self.sock, secure, user, sender, rcpt = self.request, False, None, None, []
        lines = self.sock.makefile("rb")
        self.say("220 stand-in ESMTP")
        while True:
            raw = lines.readline()
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            verb = line.split(" ")[0].upper()
            if verb in ("EHLO", "HELO"):
                self.say("250-stand-in")
                self.say("250 AUTH XOAUTH2" if secure else "250 STARTTLS")
            elif verb == "STARTTLS" and not secure:
                self.say("220 go ahead")
                self.sock = TLS.wrap_socket(self.sock, server_side=True)
                lines, secure = self.sock.makefile("rb"), True
            elif verb == "AUTH":
                user = self.sign_in(line) if secure else None
                if user:
                    self.say("235 signed in")
                else:
                    count("signInsRefused")
                    self.say("535 not signed in" if secure else "530 STARTTLS first")
            elif verb == "MAIL" and user:
                sender, rcpt = line[len("MAIL FROM:"):].strip(), []
                self.say("250 ok")
            elif verb == "RCPT" and sender:
                rcpt.append(re.sub(r"[<> ]", "", line[len("RCPT TO:"):]))
                self.say("250 ok")
            elif verb == "DATA" and rcpt:
                self.say("354 go on")
                while True:
                    part = lines.readline()
                    if not part:
                        return
                    if part.rstrip(b"\r\n") == b".":
                        break
                with lock:
                    messages.append({"from": re.sub(r"[<>]", "", sender.split(" ")[0]), "to": rcpt, "user": user})
                self.say("250 stored")
            elif verb == "QUIT":
                return self.say("221 bye")
            else:
                self.say("503 not now" if user else "530 sign in first")

    @staticmethod
    def sign_in(line):
        parts = line.split(" ")
        if len(parts) != 3 or parts[1].upper() != "XOAUTH2":
            return None
        try:
            got = base64.b64decode(parts[2], validate=True).decode()
        except ValueError:
            return None
        with lock:
            ok = any(got == "user=%s\x01auth=Bearer %s\x01\x01" % (USER, t) for t in tokens)
        return USER if ok else None


class Mail(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


https = ThreadingHTTPServer(("0.0.0.0", 8443), Token)
https.socket = TLS.wrap_socket(https.socket, server_side=True, do_handshake_on_connect=False)
for server in (https, Mail(("0.0.0.0", 1025), SMTP)):
    threading.Thread(target=server.serve_forever, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", 8080), State).serve_forever()
