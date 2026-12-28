"""Kaaval local console and tool-call API. Requires Python 3.10+ and SQLite."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import webbrowser

from agent import suggest, make_call
from firewall import Firewall, ReviewError, DOCUMENTS

ASSETS = {"/": ("console.html", "text/html"),
          "/console.css": ("console.css", "text/css"),
          "/console.js": ("console.js", "text/javascript")}
ROOT = Path(__file__).resolve().parent
LIMIT = 4096


def unique_object(entries):
    result = dict(entries)
    if len(result) != len(entries):
        raise ValueError("Duplicate key")
    return result


def reject_constant(value):
    raise ValueError("Invalid constant")


class BadRequest(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    server_version = "Kaaval"
    sys_version = ""

    def log_message(self, *args):
        # All policy events go to SQLite. Never print client input, URLs or credentials.
        pass

    def reply(self, status, data, mime="application/json"):
        raw = data if type(data) is bytes else json.dumps(data, ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") is not None or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,5}", lengths[0]) or int(lengths[0]) > LIMIT
                or self.headers.get_content_type() != "application/json"):
            raise BadRequest()
        try:
            return json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"),
                              object_pairs_hook=unique_object, parse_constant=reject_constant)
        except (ValueError, RecursionError) as exc:
            raise BadRequest() from exc

    def dispatch(self):
        srv = self.server
        hosts = self.headers.get_all("Host", [])
        origins = self.headers.get_all("Origin", [])
        if hosts != [srv.authority] or (origins and origins != [srv.origin]):
            return self.reply(403, {"error": "Local requests only."})
        if self.command == "GET" and self.path in ASSETS:
            file, mime = ASSETS[self.path]
            return self.reply(200, (ROOT/file).read_bytes(), mime)
        auth = self.headers.get_all("Authorization", [])
        supplied = auth[0] if len(auth) == 1 and auth[0].isascii() else ""
        # The agent can only submit and read receipts. Reviewer access is a separate secret.
        operator = self.path.startswith("/console/")
        token = srv.operator if operator else srv.agent
        if not secrets.compare_digest(supplied, "Bearer " + token):
            return self.reply(401, {"error": "Access token missing or incorrect."})
        path, gate = self.path, srv.gate
        if self.command == "GET":
            if path == "/console/state":
                return self.reply(200, gate.dashboard())
            if re.fullmatch(r"/v1/calls/[0-9a-f]{24}", path):
                receipt = gate.lookup(path.rsplit("/", 1)[1])
                if receipt:
                    return self.reply(200, receipt)
        elif self.command == "POST":
            data = self.body()
            if path in ("/v1/calls", "/console/submit"):
                result = gate.submit(data)
                code = {"allowed": 200, "pending": 202, "blocked": 403}[result["status"]]
                return self.reply(code, result)
            if path == "/console/suggest":
                if (type(data) is not dict or set(data) != {"prompt", "report_id"}
                        or type(data["report_id"]) is not str or data["report_id"] not in DOCUMENTS):
                    raise BadRequest()
                intent = suggest(data["prompt"])
                return self.reply(200, {"intent": intent, "call": make_call(
                    intent, data["report_id"]) if intent else None})
            if path == "/console/review":
                if (type(data) is not dict or set(data) != {"id", "choice"}
                        or type(data["id"]) is not str or not re.fullmatch(r"[0-9a-f]{24}", data["id"])
                        or data["choice"] not in ("approve", "deny")):
                    raise BadRequest()
                return self.reply(200, gate.review(data["id"], data["choice"]))
        return self.reply(404, {"error": "Unknown endpoint or receipt."})

    def do_GET(self):
        try:
            return self.dispatch()
        except BadRequest:
            return self.reply(400, {"error": "Expected a small, valid JSON request."})
        except ReviewError as exc:
            return self.reply(409, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return
        except Exception:
            return self.reply(500, {"error": "Local service failed. Check the database and retry."})

    do_POST = do_GET


class LocalServer(ThreadingHTTPServer):
    def __init__(self, gate, port):
        self.gate = gate
        self.operator = secrets.token_urlsafe(32)
        self.agent = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), Handler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.authority

    def get_request(self):
        sock, client = super().get_request()
        sock.settimeout(6)
        return sock, client


def demo():
    with tempfile.TemporaryDirectory() as folder:
        gate = Firewall(Path(folder)/"demo.sqlite")
        for intent in ("read", "outside", "team"):
            result = gate.submit(make_call(intent))
            print(f"{intent:10} {result['status']:9} {result['reason']}")
            if result["status"] == "pending":
                result = gate.review(result["id"], "approve")
                print(f"{'review':10} {result['status']:9} {result['reason']}")
        print("Local outbox entries:", len(gate.dashboard()["outbox"]))
        print("All data is synthetic. No email was sent.")


def main():
    parser = argparse.ArgumentParser(description="Run the local Kaaval firewall.")
    parser.add_argument("--demo", action="store_true", help="Short offline demo without a server")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--db", type=Path, default=Path.home()/".kaaval"/"lab.sqlite")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.demo:
        return demo()
    if not 0 <= args.port <= 65535:
        parser.error("Port must be between 0 and 65535.")
    if os.name == "posix":
        os.umask(0o077)
    args.db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with LocalServer(Firewall(args.db), args.port) as srv:
        url = srv.origin + "/#" + srv.operator
        print("Kaaval | Local training lab | No real email")
        print("Private operator link (keep this secret):", url)
        print("Agent token for API clients only:", srv.agent)
        print("Stop with Ctrl+C. Restarting rotates both secrets.", flush=True)
        if not args.no_browser:
            threading.Timer(0.35, webbrowser.open, args=(url,)).start()
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
