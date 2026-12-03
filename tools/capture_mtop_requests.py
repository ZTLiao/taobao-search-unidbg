import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "target/login-vs-image-capture.jsonl")
OUT.parent.mkdir(parents=True, exist_ok=True)

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("utf-8", "ignore")
        rec = {"path": self.path, "headers": dict(self.headers.items()), "body": body}
        with OUT.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        raw = json.dumps({"ret": ["SUCCESS::ok"], "data": {"code": "3000", "actionType": "SUCCESS"}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
