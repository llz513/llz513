import time
import http.server
import socketserver

BODY64K = b"X" * 64 * 1024


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _ok(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/slow"):
            time.sleep(3)          # 撑住上游连接，配合耗尽 worker_connections
            self._ok(BODY64K)
        else:
            self._ok(b"BACKEND-OK")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        self._ok(b"BACKEND-OK")

    def log_message(self, *a):
        pass


socketserver.TCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", 8080), H).serve_forever()
