# Runs inside the machine. "step" lives only in memory, so it shows whether memory itself was rewound.
import http.server, os
step, born = "nothing yet", os.urandom(4).hex()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        global step
        if self.path.startswith("/set/"): step = self.path[5:]
        body = f"{step}|{born}".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
