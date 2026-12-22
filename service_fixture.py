"""Tiny read-only integration fixture. Not an Image Doctor production service."""
from http.server import BaseHTTPRequestHandler,HTTPServer
import json
import sqlite3

DB="file:/var/lib/image-doctor-demo.sqlite?mode=ro"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path=="/health":
            data=b'{"status":"ready"}'
        elif self.path=="/ledger":
            with sqlite3.connect(DB,uri=True) as conn:
                rows=conn.execute("SELECT id,name,amount FROM ledger ORDER BY id").fetchall()
            data=json.dumps(rows,separators=(",",":"),ensure_ascii=True).encode("ascii")
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)

if __name__=="__main__":
    with HTTPServer(("127.0.0.1",18672),Handler) as server:
        server.serve_forever()
