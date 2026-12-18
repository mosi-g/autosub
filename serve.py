#!/usr/bin/env python3
"""autosub/serve.py — سرو لینک ساب روی HTTP (8889) و HTTPS (443)."""
import json
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
SUB = os.path.join(ROOT, "sub")
CFG = json.load(open(os.path.join(ROOT, "config.json")))
TOKEN = CFG["sub_token"]
PORT = CFG["serve_port"]
DL_TOKEN = CFG.get("dl_token") or ""
DL_DIR = "/tmp/opencode/dl"


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in (f"/{TOKEN}", f"/{TOKEN}.txt", "/sub", "/sub.txt"):
            self._serve(os.path.join(SUB, TOKEN), "text/plain; charset=utf-8")
        elif path in (f"/raw/{TOKEN}", "/raw"):
            self._serve(os.path.join(SUB, "plain.txt"),
                        "text/plain; charset=utf-8")
        elif path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        elif DL_TOKEN and path.startswith(f"/dl/{DL_TOKEN}/"):
            # لینک دانلود موقت (فقط basename → بدون path traversal)
            self._serve_file(os.path.join(DL_DIR, os.path.basename(path)))
        else:
            self.send_response(404)
            self.end_headers()

    def _serve_file(self, fp):
        """سرو فایل با پشتیبانی از Range (ادامهٔ دانلود روی موبایل)."""
        if not os.path.isfile(fp):
            self.send_response(404)
            self.end_headers()
            return
        size = os.path.getsize(fp)
        start, end, status = 0, size - 1, 200
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes="):
            try:
                s, _, e = rng[6:].split(",")[0].partition("-")
                start = int(s) if s else 0
                end = min(int(e), size - 1) if e else size - 1
                if start > end:
                    raise ValueError
                status = 206
            except ValueError:
                start, end, status = 0, size - 1, 200
        self.send_response(status)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Disposition",
                         'attachment; filename="Enyasha_all_208files.zip"')
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        with open(fp, "rb") as f:
            f.seek(start)
            left = end - start + 1
            while left > 0:
                chunk = f.read(min(1 << 20, left))
                if not chunk:
                    break
                self.wfile.write(chunk)
                left -= len(chunk)

    def _serve(self, fp, ctype):
        if not os.path.exists(fp):
            self.send_response(404)
            self.end_headers()
            return
        data = open(fp, "rb").read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass  # بدون لاگ درخواست‌ها


def main():
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), H)
    print(f"serving sub on :{PORT}", flush=True)

    # HTTPS روی 443 با گواهی acme
    fc, key = CFG.get("cert_fullchain"), CFG.get("cert_key")
    if fc and key and os.path.exists(fc) and os.path.exists(key):
        https = ThreadingHTTPServer(("0.0.0.0", 443), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(fc, key)
        https.socket = ctx.wrap_socket(https.socket, server_side=True)
        threading.Thread(target=https.serve_forever, daemon=True).start()
        print("serving sub on :443 (https)", flush=True)

    srv.serve_forever()


if __name__ == "__main__":
    main()
