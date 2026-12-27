import http.client
import ipaddress
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PAGE = Path("index.html").read_bytes()
KEY = os.getenv("VT_API_KEY", "").strip()
RPM = int(os.getenv("VT_RPM", "4"))
if RPM < 1:
    raise ValueError("VT_RPM must be positive")
lock = threading.Lock()
next_call = 0


def parse(raw):
    rows = {}
    for token in re.split(r"[,;\s]+", raw.strip()):
        if not token:
            continue
        ip, status = token, "Invalid"
        try:
            if "%" not in token:
                addr = ipaddress.ip_address(token)
                addr = getattr(addr, "ipv4_mapped", None) or addr
                ip = str(addr)
                public = addr.is_global and not (addr.is_multicast or addr.is_reserved or
                                                  getattr(addr, "is_site_local", False))
                status = "Ready" if public else "Non-public"
        except ValueError:
            pass
        rows[ip] = dict(ip=ip, status=status)
        if len(rows) > 500:
            raise ValueError
    return list(rows.values())


def report(ip):
    conn = http.client.HTTPSConnection("www.virustotal.com", timeout=15)
    try:
        conn.request("GET", "/api/v3/ip_addresses/" + ip, headers={"x-apikey": KEY})
        response = conn.getresponse()
        if response.status != 200:
            reason = {401: "Check API key", 403: "Access denied", 404: "No report",
                      429: "Quota reached"}.get(response.status, "Provider error")
            return dict(status=reason, stop=response.status in (401, 403, 429))
        attr = json.load(response)["data"]["attributes"]
        stats = attr["last_analysis_stats"]
        return dict(status="Complete", malicious=stats["malicious"],
                    suspicious=stats.get("suspicious"), harmless=stats.get("harmless"),
                    undetected=stats.get("undetected"), country=attr.get("country"),
                    network=attr.get("as_owner"))
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        return dict(status="Report unavailable")
    finally:
        conn.close()


def lookup(ip):
    global next_call
    if not KEY:
        return dict(status="Missing API key", stop=True)
    with lock:
        now = time.monotonic()
        if now < next_call:
            return dict(wait=next_call - now)
        next_call = now + 60 / RPM + 0.1
    return report(ip)


class Handler(BaseHTTPRequestHandler):
    def reply(self, body, code=200):
        html = isinstance(body, bytes)
        if not html:
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(PAGE)
        elif self.path == "/config":
            self.reply(dict(configured=bool(KEY), rpm=RPM))
        else:
            self.reply({}, 404)

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 65536 or self.headers.get("Content-Type") != "application/json":
                raise ValueError
            raw = json.loads(self.rfile.read(size))
            if not isinstance(raw, str):
                raise ValueError
            rows = parse(raw)
            if self.path == "/preview":
                return self.reply(rows)
            if self.path == "/lookup" and rows == [dict(ip=raw, status="Ready")]:
                return self.reply(lookup(raw))
        except ValueError:
            pass
        self.reply(dict(error="Use up to 500 unique entries and 64 KB per batch."), 400)


if __name__ == "__main__":
    ThreadingHTTPServer(("", 8080), Handler).serve_forever()
