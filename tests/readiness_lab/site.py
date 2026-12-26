"""Isolated virtual hosts. The oracle in exercise.py is independent of this server."""
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, text="", mime="text/html", **headers):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        name = self.headers.get("Host", "").split(":")[0]
        match = re.fullmatch(r"site-(\d{3})\.synthetic\.test", name)
        if not match:
            return self.send(400)
        site = int(match[1])
        case = site % 20
        title = f"Training workspace {site:03d}"
        path = self.path
        if path == "/mixed":
            return self.send(200, """<title>Portal catalogue</title><link rel="icon" href="data:,">
                <main><h1>Available learning resources</h1>
                <a href="/mixed/denied">Reading list</a>
                <a href="/mixed/limited">Practice</a>
                <a href="/mixed/check">Catalogue</a>
                <a href="/mixed/ready">Study calendar</a></main>""")
        if path == "/mixed/denied":
            return self.send(403, "<h1>Access denied</h1>")
        if path == "/mixed/limited":
            return self.send(429, "<h1>Please retry later</h1>")
        if path == "/mixed/check":
            return self.send(200, "<h1>Verification pending</h1>", Cf_Mitigated="challenge")
        if path == "/mixed/ready":
            return self.send(200, "<title>Study calendar</title><main><h1>Your study calendar for this week</h1></main>")
        if path == "/monitor":
            state = Path("/scenario/state").read_text().strip()
            if state == "down":
                return self.send(503, "<h1>Maintenance</h1>")
            if state == "restricted":
                return self.send(403, "<h1>Restricted</h1>")
            return self.send(200, "<main><h1>Training service ready</h1><p>View the course calendar.</p></main>")
        if path == "/api/catalog":
            data = {"course": {"published": case != 16, "code": site}}
            return self.send(200, json.dumps(data), "application/json")
        if path == "/style.css":
            return self.send(200, "body{color:#263143}", "text/css")
        if path == "/favicon.ico":
            return self.send(204)
        if path == "/" and case in (3, 4):
            return self.send(301 if case == 3 else 302, Location="/catalog")
        if path == "/" and case == 5:
            return self.send(302, Location="/session", Set_Cookie="demo=active; Path=/; HttpOnly; SameSite=Lax")
        if path == "/session" and "demo=active" not in self.headers.get("Cookie", ""):
            return self.send(401, "<h1>Login required</h1>")
        if path not in ("/", "/catalog", "/session"):
            return self.send(404)
        if case in (6, 7, 8):
            return self.send([401, 403, 429][case - 6], "<h1>Restricted course</h1><p>Please contact support.</p>")
        if case in (9, 10, 11):
            return self.send([200, 403, 503][case - 9], "<main>Request verification pending</main>",
                             Cf_Mitigated="challenge")
        if case == 12:
            return self.send(404, "<main><h1>Course not found</h1></main>")
        if case == 13:
            return self.send(500, "<main><h1>Service unavailable</h1></main>")
        if case == 14:
            return self.send(200, "<main><h1>Page not found</h1><p>We could not find this page.</p></main>")
        if case == 19:
            return self.send(200, '<main><h1>Sign in</h1><form><input type="password"></form></main>')
        if case == 17:
            time.sleep(0.35)
        body = f"""<!doctype html><html lang="en"><head><title>{title}</title>
        <link rel="stylesheet" href="/style.css"><link rel="icon" href="data:,"></head>
        <body><main><h1>{title}</h1><p>Browse the latest course calendar.</p></main>"""
        if case == 1:
            body += """<script>setTimeout(() => {document.querySelector("main").innerHTML =
              '<h1>Study plan</h1><p id="ready">Your lessons are ready to view.</p>'}, 60)</script>"""
        elif case in (2, 16):
            body += """<script>fetch('/api/catalog').then(r=>r.json()).then(data=>{
              document.querySelector('p').textContent = 'Course number ' + data.course.code;
              document.querySelector('main').id = 'ready';
            })</script>"""
        return self.send(200, body + "</body></html>")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Site).serve_forever()
