"""Opt-in Linux Firefox WebExtension smoke in a private, throwaway Xvfb server.

Run python tests/companion_firefox.py --output /new/result/directory.
Requires the current test environment, websockets >= 15, Firefox with BiDi
webExtension.install, xvfb-run, XTest and GTK 3. Does not attach to a desktop.
"""
from __future__ import annotations

import argparse
import ctypes as ct
import json
import mimetypes
import os
import re
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit

from test_companion import gated_session_server

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "static"


@contextmanager
def local_dashboard():
    requests = []

    class Dashboard(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            requests.append(path)
            if path.startswith("/api/"):
                body, mime = b"{}", "application/json"
            else:
                file = STATIC / ("index.html" if path == "/" else Path(path).name)
                if not file.is_file() or path not in {"/", "/static/" + file.name}:
                    self.send_error(404)
                    return
                body = file.read_bytes()
                mime = mimetypes.guess_type(file.name)[0] or "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Dashboard) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/", requests
        finally:
            server.shutdown()
            thread.join(timeout=5)


class PrivateDisplay:
    """Drive only the test toolbar in our dedicated X server, never the host display."""

    def __init__(self):
        if ("xvfb-run." not in os.environ.get("XAUTHORITY", "")
                or not re.fullmatch(r":\d+", os.environ.get("DISPLAY", ""))
                or os.environ.get("WAYLAND_DISPLAY")):
            raise RuntimeError("Expected the isolated xvfb-run environment")
        self.x = ct.CDLL("libX11.so.6")
        self.x.XOpenDisplay.restype = ct.c_void_p
        self.x.XStringToKeysym.argtypes = [ct.c_char_p]
        self.x.XStringToKeysym.restype = ct.c_ulong
        self.x.XKeysymToKeycode.argtypes = [ct.c_void_p, ct.c_ulong]
        self.x.XKeysymToKeycode.restype = ct.c_uint
        self.x.XFlush.argtypes = [ct.c_void_p]
        self.xt = ct.CDLL("libXtst.so.6")
        self.xt.XTestFakeKeyEvent.argtypes = [ct.c_void_p, ct.c_uint, ct.c_int, ct.c_ulong]
        self.d = self.x.XOpenDisplay(None)
        if not self.d:
            raise RuntimeError("Private display unavailable")

    def press(self, *keys):
        codes = [self.x.XKeysymToKeycode(self.d, self.x.XStringToKeysym(k.encode("ascii"))) for k in keys]
        for down, sequence in ((1, codes), (0, reversed(codes))):
            for key in sequence:
                self.xt.XTestFakeKeyEvent(self.d, key, down, 0)
        self.x.XFlush(self.d)
        time.sleep(.25)

    def toolbar(self):
        self.press("Alt_L", "Shift_L", "p")
        time.sleep(.65)

    def choose_fourth(self):
        for _ in range(4):
            self.press("Tab")
        self.press("Return")
        time.sleep(.5)

    def capture(self, file):
        gdk = ct.CDLL("libgdk-3.so.0")
        gdk.gdk_init(None, None)
        gdk.gdk_get_default_root_window.restype = ct.c_void_p
        gdk.gdk_pixbuf_get_from_window.restype = ct.c_void_p
        gdk.gdk_pixbuf_get_from_window.argtypes = [ct.c_void_p] + 4 * [ct.c_int]
        image = gdk.gdk_pixbuf_get_from_window(gdk.gdk_get_default_root_window(), 0, 0, 1280, 900)
        pixbuf = ct.CDLL("libgdk_pixbuf-2.0.so.0")
        pixbuf.gdk_pixbuf_savev.argtypes = [ct.c_void_p, ct.c_char_p, ct.c_char_p] + 3 * [ct.c_void_p]
        if not image or not pixbuf.gdk_pixbuf_savev(image, os.fsencode(file), b"png", None, None, None):
            raise RuntimeError("Could not capture test display")


@contextmanager
def firefox(binary, profile):
    from websockets.sync.client import connect

    # A dead external proxy and loopback exceptions keep the fixture local.
    prefs = {
        "network.proxy.type": 1, "network.proxy.http": "127.0.0.1", "network.proxy.http_port": 9,
        "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": 9, "network.trr.mode": 5,
        "network.proxy.no_proxies_on": "127.0.0.1,localhost", "browser.startup.page": 0,
        "browser.shell.checkDefaultBrowser": False, "browser.startup.homepage": "about:blank",
        "browser.aboutwelcome.enabled": False, "browser.startup.homepage_override.mstone": "ignore",
        "toolkit.telemetry.enabled": False, "datareporting.healthreport.uploadEnabled": False,
    }
    (profile / "user.js").write_text("".join(
        f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()
    ))
    proc = subprocess.Popen([binary, "-no-remote", "-profile", profile, "--remote-debugging-port", "0"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        for line in proc.stdout:
            match = re.search(rb"WebDriver BiDi listening on (ws://127\.0\.0\.1:\d+)", line)
            if match:
                break
        else:
            raise RuntimeError("Firefox did not start loopback BiDi")
        Thread(target=proc.stdout.read, daemon=True).start()
        with connect(match[1].decode() + "/session", proxy=None, open_timeout=5) as ws:
            command_id = 0

            def call(method, **params):
                nonlocal command_id
                command_id += 1
                ws.send(json.dumps({"id": command_id, "method": method, "params": params}))
                reply = json.loads(ws.recv(timeout=15))
                if reply.get("id") != command_id or "result" not in reply:
                    raise RuntimeError(f"{method} failed")
                return reply["result"]

            yield call
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)


def run(out, binary):
    display = PrivateDisplay()
    with (TemporaryDirectory() as tmp, local_dashboard() as (url, calls),
          gated_session_server() as (portal, code, visits)):
        work = Path(tmp)
        profile = work / "profile"
        profile.mkdir()
        subprocess.run([sys.executable, ROOT / "scripts" / "package_companion.py", "--target", "firefox",
                        "--output", work / "extension"], check=True, stdout=subprocess.DEVNULL)
        extension = work / "extension" / "firefox"
        with firefox(binary, profile) as call:
            def evaluate(ctx, expression):
                data = call("script.evaluate", expression=expression, target={"context": ctx}, awaitPromise=True)
                if data["type"] != "success":
                    raise RuntimeError("Script failed in controlled fixture")
                return data["result"].get("value")

            def wait(ctx, expression):
                for _ in range(30):
                    if evaluate(ctx, expression):
                        return
                    time.sleep(.2)
                raise RuntimeError("Timed out waiting for the expected local view")

            version = call("session.new", capabilities={})["capabilities"]["browserVersion"]
            extension_id = call("webExtension.install", extensionData={"type": "path", "path": str(extension)})
            assert extension_id["extension"] == "portal-validator@local.invalid"
            dashboard = call("browsingContext.getTree")["contexts"][0]["context"]
            call("browsingContext.navigate", context=dashboard, url=url, wait="complete")
            call("browsingContext.activate", context=dashboard)
            evaluate(dashboard, "document.querySelector('#companion-import summary').click()")
            evaluate(dashboard, "document.getElementById('companion-pair').click()")
            time.sleep(.7)
            display.toolbar()
            display.capture(out / "pair.png")
            display.choose_fourth()
            wait(dashboard, "document.getElementById('companion-pair').textContent === 'Disconnect companion'")
            display.press("Escape")
            source = call("browsingContext.create", type="tab", background=True)["context"]
            call("browsingContext.navigate", context=source, url=portal, wait="complete")
            display.press("Control_L", "Tab")
            output = "document.getElementById('companion-observation').textContent"
            time.sleep(.65)
            calls.clear()
            before = visits.copy()
            display.toolbar()
            display.choose_fourth()
            display.capture(out / "sign-in-required.png")
            denied = evaluate(dashboard, output)
            assert "Sign-in appears required" in denied and "Document HTTP 401" in denied
            assert visits == before and not calls
            display.press("Escape")
            # Only this test driver enters the fixture's one-use code.
            evaluate(source, f"document.querySelector('input').value={json.dumps(code)};"
                             "document.querySelector('button').click()")
            time.sleep(.8)
            wait(source, "document.querySelector('#student-ready') !== null")
            before = visits.copy()
            assert ("POST", "/session") in before and ("GET", "/api/summary") in before
            display.toolbar()
            display.choose_fourth()
            display.capture(out / "delivery-popup.png")
            received = evaluate(dashboard, output)
            assert "Companion delivery" in received and "Rendered text present" in received
            assert "Document HTTP 200" in received and "1 fetch/XHR" in received
            assert not any(private in received for private in (code, portal, "student", "/private"))
            assert evaluate(dashboard, "lastReport === null") and not calls and visits == before
            display.press("Escape")
            display.press("Control_L", "Tab")
            evaluate(dashboard, "document.getElementById('companion-import').scrollIntoView({block:'center'})")
            time.sleep(.45)
            display.capture(out / "delivery-dashboard.png")
            evidence = {
                "channel": "firefox", "version": version, "environment": "Linux private Xvfb",
                "profile": "disposable", "source": "controlled_loopback_session",
                "extension": extension_id["extension"], "method": "BiDi temporary install and visible toolbar",
                "login": denied, "signed_in": received, "unchanged_automated_report": True,
                "manual_file_transfer": False, "extra_dashboard_requests": len(calls),
                "extra_portal_requests": len(visits) - len(before),
            }
            (out / "delivery.json").write_text(json.dumps(evidence, indent=2) + "\n")
            print("Firefox", version, "PASS · 401, 200, DOM, API, automatic dashboard delivery")


if __name__ == "__main__":
    if not sys.platform.startswith("linux") or sys.flags.optimize:
        raise SystemExit("Use Linux without Python optimization")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--firefox", required=True, type=Path)
    parser.add_argument("--private-xvfb", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.private_xvfb:
        run(args.output, args.firefox.resolve(strict=True))
    else:
        args.output.mkdir(exist_ok=False, parents=True)
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY")}
        env.update(GDK_BACKEND="x11", MOZ_ENABLE_WAYLAND="0", XDG_SESSION_TYPE="x11")
        subprocess.run(["xvfb-run", "-a", "-s", "-screen 0 1280x900x24 -nolisten tcp",
                        sys.executable, *sys.argv, "--private-xvfb"], env=env, check=True, timeout=120)
