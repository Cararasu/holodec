"""Tabs of Chrome or Edge without a window, driven over its debugging protocol: pages, real clicks and keys, for check_page.py.

Only what is needed for that, with nothing but the standard library: a WebSocket client for text, and a few commands.
"""
import base64
import http.client
import json
import os
import socket
import struct
import time

LIMIT = 60  # seconds for the start of the browser and for each answer

# What the browser wants to know of a key: its code on a keyboard, its number in Windows, and the text it makes.
KEYS = {
    "ArrowLeft": ("ArrowLeft", 37, None), "ArrowUp": ("ArrowUp", 38, None), "ArrowRight": ("ArrowRight", 39, None), "ArrowDown": ("ArrowDown", 40, None),
    "Home": ("Home", 36, None), "End": ("End", 35, None), "Escape": ("Escape", 27, None), "Enter": ("Enter", 13, "\r"), " ": ("Space", 32, " "),
}


class Failed(Exception):
    pass


def ask(port, method, path):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=LIMIT)
    try:
        connection.request(method, path)
        return connection.getresponse().read()
    except http.client.HTTPException as error:
        raise Failed("%s: %r" % (path, error)) from error
    finally:
        connection.close()


def ask_json(port, method, path):
    answer = ask(port, method, path)
    try:
        return json.loads(answer)
    except ValueError as error:
        raise Failed("%s: %r" % (path, answer[:200])) from error


def port_of(profile):
    """Where the browser listens that was started with this --user-data-dir and --remote-debugging-port=0. Waits until it has
    its first page."""
    end = time.monotonic() + LIMIT
    while True:
        try:
            with open(os.path.join(profile, "DevToolsActivePort"), encoding="ascii") as file:
                port = int(file.readline())
            if any(target["type"] == "page" for target in ask_json(port, "GET", "/json/list")):
                return port
        except (OSError, ValueError, Failed):  # not there, or not written to the end
            pass
        if time.monotonic() > end:
            raise Failed("the browser does not listen")
        time.sleep(0.05)


class Tab:
    """The first tab of the browser at this port, or a new one, which `close` also closes in the browser."""

    def __init__(self, port, new=False):
        self.socket, self.last, self.events = None, 0, set()
        if new:
            target = ask_json(port, "PUT", "/json/new?about:blank")
        else:
            target = next(target for target in ask_json(port, "GET", "/json/list") if target["type"] == "page")
        self.port, self.own = port, target["id"] if new else None
        path = target["webSocketDebuggerUrl"].split("/", 3)[3]
        self.socket = socket.create_connection(("127.0.0.1", port), timeout=LIMIT)
        self.input = self.socket.makefile("rb")
        key = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall(("GET /%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, port, key)).encode())
        if b" 101 " not in self.input.readline():
            raise Failed("the browser refuses the connection")
        while self.input.readline().strip():
            pass
        self.call("Page.enable")

    def close(self):
        if self.socket:
            self.input.close()
            self.socket.close()
        if self.own:
            try:
                ask(self.port, "GET", "/json/close/" + self.own)
            except (OSError, Failed):
                pass  # the browser has ended, and why is said elsewhere

    # --- the protocol ---

    def send(self, opcode, data):
        length = struct.pack("!B", 0x80 | len(data)) if len(data) < 126 else struct.pack("!BH", 0xFE, len(data)) if len(data) < 65536 else struct.pack("!BQ", 0xFF, len(data))
        mask = os.urandom(4)
        self.socket.sendall(bytes([0x80 | opcode]) + length + mask + bytes(byte ^ mask[i % 4] for i, byte in enumerate(data)))

    def read(self, count):
        data = self.input.read(count)
        if len(data) < count:
            raise Failed("the browser has ended")
        return data

    def receive(self):
        """The next message, which can come in several frames."""
        message = b""
        while True:
            first, length = self.read(2)
            if length > 125:
                length, = struct.unpack("!H" if length == 126 else "!Q", self.read(2 if length == 126 else 8))
            data = self.read(length)
            opcode = first & 0x0F
            if opcode == 8:
                raise Failed("the browser has closed the connection")
            if opcode == 9:
                self.send(10, data)
            if opcode > 7:
                continue
            message += data
            if first & 0x80:
                return json.loads(message)

    def call(self, method, **params):
        self.last += 1
        self.send(1, json.dumps({"id": self.last, "method": method, "params": params}).encode())
        while True:
            answer = self.receive()  # events come in between
            self.events.add(answer.get("method"))
            if answer.get("id") == self.last:
                if "error" in answer:
                    raise Failed("%s: %s" % (method, answer["error"]))
                return answer["result"]

    def load(self, url, budget):
        """The page as HTML, after so many milliseconds of its own clock. That clock stands still while the page waits for the
        server and jumps from one timer to the next. It is what --virtual-time-budget and --dump-dom do. Only for a new tab, and once."""
        failed = self.call("Page.navigate", url=url).get("errorText")
        if failed:
            raise Failed(failed)
        # Not before the page is there, or the clock of the empty page would run through all of it.
        self.call("Emulation.setVirtualTimePolicy", policy="pauseIfNetworkFetchesPending", budget=budget, maxVirtualTimeTaskStarvationCount=9999)
        while "Emulation.virtualTimeBudgetExpired" not in self.events:
            self.events.add(self.receive().get("method"))
        return self.run("document.documentElement.outerHTML")

    # --- what a user does and sees ---

    def run(self, script):
        """The value of a JavaScript expression in the page, or of the promise that it gives."""
        result = self.call("Runtime.evaluate", expression=script, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in result:
            raise Failed("%s: %s" % (script, result["exceptionDetails"]))
        return result["result"].get("value")

    def wait(self, script):
        end = time.monotonic() + LIMIT
        while not self.run("!!(%s)" % script):  # an element would arrive as {}
            if time.monotonic() > end:
                raise Failed("this has not become true: " + script)
            time.sleep(0.02)

    def open(self, url):
        """Loads the page anew, also if only the part behind # is another one."""
        self.call("Page.navigate", url="about:blank")
        self.wait("location.href === 'about:blank'")
        self.call("Page.navigate", url=url)
        self.wait("document.readyState === 'complete' && location.href !== 'about:blank'")

    def press(self, key, times=1):
        code, number, text = KEYS[key]
        for _ in range(times):
            more = {"text": text} if text else {}
            self.call("Input.dispatchKeyEvent", type="keyDown", key=key, code=code, windowsVirtualKeyCode=number, **more)
            self.call("Input.dispatchKeyEvent", type="keyUp", key=key, code=code, windowsVirtualKeyCode=number)

    def click(self, script):
        """On the element that the expression gives, at the start of it."""
        x, y = self.run("(() => { const e = %s; e.scrollIntoView({block: 'nearest'}); const r = e.getClientRects()[0]; "
            "return [r.left + Math.min(r.width / 2, 20), r.top + r.height / 2]; })()" % script)
        for kind in ("mousePressed", "mouseReleased"):
            self.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)
