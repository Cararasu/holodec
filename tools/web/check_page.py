"""Checks what a browser shows of the website against the JSON export: check_page.py <holodec-web> <holodec>

Opens pages in Chrome or Edge without a window and reads them after their scripts have run. Stops with the first check
that fails. Without a browser it checks nothing, which is an error in CI. Run it in the root of the repository. Its files
are in a new folder for temporary files, which it removes.

It reads elements and their attributes, not what they look like: it sees that something has the attribute "hidden", but
not that a style sheet hides it.
"""
import html.parser
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from smoke import LIMIT, check, fetch, read_address

BROWSER_LIMIT = 60  # seconds for one page; the first start on a new computer is slow
AT_ONCE = 4         # browsers
POSIX = os.name == "posix"

# The third one is the address of the function before it, the fifth one what the page calls the third, the sixth what it
# would call the second if that had no name. `add` is a name like any other, though it has only hexadecimal digits.
HOSTILE_NAMES = ('</a></b><script>document.title="ran"</script>', "<img src=x onerror=alert(1)>", "0x0004", "add", "0x0004 (at 0x0008)", "fn_0004", "add (at 0x0010)",
                 "fn_add")


# --- the browser ---

def find_browser():
    for name in ("google-chrome", "google-chrome-stable", "chrome", "microsoft-edge", "msedge", "chromium", "chromium-browser"):
        path = shutil.which(name)
        if path:
            return path
    for variable in ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData"):
        for name in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe"):
            path = os.path.join(os.environ.get(variable, ""), name)
            if os.path.isabs(path) and os.path.isfile(path):
                return path
    return None


def end_tree(process):
    """Ends the browser and all processes it has started."""
    if POSIX:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif process.poll() is None:
        # Finds the others only by way of a browser that still runs. Those of one that has ended by itself end soon, too,
        # and `remove` waits for them.
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, timeout=LIMIT)


def browse(browser, folder, url):
    """The page as a tree, after 5 seconds of its own clock. That clock stands still while the page waits for the
    server and jumps from one timer to the next, so a slow computer changes nothing and it takes about a second."""
    args = [
        browser, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-sync",
        "--disable-background-networking", "--disable-component-update",
        "--do-not-de-elevate",  # an administrator's browser would start itself again, and its output would be lost
        "--user-data-dir=" + tempfile.mkdtemp(prefix="profile_", dir=folder),
        "--virtual-time-budget=5000", "--dump-dom", url,
    ]
    env = {**os.environ, "TEMP": folder, "TMP": folder, "TMPDIR": folder}  # it leaves files there, too
    process = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=POSIX)
    try:
        out, error = process.communicate(timeout=BROWSER_LIMIT)
    except subprocess.TimeoutExpired:
        check(False, "%s: the browser has not ended after %d seconds" % (url, BROWSER_LIMIT))
    finally:
        end_tree(process)
    text = out.decode("utf-8", "replace")
    check(text.rstrip().endswith("</html>"), "%s: no page from the browser, exit code %s, on stderr: %s"
        % (url, process.returncode, error.decode("utf-8", "replace")[-2000:]))
    return Tree(text, url).root


# --- the page ---

class Node:
    def __init__(self, tag, attrs=()):
        self.tag, self.attrs, self.children, self.parent = tag, dict(attrs), [], None

    def text(self):
        return "".join(child if isinstance(child, str) else child.text() for child in self.children)

    def all(self, test):
        """The elements in this one that pass the test, from the top."""
        found = []
        for child in self.children:
            if isinstance(child, Node):
                if test(child):
                    found.append(child)
                found += child.all(test)
        return found

    def tagged(self, tag):
        return self.all(lambda node: node.tag == tag)

    def classed(self, name):
        return self.all(lambda node: name in (node.attrs.get("class") or "").split())

    def by_id(self, name, where):
        """The element with this id, which has to be there once and not hidden. `where` names the page."""
        found = self.all(lambda node: node.attrs.get("id") == name)
        check(len(found) == 1, "%s: %d elements with the id %s" % (where, len(found), name))
        node = found[0]
        while node:
            check("hidden" not in node.attrs, "%s: #%s is hidden by <%s id=%s>" % (where, name, node.tag, node.attrs.get("id")))
            node = node.parent
        return found[0]


class Tree(html.parser.HTMLParser):
    NEVER_CLOSED = ("br", "hr", "img", "input", "link", "meta")

    def __init__(self, text, url):
        super().__init__()
        self.url = url
        self.root = Node("")
        self.open = [self.root]
        self.feed(text)
        self.close()
        check(len(self.open) == 1, "%s: <%s> is not closed" % (url, self.open[-1].tag))

    def handle_starttag(self, tag, attrs):
        node = Node(tag, attrs)
        node.parent = self.open[-1]
        self.open[-1].children.append(node)
        if tag not in self.NEVER_CLOSED:
            self.open.append(node)

    def handle_endtag(self, tag):
        check(self.open[-1].tag == tag, "%s: </%s> closes <%s>" % (self.url, tag, self.open[-1].tag))
        self.open.pop()

    def handle_data(self, data):
        self.open[-1].children.append(data)


# --- the checks ---

def is_number(name):
    """One could take it for an address or for what the page calls another function, so the page never puts it in the
    place of an address, and says where the function is."""
    return re.search(r"^\s*([0-9]|(fn_)?[0-9a-f]{4,}\s*$)|\(at\s+0x[0-9a-f]+\)\s*$", name, re.IGNORECASE)


class Site:
    """A running server and what it has to show."""

    def __init__(self, program, holodec, binary):
        done = subprocess.run([holodec, binary, "-json=-"], capture_output=True, timeout=LIMIT)
        check(done.returncode == 0, "holodec %s: %r" % (binary, done.stderr))
        export = json.loads(done.stdout)
        self.name = os.path.basename(binary)
        self.functions = export["functions"]
        self.listing = export["listing"]["blocks"]
        self.names = {f["entry"]: f["name"] for f in self.functions if f["name"]}
        self.instructions = {instr["addr"]: instr for instr in export["instructions"]}
        self.server = subprocess.Popen([program, binary, "-port=0"], bufsize=0, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.port = read_address(self.server)
        except BaseException:
            self.server.kill()
            raise
        self.url = "http://127.0.0.1:%d/" % self.port

    def function(self, name):
        return next(f for f in self.functions if f["name"] == name)

    def label(self, function):
        name, entry = function["name"], function["entry"]
        return "fn_" + entry[2:] if not name else "%s (at %s)" % (name, entry) if is_number(name) else name

    def rows(self, block):
        """What the page shows of a block: address and text of each instruction. The last one has the name of
        a function in place of its address, if it calls or jumps there. The last number of sbic, sbis, sbrc and sbrs is a bit."""
        rows = []
        at = int(block["start"], 16)
        for _ in range(block["instructions"]):
            instr = self.instructions["0x%04x" % at]
            rows.append((instr["addr"], instr["text"]))
            at += instr["size"]
        if rows:
            addr, text = rows[-1]
            operand = re.search("0x[0-9a-f]+$", text)
            to = operand and "0x%04x" % int(operand.group(), 16)
            goes = block["calls"] + [edge["target"] for edge in block["edges"] if edge["kind"] in ("Jump", "Branch")]
            if to in goes and to in self.names and not is_number(self.names[to]) and not re.match(r"sb[ir][cs]\b", text):
                rows[-1] = (addr, text[:operand.start()] + self.names[to])
        return rows


def shown_rows(section, where):
    rows = []
    for row in section.classed("ins"):
        parts = {child.tag: child.text() for child in row.children if isinstance(child, Node)}
        addr = row.attrs.get("data-addr") or ""
        check(parts.get("button") == addr[2:], "%s: the address in the row of %s is %r" % (where, addr, parts.get("button")))
        rows.append((addr, parts.get("span")))
    return rows


def check_equal(where, what, got, want):
    """Names the first difference of two lists."""
    for i, (a, b) in enumerate(zip(got, want)):
        check(a == b, "%s: %s %d is %r, not %r" % (where, what, i, a, b))
    check(len(got) == len(want), "%s: %d %ss, not %d" % (where, len(got), what, len(want)))


def check_page(site, page, where, blocks, view=""):
    """What every page has to show, and these blocks. `view`: what the links to functions have after the entry."""
    message = page.by_id("message", where).text()
    check(message == "", "%s: the page says %r" % (where, message))
    check(len(page.tagged("script")) == 1 and not page.tagged("img"), where + ": text has become markup")

    page.by_id("title", where)
    page.by_id("pages", where)
    items = page.by_id("functions", where).all(lambda node: "data-entry" in node.attrs and "hidden" not in node.attrs)
    shown = [(item.attrs["data-entry"], "".join(b.text() for b in item.tagged("b")), item.attrs.get("href")) for item in items]
    check_equal(where, "function", shown, [(f["entry"], site.label(f), "#f=" + f["entry"] + view) for f in site.functions])

    shown = [shown_rows(section, where) for section in page.by_id("code", where).classed("block")]
    for i, (got, block) in enumerate(zip(shown, blocks)):
        check_equal("%s, block %d (%s)" % (where, i, block["start"]), "instruction", got, site.rows(block))
    check(len(shown) == len(blocks), "%s: %d blocks, not %d" % (where, len(shown), len(blocks)))


def check_function(open_page, site, function, place=None):
    """At #f= with its entry, or at another place that has to show it."""
    place = "#f=" + function["entry"] if place is None else place
    where = "%s %s" % (site.name, place or "without a place")
    page = open_page(site.url + place)
    check_page(site, page, where, function["blocks"])
    title = page.by_id("title", where).text()
    check(title == site.label(function), "%s: the title is %r, not %r" % (where, title, site.label(function)))


def check_graph(open_page, site, function, moved=None):
    """The function drawn as a graph. `moved`: the saved positions of blocks, by address."""
    place = "#f=" + function["entry"] + "&view=graph"
    where = "%s %s" % (site.name, place)
    page = open_page(site.url + place)
    check_page(site, page, where, [], "&view=graph")  # nothing of the listing
    note = page.by_id("note", where).text()
    check(note == "", "%s: the note says %r" % (where, note))
    code = page.by_id("code", where)

    boxes = {}
    for box in code.classed("box"):
        start = box.attrs.get("data-block")
        found = re.search(r"translate\((-?\d+)px, (-?\d+)px\)", box.attrs.get("style") or "")
        check(found and start not in boxes, "%s: block %s has no place or is there twice" % (where, start))
        boxes[start] = (int(found[1]), int(found[2]))
        block = next((block for block in function["blocks"] if block["start"] == start), None)
        check(block, "%s: block %s is not one of the function's own" % (where, start))
        check_equal("%s, block %s" % (where, start), "instruction", shown_rows(box, where), site.rows(block))
    check_equal(where, "block", list(boxes), [block["start"] for block in function["blocks"]])

    edges = []
    for edge in code.tagged("g"):
        edges.append(tuple(edge.attrs.get("data-" + name) for name in ("from", "to", "kind")))
        paths = [path.attrs.get("d") or "" for path in edge.tagged("path")]
        check(len(paths) == 2 and all(re.match(r"M-?\d+ -?\d+\D", d) for d in paths), "%s: the line %s is %r" % (where, edges[-1], paths))
    check_equal(where, "edge", edges, [(block["start"], edge["target"], edge["kind"])
        for block in function["blocks"] for edge in block["edges"] if edge["target"] in boxes and not edge["tail_call"]])

    for start, at in (moved or {}).items():
        check(boxes[start] == at, "%s: block %s was saved at %s, but is at %s" % (where, start, at, boxes[start]))
    check(len(set(boxes.values())) == len(boxes), where + ": blocks lie upon each other")
    reset = page.by_id("reset", where)
    check(("disabled" in reset.attrs) == (not moved), where + ": \"Reset layout\" is wrong")


def save_positions(site, function, moved):
    """As the page does it."""
    state = json.loads(fetch(site.port, "/api/state")[1])["state"]
    blocks = [{"start": start, "x": x, "y": y} for start, (x, y) in moved.items()]
    body = json.dumps({"state": state, "entry": function["entry"], "blocks": blocks}).encode()
    status, text = fetch(site.port, "/api/layout", body, Origin=site.url.rstrip("/"), Content_Type="application/json", X_Holodec="1")
    check(status == 200 and json.loads(text)["only_in_memory"] is False, "saving positions: status %d, %r" % (status, text))


def check_listing(open_page, site, first=0, size=None):
    """The page of the whole program that starts with block `first`. Returns how many blocks are on one page; that is not
    known for the first one, whose link to the next page then has to fit."""
    place = "#l=" + site.listing[first]["start"]
    where = "%s %s" % (site.name, place)
    page = open_page(site.url + place)
    if size is None:
        size = len(page.by_id("code", where).classed("block")) or 1  # with none, check_page says why
    check_page(site, page, where, site.listing[first:first + size])
    links = [a.attrs.get("href") for a in page.by_id("pages", where).tagged("a")]
    want = ["#l=" + site.listing[i]["start"] for i in (first - size, first + size) if 0 <= i < len(site.listing)]
    check(links == want, "%s: links to the pages %r, not %r" % (where, links, want))
    return size


def hostile_elf():
    """An ELF for AVR with eight functions, each calls the next one, with the hostile names. The second one also
    runs into the third, which is a loop: its jump to its own start is a tail call for the second, and to an own block."""
    # 0: rcall 0x4, ret; 4: rcall 0x8, breq 0x8; 8: sbrc r24, 0, rjmp 0x8, rcall 0x10, ret; 0x10: rcall 0x14, ret;
    # 0x14: rcall 0x18, ret; 0x18: rcall 0x1c, ret; 0x1c: rcall 0x20, ret; 0x20: ret
    code = struct.pack("<17H", 0xD001, 0x9508, 0xD001, 0xF001, 0xFD80, 0xCFFE, 0xD001, 0x9508, 0xD001, 0x9508, 0xD001, 0x9508, 0xD001, 0x9508, 0xD001, 0x9508, 0x9508)
    names = b"\0"
    symbols = bytes(16)
    for addr, size, name in zip((0, 4, 8, 0x10, 0x14, 0x18, 0x1C, 0x20), (4, 4, 8, 4, 4, 4, 4, 2), HOSTILE_NAMES):
        symbols += struct.pack("<3I2BH", len(names), addr, size, 0x12, 0, 1)  # global function
        names += name.encode() + b"\0"
    at_code = 52 + 32
    at_symbols = at_code + len(code)
    at_names = at_symbols + len(symbols)
    at_sections = at_names + len(names)
    header = b"\x7fELF\1\1\1".ljust(16, b"\0") + struct.pack("<2H5I6H", 2, 83, 1, 0, 52, at_sections, 5, 52, 32, 1, 40, 4, 3)
    segment = struct.pack("<8I", 1, at_code, 0, 0, len(code), len(code), 5, 2)
    sections = bytes(40)
    sections += struct.pack("<10I", 0, 1, 6, 0, at_code, len(code), 0, 0, 2, 0)
    sections += struct.pack("<10I", 0, 2, 0, 0, at_symbols, len(symbols), 3, 1, 4, 16)
    sections += struct.pack("<10I", 0, 3, 0, 0, at_names, len(names), 0, 0, 1, 0)
    return header + segment + code + symbols + names + sections


def check_sites(open_page, pool, fibrec, media, hostile, project):
    # The two kinds of blocks: another function jumps into the middle of one of vfprintf's own.
    vfprintf = fibrec.function("vfprintf")
    listed = [block for block in fibrec.listing if vfprintf["entry"] in block["functions"]]
    check((len(vfprintf["blocks"]), len(listed)) == (2, 3), "vfprintf has %d own blocks and %d in the listing, not 2 and 3" % (len(vfprintf["blocks"]), len(listed)))
    check([f["name"] for f in hostile.functions] == list(HOSTILE_NAMES), "holodec does not find the hostile names")

    second = hostile.functions[1]["blocks"]
    own = {block["start"] for block in second}
    check(any(edge["tail_call"] and edge["target"] in own for block in second for edge in block["edges"]), "no tail call to an own block to check")

    starts = {block["start"] for block in media.listing}
    split = [f for f in media.functions if any(block["start"] not in starts for block in f["blocks"])]
    largest = max(media.functions, key=lambda f: sum(block["instructions"] for block in f["blocks"]))
    chosen = {f["entry"]: f for f in [largest, media.functions[-1], *split]}

    sites = (fibrec, media, hostile)
    first = [pool.submit(check_listing, open_page, site) for site in sites]
    rest = [pool.submit(check_function, open_page, fibrec, fibrec.functions[0], "")]
    for site, functions in ((fibrec, [vfprintf]), (media, chosen.values()), (hostile, hostile.functions)):
        rest += [pool.submit(check_function, open_page, site, f) for f in functions]
    most = max(media.functions, key=lambda f: len(f["blocks"]))
    for site, functions in ((fibrec, [vfprintf, fibrec.function("__ultoa_invert")]), (media, [largest, most]), (hostile, hostile.functions)):
        rest += [pool.submit(check_graph, open_page, site, f) for f in functions]
    fibonacci = project.function("fibonacci")
    moved = {"0x0054": (-321, 77), "0x005e": (400, -50)}
    save_positions(project, fibonacci, moved)
    rest.append(pool.submit(check_graph, open_page, project, fibonacci, moved))
    for site, result in zip(sites, first):
        size = result.result()
        rest += [pool.submit(check_listing, open_page, site, at, size) for at in range(size, len(site.listing), size)]
    for result in rest:
        result.result()
    return len(first) + len(rest)


def remove(folder):
    """Windows keeps files of a process for a moment after its end."""
    for _ in range(50):
        shutil.rmtree(folder, ignore_errors=True)
        if not os.path.exists(folder):
            return
        time.sleep(0.2)
    print("check_page.py: could not remove " + folder, file=sys.stderr)


def main():
    program, holodec = map(os.path.abspath, sys.argv[1:])
    browser = find_browser()
    if not browser:
        check(not os.environ.get("CI"), "no Chrome or Edge found")
        print("no Chrome or Edge found, so the website was NOT checked in a browser")
        return
    started = time.monotonic()
    folder = tempfile.mkdtemp(prefix="holodec_check_page_")
    sites = []
    pool = ThreadPoolExecutor(AT_ONCE)
    try:
        path = os.path.join(folder, "hostile.elf")
        with open(path, "wb") as file:
            file.write(hostile_elf())
        copy = os.path.join(folder, "copy.elf")
        shutil.copyfile("workingdir/fibrec.elf", copy)
        done = subprocess.run([holodec, copy, "-save"], capture_output=True, timeout=LIMIT)  # makes copy.elf.holodec, which is used from now on
        check(done.returncode == 0, "holodec -save: %r" % done.stderr)
        for binary in ("workingdir/fibrec.elf", "workingdir/media_unit_fw.hex", path, copy):
            sites.append(Site(program, holodec, binary))
        pages = check_sites(lambda url: browse(browser, folder, url), pool, *sites)
        for site in sites:
            check(site.server.poll() is None, "%s: the server has ended by itself" % site.name)
            site.server.kill()
            error = site.server.communicate(timeout=LIMIT)[1]
            check(not error, "%s: the server wrote to stderr: %r" % (site.name, error))
    finally:
        pool.shutdown(cancel_futures=True)
        for site in sites:
            if site.server.poll() is None:
                site.server.kill()
                site.server.wait(LIMIT)
        remove(folder)
    print("%d pages are right in %s, %.1f seconds" % (pages, os.path.basename(browser), time.monotonic() - started))


if __name__ == "__main__":
    main()
