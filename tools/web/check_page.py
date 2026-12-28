"""Checks what a browser shows of the website against the JSON export: check_page.py <holodec-web> <holodec>

Opens pages in Chrome or Edge without a window and reads them after their scripts have run. Stops with the first check
that fails. Without a browser it checks nothing, which is an error in CI. Run it in the root of the repository. Its files
are in a new folder for temporary files, which it removes.

It reads elements and their attributes, not what they look like: it sees that something has the attribute "hidden", but
not that a style sheet hides it. The view of the SSA form is also used, with clicks and keys, see use_views and the others.
"""
import contextlib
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

import devtools
from smoke import LIMIT, check, fetch, read_address

AT_ONCE = 4  # pages in one browser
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


@contextlib.contextmanager
def running_browser(browser, folder):
    """The port of a browser, for devtools.Tab. It is ended afterwards."""
    profile = tempfile.mkdtemp(prefix="profile_", dir=folder)
    command = [
        browser, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-sync",
        "--disable-background-networking", "--disable-component-update",
        "--do-not-de-elevate",  # an administrator's browser would start itself again, and could not be ended
        "--user-data-dir=" + profile, "--remote-debugging-port=0", "about:blank",
    ]
    env = {**os.environ, "TEMP": folder, "TMP": folder, "TMPDIR": folder}  # it leaves files there, too
    with tempfile.TemporaryFile(dir=folder) as log:
        process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=POSIX)
        try:
            yield devtools.port_of(profile)
        except (devtools.Failed, OSError) as error:
            log.seek(0)
            check(False, "%s; exit code of the browser %s, its output: %s" % (error, process.poll(), log.read().decode("utf-8", "replace")[-2000:]))
        finally:
            end_tree(process)
            process.wait(LIMIT)


def browse(port, url):
    """The page as a tree, after 5 seconds of its own clock, so a slow computer changes nothing. It has a tab of its own."""
    tab = None
    try:
        tab = devtools.Tab(port, new=True)
        text = tab.load(url, 5000)
    except (devtools.Failed, OSError) as error:
        raise devtools.Failed("%s: %s" % (url, error)) from error
    finally:
        if tab:
            tab.close()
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
        self.name, self.binary = os.path.basename(binary), binary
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
            goes = block["calls"] + [block.get("through")] + [edge["target"] for edge in block["edges"] if edge["kind"] in ("Jump", "Branch")]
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


def check_way(section, block, where):
    """What the page says of a block that ends with a jump through shared code, and of code that is only there for that."""
    text = "".join(p.text() for p in section.classed("next"))
    way = re.findall("runs through the shared code at (0x[0-9a-f]+|[^;]+)", text)
    check(len(way) == ("through" in block), "%s: a jump through %s says %r" % (where, block.get("through"), text))
    if way and way[0].startswith("0x"):
        check(way[0] == block["through"], "%s: it goes through %s, not %s" % (where, way[0], block["through"]))
    ends = block["edges"] or block["calls"] or block["is_return"] or block["indirect"] or block["lift_failed"]
    check(("has no targets" in text) == (not ends), "%s: it says %r" % (where, text))
    if "functions" in block:  # one of the listing
        nobody = not block["functions"]
        check(("in no function" in "".join(h3.text() for h3 in section.tagged("h3"))) == nobody, where + ": the functions of the block are wrong")
        check(("where the jump to here says" in text) == (block["indirect"] and block.get("run_through", False)), "%s: it says %r" % (where, text))


def check_equal(where, what, got, want):
    """Names the first difference of two lists."""
    for i, (a, b) in enumerate(zip(got, want)):
        check(a == b, "%s: %s %d is %r, not %r" % (where, what, i, a, b))
    check(len(got) == len(want), "%s: %d %ss, not %d" % (where, len(got), what, len(want)))


def check_page(site, page, where, blocks, view=""):
    """What every page has to show, and these blocks if there is a list. `view`: what the links to functions have after the entry."""
    message = page.by_id("message", where).text()
    check(message == "", "%s: the page says %r" % (where, message))
    check(len(page.tagged("script")) == 1 and not page.tagged("img"), where + ": text has become markup")

    page.by_id("title", where)
    page.by_id("pages", where)
    items = page.by_id("functions", where).all(lambda node: "data-entry" in node.attrs and "hidden" not in node.attrs)
    shown = [(item.attrs["data-entry"], "".join(b.text() for b in item.tagged("b")), item.attrs.get("href")) for item in items]
    check_equal(where, "function", shown, [(f["entry"], site.label(f), "#f=" + f["entry"] + view) for f in site.functions])

    if blocks is None:
        return
    sections = page.by_id("code", where).classed("block")
    shown = [shown_rows(section, where) for section in sections]
    for section, block in zip(sections, blocks):
        check_way(section, block, "%s, block %s" % (where, block["start"]))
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
        check_way(box, block, "%s, block %s" % (where, start))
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


def ssa_form(site, function, complete=False):
    status, text = fetch(site.port, "/api/ssa?entry=" + function["entry"] + ("&detail=complete" if complete else ""))
    check(status == 200, "/api/ssa: status %d" % status)
    return json.loads(text)["ssa"]


def ssa_place(function, complete=False, at=None):
    return "#f=" + function["entry"] + ("&i=" + at if at else "") + ("&all=1" if complete else "") + "&view=ssa"


def check_ssa(open_page, site, function, complete=False):
    """The SSA form: every line, and in it every name of a value and every link to another block."""
    place = ssa_place(function, complete)
    where = "%s %s" % (site.name, place)
    form = ssa_form(site, function, complete)
    page = open_page(site.url + place)
    check_page(site, page, where, None, "&all=1&view=ssa" if complete else "&view=ssa")
    code = page.by_id("code", where)
    check(page.by_id("all", where).attrs.get("aria-pressed") == str(complete).lower(), where + ": the switch for the complete text is wrong")
    ir = page.all(lambda node: node.attrs.get("id") == "ir")[0]
    check("hidden" in ir.parent.attrs, where + ": the switch for the IR is shown")

    sections = code.classed("block")
    check(len(sections) == len(form["blocks"]), "%s: %d blocks, not %d" % (where, len(sections), len(form["blocks"])))
    named = 0
    for block, section in zip(form["blocks"], sections):
        here = "%s, b%d" % (where, block["number"])
        lines = [(None, section.tagged("h3")[0])]
        for row in section.classed("ins"):
            button, text = [child for child in row.children if isinstance(child, Node)]
            addr = row.attrs.get("data-addr")
            check(button.text() == (addr or "")[2:], "%s: the address in the row of %s is %r" % (here, addr, button.text()))
            lines.append((addr, text))
        check_equal(here, "jump", [row.attrs.get("data-site") for row in section.classed("ins")], [line.get("site") for line in block["lines"][1:]])
        check_equal(here, "line", [(addr, text.text()) for addr, text in lines],
            [(line["addr"], "".join(piece if isinstance(piece, str) else piece["text"] for piece in line["pieces"])) for line in block["lines"]])
        for at, ((_, text), line) in enumerate(zip(lines, block["lines"])):
            values = [(value.text(), int(value.attrs["data-value"]), "defined" in value.attrs["class"].split()) for value in text.classed("value")]
            want = []
            for piece in line["pieces"]:
                if "value" in piece and not isinstance(piece, str):
                    first = piece["value"] not in [value for _, value, _ in want]
                    want.append((piece["text"], piece["value"], first and form["values"][piece["value"]]["defined"] == {"block": block["number"], "line": at}))
            check_equal(here + ", line %d" % at, "value", values, want)
            named += len(values)
            links = [(a.text(), a.attrs.get("data-goal")) for a in text.tagged("a")]
            check_equal(here + ", line %d" % at, "link", links, [(piece["text"], "%d 1" % piece["block"])
                for piece in line["pieces"][at == 0:] if not isinstance(piece, str) and "block" in piece])  # the head starts with its own name
    # A jump through shared code has all of that code in its line, and nothing else has.
    code = {block["addr"]: block for block in form["blocks"] if block["kind"] == "Code"}
    for block in function["blocks"]:
        ways = [line["op"]["through"] for line in code[block["start"]]["lines"] if "through" in (line.get("op") or {})]
        check(ways == ([block["through"]] if "through" in block else []), "%s, block %s: the form goes through %r" % (where, block["start"], ways))
    # `uses` leaves out the definition.
    check(named == sum(value["uses"] + (value["defined"] is not None) for value in form["values"]), "%s: %d names of values" % (where, named))


def expected_rows(function, form, instructions):
    """For every instruction of the function the block and the line that is selected for it in the SSA form: its own first
    one, or that of the nearest instruction before it in its block that has one, or the first of the block."""
    code = {block["addr"]: block for block in form["blocks"] if block["kind"] == "Code"}
    rows = {}
    for block in function["blocks"]:
        ssa = code[block["start"]]
        row = (ssa["number"], 1)
        at = int(block["start"], 16)
        for _ in range(block["instructions"]):
            addr = "0x%04x" % at
            row = next(((ssa["number"], i) for i, line in enumerate(ssa["lines"]) if line["addr"] == addr), row)
            rows[addr] = row
            at += instructions[addr]["size"]
    return rows


# In the page: the block and the line of a row, and what is marked.
IN_PAGE = """
window.at = row => row && [Number(row.closest('.block').dataset.number), [...row.parentElement.querySelectorAll('.ins')].indexOf(row) + 1];
window.chosen = () => at(document.querySelector('.ins[aria-current]'));
window.focused = () => at(document.activeElement.closest('.ins'));
window.rowAt = (block, line) => document.querySelectorAll('.ssa .block')[block].querySelectorAll('.ins')[line - 1];
window.also = () => [...document.querySelectorAll('.ins.also')].map(at);
window.marked = () => [...document.querySelectorAll('.value[aria-pressed=true]')].map(value => Number(value.dataset.value));
window.beside = () => document.querySelector('#selected').textContent;
window.addrChosen = () => document.querySelector('.ins[aria-current]').dataset.addr;
// The first answer to a path that starts like this one is held back until letGo().
window.holdBack = start => {
	const ask = window.fetch;
	window.held = 0;
	const free = new Promise(done => window.letGo = done);
	window.fetch = async (path, ...rest) => {
		const answer = await ask(path, ...rest);
		if (path.startsWith(start) && held++ === 0) await free;
		return answer;
	};
	return 0;
};
// The links on the page that do not keep these switches.
window.linksWithout = (...wanted) => [...document.querySelectorAll('a[href^="#"]')].map(a => a.getAttribute('href'))
	.filter(href => ['ir', 'all'].some(name => new URLSearchParams(href.slice(1)).has(name) !== wanted.includes(name)));
window.pressed = () => ['ir', 'all'].filter(name => document.querySelector('#' + name).ariaPressed === 'true');
"""


class User:
    """Uses the page of one site."""

    def __init__(self, tab, site):
        self.tab, self.site, self.where = tab, site, site.name

    def open(self, place):
        self.where = "%s %s" % (self.site.name, place)
        self.tab.open(self.site.url + place)
        self.tab.run(IN_PAGE)
        self.settled()

    def settled(self):
        """The view that the address says is there. The whole program has only one."""
        self.tab.wait("(() => { const view = new URLSearchParams(location.hash.slice(1)).get('view') ?? 'listing';"
            "return document.querySelector('#code').childElementCount > 0 && (location.hash.startsWith('#l') || document.querySelector('#view-' + view).ariaPressed === 'true'); })()")

    def expect(self, script, want, what):
        got = self.tab.run(script)
        check(got == want, "%s: %s: %s is %r, not %r" % (self.where, what, script, got, want))

    def view(self, name):
        self.tab.click("document.querySelector('#view-%s')" % name)
        self.settled()


def largest_form(media):
    """The largest function, its entry, its SSA form, the rows in that, and the address of an instruction with several."""
    largest = max(media.functions, key=lambda f: sum(block["instructions"] for block in f["blocks"]))
    form = ssa_form(media, largest)
    several = next(line["addr"] for block in form["blocks"][2:] for line in block["lines"][1:]
        if line["addr"] and sum(other["addr"] == line["addr"] for other in block["lines"]) > 2)
    return largest, largest["entry"], form, expected_rows(largest, form, media.instructions), several


def use_views(tab, media):
    largest, entry, form, rows, several = largest_form(media)
    blocks = form["blocks"]
    user = User(tab, media)

    # The selected instruction stays the same in all three views, also if no line comes from it.
    own = {line["addr"] for block in blocks for line in block["lines"]}
    without = next(addr for addr in rows if addr not in own and rows[addr] != (0, 1))
    starts = {block["start"] for block in largest["blocks"]}
    no_start = next(addr for addr in rows if addr not in own and addr in starts)
    for addr in (several, without, no_start):
        user.open("#f=%s&i=%s&ir=1" % (entry, addr))
        user.view("ssa")
        user.expect("chosen()", list(rows[addr]), "the row of " + addr)
        block, line = rows[addr]
        chosen = blocks[block]["lines"][line]["addr"]
        user.expect("also()", [[b["number"], i] for b in blocks for i, l in enumerate(b["lines"]) if chosen and l["addr"] == chosen and (b["number"], i) != (block, line)], "the other rows of " + addr)
        user.expect("beside().includes(%s)" % json.dumps(addr + " " + media.instructions[addr]["text"]), True, "the right side")
        user.expect("beside().includes('No line comes from')", addr not in own, "the note")
        user.expect("(r => r.top >= 0 && r.bottom <= innerHeight)(document.querySelector('.ins[aria-current]').getBoundingClientRect())", True, "in sight")
        user.expect("location.hash", "#f=%s&i=%s&ir=1&view=ssa" % (entry, addr), "the address")
        user.view("graph")
        user.expect("document.querySelector('.ins[aria-current]').dataset.addr", addr, "the row in the graph")
        user.view("ssa")
        user.view("listing")
        user.expect("document.querySelector('.ins[aria-current]').dataset.addr", addr, "the row in the listing")
        user.expect("document.querySelectorAll('.ir').length > 0 && document.querySelector('#ir').ariaPressed", "true", "the switch for the IR")


def use_marks(tab, media):
    largest, entry, form, rows, _ = largest_form(media)
    values, blocks = form["values"], form["blocks"]
    user = User(tab, media)

    # Marking by mouse: the definition and all uses, until the next click or Escape.
    phi = next(i for i, value in enumerate(values) if value["kind"] == "Phi" and value["uses"] > 1)
    made = next(i for i, value in enumerate(values) if value["kind"] == "Op" and value["uses"] > 2)
    constant = next(i for i, value in enumerate(values) if value["kind"] == "Const" and value["uses"] > 1)
    user.open(ssa_place(largest))
    for value in (phi, made, constant):
        info = values[value]
        mine = "[...document.querySelectorAll('.value')].filter(value => value.dataset.value === '%d')" % value
        tab.click(mine + ".at(-1)")
        user.expect("marked()", [value] * (info["uses"] + (info["defined"] is not None)), "marked by a click")
        user.expect("document.activeElement === %s.at(-1)" % mine, True, "the focus")
        user.expect("document.querySelector('#selected code').textContent", info["name"], "the name on the right")
        for text in ["%d bit" % info["bits"], "%d time" % info["uses"], *info["instructions"]]:
            user.expect("beside().includes(%s)" % json.dumps(text), True, "the right side")
        user.expect("[...document.querySelectorAll('#selected .long a')].map(a => a.getAttribute('href'))",
            ["#f=%s&i=%s" % (entry, addr) for addr in info["instructions"]], "links to the instructions")
        check("undefined" not in tab.run("beside()") and "null" not in tab.run("beside()"), user.where + ": the right side has " + tab.run("beside()"))
        user.expect("/%s/.test(location.href)" % "value|mark", False, "the address")
    tab.click(mine + ".at(-1)")
    user.expect("marked()", [], "marked after a second click")
    tab.click(mine + ".at(-1)")
    tab.click("rowAt(0, 1).querySelector('button')")
    user.expect("marked()", [], "marked after a click on a row")
    user.expect("beside().includes('Marked')", False, "the right side")

    # The link to the definition leads there, and the mark stays. Going back comes to where it was.
    tab.click("[...document.querySelectorAll('.value')].filter(value => value.dataset.value === '%d').at(-1)" % phi)
    before = tab.run("chosen()")
    tab.run("new Promise(done => setTimeout(done, 300))")  # until the address is saved
    tab.click("document.querySelector('#selected dd a')")
    user.expect("chosen()", [values[phi]["defined"]["block"], values[phi]["defined"]["line"]], "along the link to a definition")
    user.expect("marked().length", values[phi]["uses"] + 1, "marked")
    user.expect("beside().includes('belongs to its block')", True, "the note about a phi")
    tab.run("history.back()")
    # Back at the instruction: its first line.
    addr = blocks[before[0]]["lines"][before[1]]["addr"] or blocks[before[0]]["addr"]
    tab.wait("String(chosen()) === '%d,%d'" % rows[addr])

    # Without a mouse: down, right to a name, Enter, Escape.
    user.open(ssa_place(largest))
    tab.run("document.querySelector('.ins[aria-current] button').focus()")
    all_rows = [(block["number"], i) for block in blocks for i in range(1, len(block["lines"]))]
    for key, times, row in (("ArrowDown", 40, 40), ("ArrowUp", 3, 37), ("End", 1, -1), ("Home", 1, 0), ("ArrowDown", 1, 1)):
        tab.press(key, times)
        user.expect("[chosen(), focused()]", [list(all_rows[row])] * 2, "after %d times %s" % (times, key))
    block, line = all_rows[1]
    names = [piece for piece in blocks[block]["lines"][line]["pieces"] if not isinstance(piece, str)]
    tab.press("ArrowRight", 2)
    user.expect("document.activeElement.textContent", names[1]["text"], "the second name")
    for key in ("Enter", " "):
        tab.press(key)
        user.expect("[...new Set(marked())]", [names[1]["value"]], "marked by a key")
        tab.press("Escape")
        user.expect("marked()", [], "marked after Escape")
        user.expect("document.activeElement.textContent", names[1]["text"], "the focus after Escape")
    tab.press("ArrowLeft", 2)
    user.expect("document.activeElement.tagName", "BUTTON", "back at the address")
    tab.press("ArrowLeft")
    user.expect("focused()", [block, line], "further to the left")

    # Escape on the right side, where the links go away with the mark.
    for link in ("#selected dd a", "#selected .long a"):
        user.open(ssa_place(largest))
        tab.click("[...document.querySelectorAll('.value')].find(value => value.dataset.value === '%d')" % made)
        tab.run("document.querySelector('%s').focus()" % link)
        tab.press("Escape")
        user.expect("marked()", [], "marked after Escape on the right side")
        user.expect("[document.activeElement.tagName, String(focused())]", ["BUTTON", tab.run("String(chosen())")], "the focus after Escape in " + link)


def use_switches(tab, media):
    largest, entry, _, _, several = largest_form(media)
    user = User(tab, media)

    # Going back over a switch that means nothing in the view: the links and the switch follow, though nothing is drawn anew.
    listed = "#f=%s&i=%s" % (entry, several)
    for switch, start, other in (("ir", listed + "&view=ssa", "listing"), ("all", listed, "ssa"), ("all", listed + "&view=graph", "ssa")):
        user.open(start)
        view = tab.run("new URLSearchParams(location.hash.slice(1)).get('view') ?? 'listing'")
        user.view(other)
        tab.click("document.querySelector('#%s')" % switch)
        tab.wait("document.querySelector('#%s').ariaPressed === 'true'" % switch)
        user.view(view)
        user.expect("[linksWithout('%s'), pressed()]" % switch, [[], [switch]], "with the switch " + switch)
        tab.run("document.querySelector('#code').firstElementChild.id = 'same'")
        tab.run("history.go(-2)")
        tab.wait("location.hash === %s" % json.dumps(start))
        tab.run("new Promise(done => setTimeout(done, 300))")
        user.expect("[linksWithout(), pressed(), addrChosen()]", [[], [], several], "back before the switch " + switch)
        user.expect("document.querySelector('#same') !== null", True, "not drawn anew")
    # The same for the view, where there is no choice of one.
    for start in ("#l=" + media.listing[0]["start"], "#f=0xfff1"):
        user.where = "%s %s" % (media.name, start)
        tab.open(media.url + start + "&view=ssa")
        tab.wait("document.querySelector('#functions a[data-entry]') && document.querySelector('#code').childElementCount > 0")
        tab.run("location.hash = %s" % json.dumps(start + "&view=graph"))
        tab.run("new Promise(done => setTimeout(done, 300))")
        user.expect("document.querySelector('#functions a[data-entry]').hash.endsWith('&view=graph')", True, "links to functions")

    # Back at what is still shown: the selected line stays, though it is not the first one of its instruction. A link to the
    # same address leads to the first one.
    other = next(f["entry"] for f in media.functions if f["entry"] != entry)
    user.open(ssa_place(largest, at=several))
    first = tab.run("chosen()")
    tab.click("document.querySelector('.ins.also button')")
    chosen = tab.run("chosen()")
    check(chosen != first, user.where + ": no other line of the instruction was selected")
    tab.run("holdBack('/api/function?entry=%s')" % other)
    tab.click("document.querySelector('#functions a[data-entry=\"%s\"]')" % other)
    tab.wait("held > 0")
    tab.run("history.back()")
    tab.wait("location.hash === %s" % json.dumps(ssa_place(largest, at=several)))
    for when in ("before", "after"):
        tab.run("new Promise(done => setTimeout(done, 300))")
        user.expect("[chosen(), location.hash]", [chosen, ssa_place(largest, at=several)], "back %s the answer for another function" % when)
        tab.run("letGo()")
    tab.run("(() => { const a = document.createElement('a'); a.href = location.hash; document.querySelector('#about').append(a); a.click(); })()")
    user.expect("chosen()", first, "along a link to the same address")

    # The same by a switch or a view, where the address has the instruction that was picked meanwhile. A link to it leads to
    # its first line, here too. With the IR the listing is not there already.
    start, there = "#f=%s&ir=1&view=ssa" % entry, "#f=%s&i=%s&ir=1&view=ssa" % (entry, several)
    link = "(() => { const a = document.createElement('a'); a.href = '%s'; document.querySelector('#about').append(a); a.click(); })()" % there
    complete, listing, form_view = ("document.querySelector('#%s')" % name for name in ("all", "view-listing", "view-ssa"))
    for held, leave, back, want in (
        ("/api/ssa", complete, lambda: tab.click(complete), chosen),
        ("/api/function", listing, lambda: tab.click(form_view), chosen),
        ("/api/ssa", complete, lambda: tab.run(link), first)):
        user.open(start)
        tab.run("holdBack('%s')" % held)
        tab.click(leave)
        tab.wait("held > 0")
        tab.click("rowAt(%d, %d).querySelector('button')" % tuple(first))
        tab.click("rowAt(%d, %d).querySelector('button')" % tuple(chosen))
        tab.run("new Promise(done => setTimeout(done, 300))")  # until the address is saved
        user.expect("[chosen(), new URLSearchParams(location.hash.slice(1)).get('i')]", [chosen, several], "picked while something is on its way")
        back()
        tab.wait("location.hash === '%s'" % there)
        for when in ("before", "after"):
            tab.run("new Promise(done => setTimeout(done, 300))")
            user.expect("[chosen(), location.hash]", [want, there], "back %s the answer for %s" % (when, held))
            tab.run("letGo()")

    # A row that is picked after a link in the same view, before the page hears of the new address. Going back leads to
    # where the link was.
    for view, row in (("", "document.querySelector('.ins[data-addr=\"%s\"]')" % several), ("&view=ssa", "rowAt(%d, %d)" % tuple(chosen))):
        user.open("#f=%s&i=%s%s" % (entry, entry, view))
        tab.run("(() => { location.hash = '#f=%s&i=%s%s'; %s.querySelector('button').click(); })()" % (entry, largest["blocks"][-1]["start"], view, row))
        tab.run("new Promise(done => setTimeout(done, 300))")
        user.expect("[addrChosen(), location.hash]", [several, "#f=%s&i=%s%s" % (entry, several, view)], "a row at once after a link")
        if view:
            user.expect("chosen()", chosen, "the line at once after a link")
        user.expect("(r => r.top >= 0 && r.bottom <= innerHeight)(document.querySelector('.ins[aria-current]').getBoundingClientRect())", True, "in sight")
        tab.run("history.back()")
        tab.wait("addrChosen() === '%s'" % entry)
        user.expect("location.hash", "#f=%s&i=%s%s" % (entry, entry, view), "back before the link")

    # The complete text: the same instruction at the same place, and no mark of the short text.
    user.open(ssa_place(largest, at=several))
    top = "Math.round(document.querySelector('.ins[aria-current]').getBoundingClientRect().top)"
    was = tab.run(top)
    tab.click("document.querySelector('.ins[aria-current] .value')")
    tab.click("document.querySelector('#all')")
    tab.wait("document.querySelector('#all').ariaPressed === 'true'")
    complete = ssa_form(media, largest, True)
    user.expect("chosen()", list(expected_rows(largest, complete, media.instructions)[several]), "the row in the complete text")
    check(abs(tab.run(top) - was) <= 1, user.where + ": the row has moved to %r from %r" % (tab.run(top), was))
    user.expect("location.hash", ssa_place(largest, True, several), "the address")
    user.expect("[marked().length, document.querySelectorAll('.ssa .ins').length]", [0, sum(len(b["lines"]) - 1 for b in complete["blocks"])], "the complete text")
    user.view("listing")
    user.expect("document.querySelector('#all').parentElement.hidden", True, "the switch outside of the view")
    user.expect("location.hash", ssa_place(largest, True, several).replace("&view=ssa", ""), "the address")

    # A view that comes late is not drawn over the one that is wanted by then.
    user.open("#f=" + entry)
    tab.run("window.late = window.asked = 0; window.ask = fetch; window.fetch = async (path, ...rest) => { asked += path.startsWith('/api/ssa'); const answer = await ask(path, ...rest);"
        "if (path.startsWith('/api/ssa')) { await new Promise(done => setTimeout(done, 300)); late++; } return answer; }; 0")
    tab.click("document.querySelector('#view-ssa')")
    tab.wait("asked === 1")
    tab.click("document.querySelector('#view-listing')")
    tab.wait("late === 1")
    tab.run("new Promise(done => setTimeout(done, 50))")
    user.expect("[document.querySelectorAll('.ssa').length, document.querySelector('#view-listing').ariaPressed, location.hash]", [0, "true", "#f=" + entry], "after a late answer")

    # A function without an SSA form says why, and the instruction is still selected afterwards.
    user.open("#f=%s&i=%s" % (entry, several))
    tab.run("window.ask = fetch; window.fetch = async (path, ...rest) => { const answer = await ask(path, ...rest); if (!path.startsWith('/api/ssa')) return answer;"
        "const body = await answer.json(); body.ssa = {entry: body.ssa.entry, error: 'the <b>reason</b>', blocks: null, values: null}; return new Response(JSON.stringify(body)); }; 0")
    user.view("ssa")
    user.expect("[document.querySelector('#code').innerText.includes('the <b>reason</b>'), document.querySelectorAll('.ins').length]", [True, 0], "without a form")
    user.expect("document.querySelector('#about').childElementCount > 0", True, "the right side")
    user.view("listing")
    user.expect("document.querySelector('.ins[aria-current]').dataset.addr", several, "the row in the listing")


def use_exits(tab, leaving):
    # Several blocks can start with the same instruction. The links know which.
    user = User(tab, leaving)
    blocks = ssa_form(leaving, leaving.functions[0])["blocks"]
    leaves = next(block for block in blocks if block["kind"] == "Exit")
    check(blocks[0]["addr"] == leaves["addr"] == "0x0000", "the exit does not have the address of the branch")
    user.open(ssa_place(leaving.functions[0]))
    user.expect("chosen()", [0, 1], "the entry")
    tab.click("[...document.querySelectorAll('.ssa .ins a')].find(a => a.textContent === 'b%d')" % leaves["number"])
    user.expect("[chosen(), focused()]", [[leaves["number"], 1]] * 2, "along a link to an exit")
    tab.run("history.back()")
    user.expect("[location.hash, chosen(), focused()]", [ssa_place(leaving.functions[0]), [0, 1], [0, 1]], "back from an exit")

    unread = next(function for function in leaving.functions if not function["blocks"])
    user.open(ssa_place(unread))
    user.expect("[chosen(), document.querySelector('#message').textContent, document.querySelector('#title').textContent]", [[0, 1], "", leaving.label(unread)], "a function that cannot be read")
    tab.press("Escape")
    tab.click("document.querySelector('.ssa .ins button')")
    user.expect("beside()", "", "the right side")


def use_shared_code(tab, shared, nowhere):
    # A line of shared code stands for the jump through it: that one is in the function, in every view.
    user = User(tab, shared)
    function = shared.functions[0]
    lines = [(block["number"], i, line) for block in ssa_form(shared, function)["blocks"] for i, line in enumerate(block["lines"]) if "site" in line]
    sites = sorted({line["site"] for _, _, line in lines})
    check(len(sites) == 2, "%s: jumps through shared code: %r" % (shared.name, sites))
    for number, i, line in lines:
        user.open(ssa_place(function))
        tab.click("rowAt(%d, %d).querySelector('button')" % (number, i))
        tab.run("new Promise(done => setTimeout(done, 300))")
        user.expect("[chosen(), location.hash]", [[number, i], ssa_place(function, at=line["site"])], "a line of shared code")
        user.expect("beside().includes('belongs to %s, which runs here for this jump')" % line["addr"], True, "the right side")
        user.view("listing")
        user.expect("addrChosen()", line["site"], "the row in the listing")
    # The value that is made there leads to the shared code, which only the whole program has.
    user.open(ssa_place(function))
    number, i, line = next(entry for entry in lines if entry[2]["value"] is not None)
    tab.click("rowAt(%d, %d).querySelector('.value')" % (number, i))
    user.expect("[...document.querySelectorAll('#selected .long a')].map(a => a.getAttribute('href')).includes('#l=%s&view=ssa')" % line["addr"], True, "the link to the shared code")
    # What is in no function says so, and only shared code that others run through says that, too.
    for site in (shared, nowhere):
        user = User(tab, site)
        for block in site.listing:
            if not block["functions"]:
                user.open("#l=" + block["start"])
                user.expect("[addrChosen(), beside().includes('Belongs to no function'), beside().includes('Others only run through it')]",
                    [block["start"], True, block.get("run_through", False)], "code in no function")


def save_project(holodec, file, *flags):
    done = subprocess.run([holodec, file, *flags, "-save"], capture_output=True, timeout=LIMIT)
    check(done.returncode == 0, "holodec -save: %r" % done.stderr)


# The last row with an instruction.
LAST_ROW = "[...document.querySelectorAll('.ins')].filter(row => row.dataset.addr).at(-1).querySelector('button')"


def select_while_waiting(user, place, held, begin, choose, what):
    """What is selected while something is on its way stays selected, and the address has it."""
    tab = user.tab
    user.open(place)
    tab.run("document.querySelector('#code').firstElementChild.id = 'old'; holdBack('%s')" % held)
    begin()
    tab.wait("held > 0")
    before = tab.run("addrChosen()")
    tab.click(choose)
    chosen = tab.run("addrChosen()")
    check(chosen != before, "%s: %s: nothing else was selected" % (user.where, what))
    tab.run("new Promise(done => setTimeout(done, 300))")  # until the address is saved
    user.expect("document.querySelector('#old') !== null", True, what + ", not drawn yet")
    tab.run("letGo()")
    tab.wait("!document.querySelector('#old')")
    tab.run("new Promise(done => setTimeout(done, 300))")
    user.expect("[addrChosen(), new URLSearchParams(location.hash.slice(1)).get(location.hash.startsWith('#f') ? 'i' : 'l')]", [chosen] * 2, what)


def use_changing_project(tab, project, holodec):
    save = lambda *flags: save_project(holodec, project.binary, *flags)

    # A new state of the project: the text stays where it is, and a function that is gone says so.
    user = User(tab, project)
    function = project.function("fibonacci")
    addr = function["blocks"][1]["start"]
    user.open(ssa_place(function, True, addr))
    tab.click("document.querySelector('.ins[aria-current] .value')")
    addr = tab.run("document.querySelector('.ins[aria-current]').dataset.addr")
    tab.run("document.querySelector('.ssa').id = 'old'")

    save("-returns=" + function["entry"])
    tab.wait("document.querySelector('.ssa') && !document.querySelector('#old')")
    user.expect("[location.hash, marked().length, document.querySelector('.ins[aria-current]').dataset.addr]", [ssa_place(function, True, addr), 0, addr], "after a new state")
    other = "0x%04x" % (int(function["entry"], 16) + 2)

    at_entry = "#f=%s&i=%s" % (function["entry"], function["entry"])
    whole = "#l=" + project.listing[0]["start"]
    select_while_waiting(user, at_entry + "&view=ssa", "/api/ssa", lambda: save("-entry=" + other), "[...document.querySelectorAll('.ssa .ins a')].at(-1)", "a link in a new state")
    select_while_waiting(user, at_entry + "&view=ssa", "/api/ssa", lambda: save("-forget=" + other), LAST_ROW, "a row in a new state")
    select_while_waiting(user, at_entry, "/api/function", lambda: save("-entry=" + other), LAST_ROW, "a row of the listing in a new state")
    select_while_waiting(user, whole + "&ir=1", "/api/listing?from=%s&" % project.listing[0]["start"], lambda: save("-forget=" + other), LAST_ROW, "a row of the whole program in a new state")
    select_while_waiting(user, at_entry, "/api/function", lambda: tab.click("document.querySelector('#ir')"), LAST_ROW, "a row before the IR is there")
    select_while_waiting(user, at_entry, "/api/ssa", lambda: tab.click("document.querySelector('#view-ssa')"), LAST_ROW, "a row before another view is there")

    # Both clicks before the page hears that the address has changed.
    user.open(at_entry)
    chosen = tab.run("(() => { document.querySelector('#view-ssa').click(); const button = %s; button.click(); return button.closest('.ins').dataset.addr; })()" % LAST_ROW)
    tab.wait("document.querySelector('.ssa')")
    tab.run("new Promise(done => setTimeout(done, 300))")
    user.expect("[addrChosen(), location.hash]", [chosen, ssa_place(function, at=chosen)], "a row at once after another view")

    # Going back before another function is there: what was selected meanwhile stays, and the address has it. A link leads to
    # what it says, also if that was the address before.
    elsewhere = next(f["entry"] for f in project.functions if f["entry"] != function["entry"])
    item = "document.querySelector('#functions a[data-entry=\"%s\"]')"
    for place, leave in ((at_entry, lambda: tab.run("history.back()")), ("#f=" + function["entry"], lambda: tab.click(item % function["entry"]))):
        user.open(place)
        tab.run("holdBack('/api/function?entry=%s')" % elsewhere)
        tab.click(item % elsewhere)
        tab.wait("held > 0")
        tab.click(LAST_ROW)
        chosen = tab.run("addrChosen()")
        check(chosen != function["entry"], user.where + ": nothing else was selected")
        tab.run("new Promise(done => setTimeout(done, 300))")
        user.expect("location.hash.startsWith('#f=%s')" % elsewhere, True, "on the way to another function")
        leave()
        tab.wait("location.hash.startsWith('#f=%s')" % function["entry"])
        want = [chosen, "#f=%s&i=%s" % (function["entry"], chosen)] if place == at_entry else [function["entry"], place]
        for when in ("before", "after"):
            tab.run("new Promise(done => setTimeout(done, 300))")
            user.expect("[addrChosen(), location.hash]", want, "back %s the answer for another function" % when)
            tab.run("letGo()")
    save("-entry=" + other)
    user.open("#f=" + other + "&view=ssa")
    user.expect("document.querySelectorAll('.ssa .ins').length > 0", True, "the new function")
    save("-forget=" + other)
    tab.wait("!document.querySelector('.ssa')")
    user.expect("document.querySelector('#code').textContent.includes('no function at this address')", True, "without the function")


def use_pages(tab, paged, holodec):
    # One block more on the second page of the whole program, so its last one comes to the third. The first has only vectors.
    user = User(tab, paged)
    split = next(block["start"] for block in paged.listing[101:199] if block["instructions"] > 2)
    inside = "0x%04x" % (int(split, 16) + paged.instructions[split]["size"])
    first = paged.listing[100]["start"]
    select_while_waiting(user, "#l=%s&ir=1" % first, "/api/listing?from=%s&" % first, lambda: save_project(holodec, paged.binary, "-entry=" + inside), LAST_ROW, "a row that comes to another page")
    user.expect("document.querySelector('#pages').textContent.includes('page 3 of')", True, "the next page")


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


def make_elf(code, functions):
    """An ELF for AVR with this code at 0. `functions`: address, size and name of each."""
    names = b"\0"
    symbols = bytes(16)
    for addr, size, name in functions:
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


def make_hex(code):
    text = ""
    for at in range(0, len(code), 16):
        record = bytes([len(code[at:at + 16]), 0, at, 0]) + code[at:at + 16]
        text += ":%s%02X\n" % (record.hex().upper(), -sum(record) & 0xFF)
    return (text + ":00000001FF\n").encode()


def hostile_elf():
    """Eight functions, each calls the next one, with the hostile names. The second one also runs into the third, which is
    a loop: its jump to its own start is a tail call for the second, and to an own block."""
    # 0: rcall 0x4, ret; 4: rcall 0x8, breq 0x8; 8: sbrc r24, 0, rjmp 0x8, rcall 0x10, ret; 0x10: rcall 0x14, ret;
    # 0x14: rcall 0x18, ret; 0x18: rcall 0x1c, ret; 0x1c: rcall 0x20, ret; 0x20: ret
    code = struct.pack("<17H", 0xD001, 0x9508, 0xD001, 0xF001, 0xFD80, 0xCFFE, 0xD001, 0x9508, 0xD001, 0x9508, 0xD001, 0x9508, 0xD001, 0x9508, 0xD001, 0x9508, 0x9508)
    return make_elf(code, zip((0, 4, 8, 0x10, 0x14, 0x18, 0x1C, 0x20), (4, 4, 8, 4, 4, 4, 4, 2), HOSTILE_NAMES))


def leaving_hex():
    """A branch to where no code is, so an SSA form has a block for that with the address of the branch. It also calls a
    function that cannot be read, whose SSA form has a line without any instruction."""
    return make_hex(struct.pack("<5H", 0xF421, 0xD001, 0x9508, 0xFFFF, 0xFFFF))  # 0: brne 0xa, 2: rcall 0x6, 4: ret


def shared_code():
    """One function that has two switches, both through the same code at its end."""
    # 0: cpi r24, 2, brcs 0x6, ret; 6: Z = 8 + r24, rjmp 0x30; 0x10: rjmp 0x14, rjmp 0x16; 0x14: inc r25; 0x16: lds r24, 0x100,
    # cpi r24, 2, brcs 0x20, ret; 0x20: Z = 0x15 + r24, rjmp 0x30; 0x2a: rjmp 0x2e, rjmp 0x2e; 0x2e: ret; 0x30: nop, ijmp
    return struct.pack("<26H", 0x3082, 0xF008, 0x9508, 0x2FE8, 0xE0F0, 0x5FE8, 0x4FFF, 0xC010, 0xC001, 0xC001, 0x9593, 0x9180, 0x0100,
        0x3082, 0xF008, 0x9508, 0x2FE8, 0xE0F0, 0x5EEB, 0x4FFF, 0xC003, 0xC001, 0xC000, 0x9508, 0x0000, 0x9409)


# The shared code is a function with a name, which the page has in place of the address.
def named_elf():
    return make_elf(shared_code(), [(0, 0x30, "two_switches"), (0x30, 4, "helper")])


# Two jumps for which the user says that they go nowhere, one of them through shared code. For the jump in there the user
# names a target. So that one is in no function either, but nobody runs through it.
def nowhere_hex():
    return make_hex(struct.pack("<6H", 0xF409, 0xC001, 0x9409, 0x0000, 0x9409, 0x9508))  # 0: brne 4, 2: rjmp 6, 4: ijmp, 6: nop, ijmp, 10: ret


NOWHERE = {"holodec_project": 1, "facts": [{"kind": "Jump_Targets", "subject": "code", "addr": addr, "targets": targets, "complete": True}
    for addr, targets in (("0x2", []), ("0x4", []), ("0x8", ["0xa"]))]}


def check_sites(open_page, pool, fibrec, media, hostile, project, shared, named, nowhere):
    # The two kinds of blocks: another function jumps into the middle of one of vfprintf's own.
    vfprintf = fibrec.function("vfprintf")
    listed = [block for block in fibrec.listing if vfprintf["entry"] in block["functions"]]
    check((len(vfprintf["blocks"]), len(listed)) == (2, 3), "vfprintf has %d own blocks and %d in the listing, not 2 and 3" % (len(vfprintf["blocks"]), len(listed)))
    ways = [block["through"] for block in shared.functions[0]["blocks"] if "through" in block]
    check(ways == ["0x0030"] * 2 and [block["start"] for block in shared.listing if block.get("run_through")] == ["0x0030"], "no shared code to check: %r" % ways)
    check([row[1] for block in named.functions[0]["blocks"] for row in named.rows(block)[-1:] if "through" in block] == ["rjmp helper"] * 2, "no shared code with a name to check")
    empty = [block["start"] for block in nowhere.functions[0]["blocks"] if not block["edges"]]
    check(empty == ["0x0002", "0x0004"], "no jumps without targets to check: %r" % empty)
    alone = [(block["start"], block.get("run_through", False)) for block in nowhere.listing if not block["functions"]]
    check(alone == [("0x0006", True), ("0x000a", False)], "no code outside of all functions to check: %r" % alone)
    check([f["name"] for f in hostile.functions] == list(HOSTILE_NAMES), "holodec does not find the hostile names")

    second = hostile.functions[1]["blocks"]
    own = {block["start"] for block in second}
    check(any(edge["tail_call"] and edge["target"] in own for block in second for edge in block["edges"]), "no tail call to an own block to check")

    starts = {block["start"] for block in media.listing}
    split = [f for f in media.functions if any(block["start"] not in starts for block in f["blocks"])]
    largest = max(media.functions, key=lambda f: sum(block["instructions"] for block in f["blocks"]))
    chosen = {f["entry"]: f for f in [largest, media.functions[-1], *split]}

    small = [(site, site.functions) for site in (hostile, shared, named, nowhere)]
    sites = (fibrec, media, *(site for site, _ in small))
    first = [pool.submit(check_listing, open_page, site) for site in sites]
    rest = [pool.submit(check_function, open_page, fibrec, fibrec.functions[0], "")]
    for site, functions in ((fibrec, [vfprintf]), (media, chosen.values()), *small):
        rest += [pool.submit(check_function, open_page, site, f) for f in functions]
    most = max(media.functions, key=lambda f: len(f["blocks"]))
    for site, functions in ((fibrec, [vfprintf, fibrec.function("__ultoa_invert")]), (media, [largest, most]), *small):
        rest += [pool.submit(check_graph, open_page, site, f) for f in functions]
    entered_again = next(f for f in fibrec.functions if ssa_form(fibrec, f)["blocks"][0]["kind"] == "Entry")
    for site, functions in ((fibrec, [vfprintf, entered_again]), (media, [largest, most]), *small):
        rest += [pool.submit(check_ssa, open_page, site, f, complete) for f in functions for complete in (False, True)]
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


def use_page(browser, folder, *uses):
    """Uses the page in the only tab of a new browser. Each of `uses` has the check and what it needs besides the tab."""
    with running_browser(browser, folder) as port:
        tab = devtools.Tab(port)
        try:
            tab.call("Emulation.setDeviceMetricsOverride", width=1400, height=900, deviceScaleFactor=1, mobile=False)
            for use, *args in uses:
                use(tab, *args)
        finally:
            tab.close()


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
        made = []
        for name, data in (("hostile.elf", hostile_elf()), ("leaving.hex", leaving_hex()), ("shared.hex", make_hex(shared_code())), ("named.elf", named_elf()),
                ("nowhere.hex", nowhere_hex()), ("nowhere.json", json.dumps(NOWHERE).encode())):
            made.append(os.path.join(folder, name))
            with open(made[-1], "wb") as file:
                file.write(data)
        path, branch, through, called, empty, decisions = made
        save_project(holodec, empty, "-import=" + decisions)
        copy, large = os.path.join(folder, "copy.elf"), os.path.join(folder, "large.hex")
        for source, to in (("workingdir/fibrec.elf", copy), ("workingdir/media_unit_fw.hex", large)):
            shutil.copyfile(source, to)
            done = subprocess.run([holodec, to, "-save"], capture_output=True, timeout=LIMIT)  # makes copy.elf.holodec, which is used from now on
            check(done.returncode == 0, "holodec -save: %r" % done.stderr)
        for binary in ("workingdir/fibrec.elf", "workingdir/media_unit_fw.hex", path, copy, branch, large, through, called, empty):
            sites.append(Site(program, holodec, binary))
        fibrec, media, hostile, project, leaving, paged, shared, named, nowhere = sites
        with running_browser(browser, folder) as port:
            pages = check_sites(lambda url: browse(port, url), pool, fibrec, media, hostile, project, shared, named, nowhere)
        # Only now, as this changes the project. Each has its own browser, as a tab behind another one is not used like one in front.
        uses = [pool.submit(use_page, browser, folder, *parts) for parts in (
            [(use_views, media), (use_marks, media), (use_pages, paged, holodec)],
            [(use_switches, media), (use_exits, leaving), (use_shared_code, shared, nowhere)],
            [(use_changing_project, project, holodec)])]
        for use in uses:
            use.result()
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
