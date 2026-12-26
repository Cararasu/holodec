"""Runs holodec-web once and asks it for something: smoke.py <holodec-web> <holodec> <binary> <its -json= export>

Stops with the first check that fails. The servers listen on a free port of 127.0.0.1 and are always ended. Run it in
the root of the repository: its files are in a new folder in build/, which it removes.
"""
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import zipfile

LIMIT = 30  # seconds for each step


def check(ok, text):
    if not ok:
        sys.exit("%s: %s" % (os.path.basename(sys.argv[0]), text))


def read_address(server):
    """The port in the first line. A server that prints none is ended after LIMIT."""
    timer = threading.Timer(LIMIT, server.kill)
    timer.start()
    line = server.stdout.readline().decode("ascii", "replace")
    timer.cancel()
    if not line:
        server.kill()
        check(False, "no address, but on stderr: %r" % server.communicate(timeout=LIMIT)[1])
    found = re.fullmatch(r"http://127\.0\.0\.1:(\d+)/\r?\n", line)
    check(found, "no address but %r" % line)
    return int(found.group(1))


def fetch(port, path, body=None, **headers):
    """The answer to a GET, or to a POST if there is a body. http.client adds the right Host if none is given."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=LIMIT)
    connection.connect()
    # The timeout above starts again with every byte, this one does not. The read then ends.
    timer = threading.Timer(LIMIT, connection.sock.shutdown, [socket.SHUT_RDWR])
    timer.start()
    try:
        connection.request("GET" if body is None else "POST", path, body, headers={name.replace("_", "-"): value for name, value in headers.items()})
        answer = connection.getresponse()
        text = answer.read()
    finally:
        timer.cancel()
        connection.close()
    check("default-src 'none'" in answer.headers.get("Content-Security-Policy", ""), path + ": no security policy")
    return answer.status, text


def check_refused_start(args, code, text):
    done = subprocess.run(args, capture_output=True, timeout=LIMIT)
    error = done.stderr.decode("utf-8", "replace")
    check(done.returncode == code, "%s: exit code %d, not %d" % (args[1:], done.returncode, code))
    check(text in error, "%s: %r is not in %r" % (args[1:], text, error))
    check(not done.stdout, "%s: printed %r" % (args[1:], done.stdout))


def check_only_loopback(port):
    """127.0.0.2 is this computer, too, so a server on all addresses would answer there."""
    try:
        socket.create_connection(("127.0.0.2", port), timeout=LIMIT).close()
    except OSError:
        return
    check(False, "the server listens on more than 127.0.0.1")


def check_answers(port, export):
    status, body = fetch(port, "/api/program")
    check(status == 200, "/api/program: status %d" % status)
    program = json.loads(body)
    want = json.loads(export)
    for function in want["functions"]:
        del function["blocks"]  # /api/program has none
    for part in ("holodec_export", "program", "warnings", "symbols", "call_graph", "functions"):
        check(program[part] == want[part], "/api/program: %s is not that of the export" % part)
    status, body = fetch(port, "/api/export")
    check(status == 200, "/api/export: status %d" % status)
    check(body == export, "/api/export is not the export")
    status, body = fetch(port, "/")
    check(status == 200 and b"<html" in body, "/: status %d" % status)

    status, _ = fetch(port, "/api/program", Origin="http://127.0.0.1:%d" % port)
    check(status == 200, "our own Origin: status %d" % status)
    for headers in ({"Host": "evil.example:%d" % port}, {"Origin": "http://evil.example"}, {"Sec_Fetch_Site": "cross-site"}):
        status, body = fetch(port, "/api/program", **headers)
        check(status == 403, "%s: status %d" % (headers, status))
        check(body == b"refused\n", "%s: got %r" % (headers, body))


def end(server):
    """Ends it like Ctrl-C does. Windows sends that to everything in this console, Ctrl-Break only to one group."""
    server.send_signal(signal.SIGINT if os.name == "posix" else signal.CTRL_BREAK_EVENT)
    _, error = server.communicate(timeout=LIMIT)
    check(server.returncode == 0, "exit code %d at the end, on stderr: %r" % (server.returncode, error))
    check(not error, "wrote to stderr: %r" % error)


def check_moved_blocks(program, holodec, binary, folder):
    """Without a project the positions stay in memory. If there is one at the end, they are in it."""
    copy = os.path.join(folder, "moved.elf")
    project = copy + ".holodec"
    shutil.copyfile(binary, copy)
    group = 0 if os.name == "posix" else subprocess.CREATE_NEW_PROCESS_GROUP
    server = subprocess.Popen([program, copy, "-port=0"], bufsize=0, stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=group)
    try:
        port = read_address(server)
        state = json.loads(fetch(port, "/api/state")[1])["state"]
        function = json.loads(fetch(port, "/api/program")[1])["functions"][0]["entry"]

        def layout():
            return json.loads(fetch(port, "/api/function?entry=" + function)[1])["layout"]

        blocks = [{"start": function, "x": 40, "y": -120}]
        body = json.dumps({"state": state, "entry": function, "blocks": blocks})
        headers = {"Content_Type": "application/json", "X_Holodec": "1"}
        status, text = fetch(port, "/api/layout", body, Origin="http://evil.example", **headers)
        check(status == 403 and text == b"refused\n", "a POST from another website: status %d, %r" % (status, text))
        check(layout()["blocks"] == [], "a POST from another website has moved a block")

        status, text = fetch(port, "/api/layout", body, Origin="http://127.0.0.1:%d" % port, **headers)
        check(status == 200 and json.loads(text)["only_in_memory"], "a POST: status %d, %r" % (status, text))
        check(layout()["blocks"] == blocks, "the block is not where it was put")
        check(os.listdir(folder) == ["moved.elf"], "holodec-web has made a file")

        # Nobody asks for the state after this, so only the end of the server can save them.
        done = subprocess.run([holodec, copy, "-save"], capture_output=True, timeout=LIMIT)
        check(done.returncode == 0, "holodec -save: %r" % done.stderr)
        with zipfile.ZipFile(project) as file:
            check("layout.json" not in file.namelist(), "the positions are in the project too early")
        end(server)
    finally:
        if server.poll() is None:
            server.kill()
            server.wait(LIMIT)
    with zipfile.ZipFile(project) as file:
        check("layout.json" in file.namelist(), "the positions were not saved at the end")
        saved = json.loads(file.read("layout.json"))
    check(saved["functions"] == [{"entry": function, "blocks": blocks}], "saved at the end: %r" % saved)

    with open(copy, "ab") as file:
        file.write(b"another build")
    check_refused_start([program, copy, "-port=0"], 1, "-replace-binary for this one (with holodec and -save)")


def main():
    program, holodec, binary, export_path = sys.argv[1:]
    program, holodec = os.path.abspath(program), os.path.abspath(holodec)
    with open(export_path, "rb") as file:
        export = file.read()

    check_refused_start([program], 2, "usage: holodec-web")
    check_refused_start([program, binary, "-save"], 2, "use holodec for that")
    check_refused_start([program, binary, "-ssa=all"], 2, "has no -ssa: use holodec for that")
    check_refused_start([program, binary, "-json=x.json"], 2, "use holodec for that")
    check_refused_start([program, binary, "-marker"], 2, "unknown option -marker")
    for port in ("", "65536", "-1", "0x50", "8_0"):
        check_refused_start([program, binary, "-port=" + port], 2, "bad port")
    check_refused_start([program, binary, "-port=0", "-project=no such file.holodec"], 1, "no such file.holodec")

    # Unbuffered, or communicate would not see what comes together with the address.
    server = subprocess.Popen([program, binary, "-port=0"], bufsize=0, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        port = read_address(server)
        check_only_loopback(port)
        check_answers(port, export)
        check_refused_start([program, binary, "-port=%d" % port], 1, "port %d is in use" % port)
        if os.name == "posix":
            server.send_signal(signal.SIGINT)
        else:
            server.kill()  # by its process id: Ctrl-C would go to everything in this console
        out, error = server.communicate(timeout=LIMIT)
        check(not out, "printed more than the address: %r" % out)
        check(not error, "wrote to stderr: %r" % error)
        if os.name == "posix":
            check(server.returncode == 0, "exit code %d after SIGINT" % server.returncode)
    finally:
        if server.poll() is None:
            server.kill()
            server.wait(LIMIT)
    with tempfile.TemporaryDirectory(prefix="smoke_web_", dir="build") as folder:
        check_moved_blocks(program, holodec, binary, folder)
    print("holodec-web answered on port %d and has ended" % port)


if __name__ == "__main__":
    main()
