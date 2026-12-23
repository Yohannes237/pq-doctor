#!/usr/bin/env python3
"""Type and run real commands, and print the session as an asciicast v2."""
import json, os, pathlib, pty, subprocess, sys, tempfile, time

COLS, ROWS = 92, 19
SESSION = [
    ("# TLS to this server fails. OpenSSL does not say why.", 0.6),
    ("openssl s_client -brief -connect 10.0.4.2:443 </dev/null", 1.8),
    ("# Why, and where on the path?", 0.6),
    ("pq-doctor 10.0.4.2", 6),
]
tool = str(pathlib.Path(sys.argv[1]).resolve())
bindir = tempfile.mkdtemp()
os.symlink(tool, bindir + "/pq-doctor")
env = os.environ | {"PATH": bindir + ":" + os.environ["PATH"], "TERM": "xterm-256color"}
start = time.monotonic()


def out(text):
    print(json.dumps([round(time.monotonic() - start, 3), "o", text]), flush=True)


def run(cmd):
    master, slave = pty.openpty()
    p = subprocess.Popen(["sh", "-c", cmd], stdin=slave, stdout=slave, stderr=slave, env=env)
    os.close(slave)
    while True:
        try:
            data = os.read(master, 4096)
        except OSError:                         # the command closed the terminal
            break
        if not data:
            break
        out(data.decode())
    p.wait()


print(json.dumps({"version": 2, "width": COLS, "height": ROWS}))
for cmd, pause in SESSION:
    comment = cmd.startswith("#")
    out("\x1b[36m" if comment else "\x1b[1;32m$\x1b[0m ")
    time.sleep(0.4)
    for ch in cmd:
        out(ch)
        time.sleep(0.03)
    out("\x1b[0m\r\n")
    if not comment:
        run(cmd)
    time.sleep(pause)
    if not comment:
        out("\r\n")
