#!/usr/bin/env python3
"""Runs the age CLI with a passphrase typed into a pseudo-terminal (age reads passphrases only from a TTY).
usage: age-cli.py encrypt|decrypt <passphrase> <in> <out>"""
import os, pty, sys, time

mode, pw, src, dst = sys.argv[1:5]
args = ["age", "-p", "-o", dst, src] if mode == "encrypt" else ["age", "-d", "-o", dst, src]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(args[0], args)
out = b""
answers = 2 if mode == "encrypt" else 1  # encrypt asks twice (passphrase + confirm)
while True:
    try:
        data = os.read(fd, 1024)
    except OSError:
        break
    if not data:
        break
    out += data
    if answers and b"passphrase" in out.lower():  # a prompt has appeared
        time.sleep(0.05)
        os.write(fd, pw.encode() + b"\n")
        answers -= 1
        out = b""
_, status = os.waitpid(pid, 0)
code = os.waitstatus_to_exitcode(status)
if code:
    sys.stderr.write(out.decode(errors="replace"))
sys.exit(code)
