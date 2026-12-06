#!/usr/bin/env python3
"""Run a command on a pseudo-terminal, log everything it prints, and answer its questions.

  ptydrive.py --log FILE [--ctl FIFO] [--rule 'REGEX=>RESPONSE']... [--until REGEX]
              [--timeout SECS] [--linger SECS] [--delay SECS] -- command args...

* every byte the command prints goes to FILE (appended, flushed at once);
* a line written to FIFO is typed into the command's terminal (the line "^C" sends Ctrl-C);
* each --rule types RESPONSE (plus Enter) --delay seconds after REGEX matches output not yet
  matched (Tornect ignores an answer typed less than a second after its question);
* --until: once REGEX has appeared, wait --linger seconds, then end the command with Ctrl-C;
* --timeout: end the command with Ctrl-C after SECS seconds (0 = never).
SIGTERM or SIGINT to this script is passed on as Ctrl-C, so the command can say goodbye.
"""
import argparse
import errno
import os
import pty
import re
import select
import signal
import sys
import time


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--ctl")
    ap.add_argument("--rule", action="append", default=[])
    ap.add_argument("--until")
    ap.add_argument("--timeout", type=float, default=0.0)
    ap.add_argument("--linger", type=float, default=2.0)
    ap.add_argument("--delay", type=float, default=1.6)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    if not cmd:
        ap.error("no command")
    rules = []
    for r in a.rule:
        pat, _, resp = r.partition("=>")
        rules.append([re.compile(pat), resp, 0])
    until = re.compile(a.until) if a.until else None

    pid, master = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    log = open(a.log, "ab", buffering=0)
    ctl = None
    if a.ctl:
        if not os.path.exists(a.ctl):
            os.mkfifo(a.ctl, 0o600)
        ctl = os.open(a.ctl, os.O_RDONLY | os.O_NONBLOCK)
    stop = {"at": None}

    def ask_stop(*_):
        if stop["at"] is None:
            stop["at"] = time.monotonic()

    signal.signal(signal.SIGTERM, ask_stop)
    signal.signal(signal.SIGINT, ask_stop)
    start = time.monotonic()
    text = ""
    until_seen = None
    interrupted = None
    status = None
    ctl_buf = b""
    pending = []  # (due time, bytes): answers of rules, typed after --delay
    while True:
        now = time.monotonic()
        if stop["at"] is None:
            if a.timeout and now - start > a.timeout:
                stop["at"] = now
            if until_seen is not None and now - until_seen > a.linger:
                stop["at"] = now
        if stop["at"] is not None and interrupted is None:
            try:
                os.write(master, b"\x03")
            except OSError:
                pass
            interrupted = now
        if interrupted is not None and now - interrupted > 15:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        while pending and pending[0][0] <= now:
            _, answer = pending.pop(0)
            try:
                os.write(master, answer + b"\n")
            except OSError:
                pass
            log.write(b"\n[ptydrive answered: " + answer + b"]\n")
        fds = [master] + ([ctl] if ctl is not None else [])
        try:
            ready, _, _ = select.select(fds, [], [], 0.5)
        except InterruptedError:
            continue
        if ctl is not None and ctl in ready:
            try:
                data = os.read(ctl, 4096)
            except BlockingIOError:
                data = b""
            if data:
                ctl_buf += data
                while b"\n" in ctl_buf:
                    line, ctl_buf = ctl_buf.split(b"\n", 1)
                    if line.strip() == b"^C":
                        os.write(master, b"\x03")
                    else:
                        os.write(master, line + b"\n")
                    log.write(b"\n[ptydrive typed: " + line + b"]\n")
            else:
                # Every writer closed: reopen so the next writer is seen.
                os.close(ctl)
                ctl = os.open(a.ctl, os.O_RDONLY | os.O_NONBLOCK)
        if master in ready:
            try:
                data = os.read(master, 65536)
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
                data = b""
            if not data:
                break
            log.write(data)
            text += data.decode("utf-8", "replace")
            for rule in rules:
                m = rule[0].search(text, rule[2])
                if m:
                    rule[2] = m.end()
                    pending.append((time.monotonic() + a.delay, rule[1].encode()))
            if until is not None and until_seen is None and until.search(text):
                until_seen = time.monotonic()
        done, st = os.waitpid(pid, os.WNOHANG)
        if done:
            status = st
            try:
                while True:
                    r, _, _ = select.select([master], [], [], 0.2)
                    if not r:
                        break
                    data = os.read(master, 65536)
                    if not data:
                        break
                    log.write(data)
            except OSError:
                pass
            break
    if status is None:
        _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    log.write(f"\n[ptydrive: the command ended with status {code}]\n".encode())
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main())
