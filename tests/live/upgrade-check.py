#!/usr/bin/env python3
"""Live upgrade and mixed-version check for Tornect (two binaries, real Tor).

  python3 -I upgrade-check.py OLD_BIN NEW_BIN        (normally through upgrade-check.sh)

OLD_BIN is the published release, NEW_BIN the candidate. Every tornect runs on a pseudo-terminal
through ptydrive.py (beside this file); this script reads their logs and types every answer
itself, so it can compare the pairing codes the two sides print before it answers `yes`.

Steps (each prints `PASS <step>: ...`, `FAIL <step>: ...` or `SKIPPED <step>: ...`):
  1  OLD host H + OLD viewer V: pairing (codes compared), session, media; ids; state hashes
  2  unattended grant with OLD on H (SKIPPED when the OS re-authentication cannot be answered)
  3  NEW on the same homes: id, doctor, devices, config, unattended status; host reachable under
     the same ID; V gets a session without a new pairing; media; error search; state diff
  4  mixed: NEW viewer -> OLD host, OLD viewer -> NEW host (paired homes, no new pairing)
  5  NEW host ends mid-session: NEW viewer, then OLD viewer; what the viewer prints, how long
  6  first pairing across versions: fresh OLD viewer -> NEW host; fresh NEW viewer -> fresh OLD host

Homes:  <repo>/target/tornect-test/upg3-<run>-{h,v,v2,h2,v3}
Logs:   <repo>/target/tmp/logs/upg3-<run>-*.log (+ -summary.log, -snap/, -diff-*.txt)
Exit:   0 when no step failed (SKIPPED is not a failure), 1 otherwise, 2 on a usage error.
"""
import atexit
import datetime
import difflib
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PTYDRIVE = os.path.join(HERE, "ptydrive.py")
TEST_DIR = os.environ.get("UPG3_TEST_DIR", os.path.join(REPO, "target", "tornect-test"))
LOG_DIR = os.environ.get("UPG3_LOG_DIR", os.path.join(REPO, "target", "tmp", "logs"))
LOG_FILTER = os.environ.get("UPG3_LOG_FILTER", "warn")
MEDIA_SECS = float(os.environ.get("UPG3_MEDIA_SECS", "20"))
REACH_TIMEOUT = 300.0  # REACHABLE within 5 minutes
VIEWER_TIMEOUT = 480.0  # one connect attempt, bootstrap to the end of the session
RETRY_PAUSE = 60.0
ANSWER_DELAY = 1.6  # Tornect ignores an answer typed less than 1 s after its question
# `tornect doctor` explains its log file in two sentences that name warnings and errors (since
# v0.1.0-slice.3): explanation, not the report of a problem, so step 3's search passes them over.
DOCTOR_EXPLAINS = ("  it holds Tornect's own lines", "  the fields of Tornect's lines")
TEST_PASSWORD = "upg3 quiet lantern river 4719 bramble"  # a test-only grant password

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[=>]")
ONION = re.compile(r"\b([a-z2-7]{56})(\.onion)?\b")
DEVID = re.compile(r"\b([a-z2-7]{52})\b")
CODE = r"(\d[\d -]{4,9}\d)"

RUN = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
PROCS = []
RESULTS = []  # (status, step, text)
OUT = None


def short(text):
    """IDs shortened to their first 8 characters in everything printed."""
    text = ONION.sub(lambda m: m.group(1)[:8] + "…", text)
    return DEVID.sub(lambda m: m.group(1)[:8] + "…", text)


def say(line=""):
    line = short(line)
    print(line, flush=True)
    if OUT:
        OUT.write(line + "\n")
        OUT.flush()


def result(status, step, text):
    RESULTS.append((status, step, text))
    say(f"{status} {step}: {text}")


def digits(code):
    return re.sub(r"\D", "", code or "")


def child_env():
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("TORNECT_"):
            del env[k]  # no TORNECT_HOME/LOG/EVIDENCE/DEV_REAUTH leaking in
    env["TMPDIR"] = os.path.join(REPO, "target", "tmp")
    return env


class Proc:
    """One tornect on a pty (through ptydrive) with a control FIFO."""

    def __init__(self, name, binary, home, args, timeout=0):
        self.name = name
        self.log = os.path.join(LOG_DIR, f"upg3-{RUN}-{name}.log")
        self.fifo = os.path.join(LOG_DIR, f"upg3-{RUN}-{name}.ctl")
        n = 1
        while os.path.exists(self.log):
            n += 1
            self.log = os.path.join(LOG_DIR, f"upg3-{RUN}-{name}-{n}.log")
            self.fifo = os.path.join(LOG_DIR, f"upg3-{RUN}-{name}-{n}.ctl")
        self.cmd = [binary, "--home", home, "--evidence", "--log", LOG_FILTER] + list(args)
        open(self.log, "w").close()
        os.mkfifo(self.fifo, 0o600)
        drive = [sys.executable, "-I", PTYDRIVE, "--log", self.log, "--ctl", self.fifo,
                 "--delay", str(ANSWER_DELAY), "--timeout", str(timeout), "--"] + self.cmd
        self.started = time.monotonic()
        self.p = subprocess.Popen(drive, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, env=child_env(),
                                  start_new_session=True)
        self.ended_at = None
        PROCS.append(self)
        say(f"  [{time.strftime('%H:%M:%S')}] started {name}: {os.path.basename(binary)} "
            f"{' '.join(args)}  (log {os.path.basename(self.log)})")

    def text(self):
        with open(self.log, "rb") as f:
            raw = f.read().decode("utf-8", "replace")
        return ANSI.sub("", raw).replace("\r", "")

    def alive(self):
        if self.p.poll() is None:
            return True
        if self.ended_at is None:
            self.ended_at = time.monotonic()
        return False

    def exit_status(self):
        m = re.findall(r"\[ptydrive: the command ended with status (-?\d+)\]", self.text())
        return int(m[-1]) if m else None

    def send(self, line):
        deadline = time.monotonic() + 5
        while True:
            try:
                fd = os.open(self.fifo, os.O_WRONLY | os.O_NONBLOCK)
                break
            except OSError:
                if time.monotonic() > deadline or not self.alive():
                    say(f"  ! could not type into {self.name} (no reader)")
                    return False
                time.sleep(0.2)
        try:
            os.write(fd, (line + "\n").encode())
        finally:
            os.close(fd)
        return True

    def wait(self, secs):
        end = time.monotonic() + secs
        while time.monotonic() < end:
            if not self.alive():
                return True
            time.sleep(0.3)
        return not self.alive()

    def stop(self, grace=40.0):
        """Ctrl-C through the FIFO; then SIGTERM to ptydrive (another Ctrl-C, SIGKILL 15 s on)."""
        if not self.alive():
            return "already ended"
        self.send("^C")
        if self.wait(grace):
            return f"ended after Ctrl-C ({self.exit_status()})"
        self.p.send_signal(signal.SIGTERM)
        if self.wait(25):
            return f"ended only after ptydrive's own Ctrl-C/SIGKILL ({self.exit_status()})"
        os.killpg(self.p.pid, signal.SIGKILL)
        self.p.wait()
        return "KILLED (did not end)"

    def cleanup(self):
        try:
            os.unlink(self.fifo)
        except OSError:
            pass


def stop_all():
    for p in PROCS:
        if p.alive():
            say(f"  cleanup: {p.name}: {p.stop()}")
        p.cleanup()


def run_plain(binary, home, args, name, timeout=120):
    """A short command, captured (no pty)."""
    log = os.path.join(LOG_DIR, f"upg3-{RUN}-{name}.log")
    cmd = [binary, "--home", home, "--log", LOG_FILTER] + list(args)
    try:
        cp = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=timeout, env=child_env())
        out = cp.stdout.decode("utf-8", "replace")
        err = cp.stderr.decode("utf-8", "replace")
        code = cp.returncode
    except subprocess.TimeoutExpired:
        out, err, code = "", "TIMEOUT", -999
    with open(log, "w") as f:
        f.write(f"$ {' '.join(cmd)}\n[exit {code}]\n--- stdout\n{out}--- stderr\n{err}")
    return code, out, err, os.path.basename(log)


# ---------------------------------------------------------------- state files

def snapshot(homes, tag):
    """sha256 of every file under each home outside Arti's directories; text copies for diffs."""
    snap = {}
    base = os.path.join(LOG_DIR, f"upg3-{RUN}-snap", tag)
    for hname, home in homes.items():
        for root, dirs, files in os.walk(home):
            rel_root = os.path.relpath(root, home)
            if rel_root in ("state/arti", "cache/arti") or rel_root.startswith(
                    ("state/arti/", "cache/arti/")):
                dirs[:] = []
                continue
            for d in list(dirs):
                if os.path.join(rel_root, d).lstrip("./") in ("state/arti", "cache/arti"):
                    dirs.remove(d)
            for fn in files:
                path = os.path.join(root, fn)
                rel = os.path.normpath(os.path.join(rel_root, fn))
                key = f"{hname}:{rel}"
                st = os.lstat(path)
                if stat.S_ISSOCK(st.st_mode):
                    snap[key] = "socket"
                    continue
                if not stat.S_ISREG(st.st_mode):
                    snap[key] = "special"
                    continue
                with open(path, "rb") as f:
                    data = f.read()
                snap[key] = hashlib.sha256(data).hexdigest()
                secret = "keys" in rel.split(os.sep) or rel.endswith(".secret")
                if not secret and len(data) < 2_000_000:
                    dst = os.path.join(base, hname, rel)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(dst, "wb") as f:
                        f.write(data)
    return snap


def report_changes(a, b, tag_a, tag_b):
    changed = []
    for key in sorted(set(a) | set(b)):
        if a.get(key) != b.get(key):
            changed.append(key)
    if not changed:
        say(f"  state files {tag_a} -> {tag_b}: no change")
        return changed
    diff_path = os.path.join(LOG_DIR, f"upg3-{RUN}-diff-{tag_a}-{tag_b}.txt")
    with open(diff_path, "w") as out:
        for key in changed:
            ha, hb = a.get(key, "absent"), b.get(key, "absent")
            say(f"  changed {key}: {ha[:12]} -> {hb[:12]}")
            hname, rel = key.split(":", 1)
            pa = os.path.join(LOG_DIR, f"upg3-{RUN}-snap", tag_a, hname, rel)
            pb = os.path.join(LOG_DIR, f"upg3-{RUN}-snap", tag_b, hname, rel)
            if os.path.exists(pa) or os.path.exists(pb):
                la = open(pa, encoding="utf-8", errors="replace").read().splitlines() \
                    if os.path.exists(pa) else []
                lb = open(pb, encoding="utf-8", errors="replace").read().splitlines() \
                    if os.path.exists(pb) else []
                d = list(difflib.unified_diff(la, lb, f"{tag_a}/{key}", f"{tag_b}/{key}",
                                              lineterm="", n=1))
                out.write("\n".join(d) + "\n")
                body = [x for x in d[2:] if x.startswith(("+", "-"))]
                if rel.endswith("sessions.log"):
                    added = [x for x in body if x.startswith("+")]
                    removed = [x for x in body if x.startswith("-")]
                    say(f"    sessions.log: {len(added)} line(s) added, {len(removed)} removed"
                        + (" (APPEND-ONLY)" if not removed else " (LINES REMOVED!)"))
                else:
                    for x in body[:30]:
                        say(f"    {x}")
                    if len(body) > 30:
                        say(f"    ... {len(body) - 30} more diff lines in "
                            f"{os.path.basename(diff_path)}")
            else:
                out.write(f"{key}: {ha} -> {hb} (secret or binary: hash only)\n")
    say(f"  full diff: {os.path.basename(diff_path)}")
    return changed


# ---------------------------------------------------------------- hosts and sessions

def start_host(name, binary, home):
    return Proc(name, binary, home, ["host", "--capture", "test-card"])


def wait_reachable(host, expect_id=None):
    """(ok, onion, seconds, note)."""
    deadline = host.started + REACH_TIMEOUT
    onion = None
    while time.monotonic() < deadline:
        t = host.text()
        m = re.search(r"Tornect ID: ([a-z2-7]{56})", t)
        if m:
            onion = m.group(1)
        if re.search(r"^REACHABLE\s*$", t, re.M):
            secs = time.monotonic() - host.started
            if expect_id and onion != expect_id:
                return False, onion, secs, f"host published {onion} but `id` said {expect_id}"
            return True, onion, secs, ""
        if not host.alive():
            return False, onion, time.monotonic() - host.started, "host ended: " + tail(t)
        time.sleep(0.5)
    return False, onion, REACH_TIMEOUT, "no REACHABLE in 300 s: " + tail(host.text())


def tail(text, n=4):
    lines = [x.strip() for x in text.splitlines() if x.strip() and not x.startswith("[ptydrive")]
    return " | ".join(lines[-n:])


def blocks(text, start_pat, end_pat):
    """Complete prompt blocks: from each start_pat to the first end_pat after it."""
    out = []
    for m in re.finditer(start_pat, text):
        e = re.compile(end_pat).search(text, m.end())
        if e:
            out.append(text[m.start():e.end()])
        else:
            out.append(None)  # started, not yet complete
    return out


def connect(host, binary, home, onion, name, expect_pairing, end_mode="viewer",
            unattended_pw=None, retry=True):
    """Run one viewer against a running host and answer both sides. Returns a dict."""
    r = dict(name=name, retries=[], fails=[], notes=[], host_code=None, viewer_code=None,
             confirm_code=None, pair_host_asked=False, pair_viewer_asked=False,
             session_asked=False, session_answer=None, accepted=False, route=None, path=None,
             bound=None, media=None, ended=None, exit=None, end_lines=[], end_secs=None,
             host_lines=[], logs=[])
    hmark = len(host.text())
    args = ["connect", onion + ".onion"]
    if unattended_pw is not None:
        args.append("--unattended")
    v = Proc(name, binary, home, args)
    r["logs"].append(os.path.basename(v.log))
    answered = {"hp": 0, "vc": 0, "hs": 0, "pw": 0}
    seen_at = {}
    route_at = None
    stop_sent = None
    kill_at = None
    vmark_kill = None
    second_ctrl_c = False
    deadline = time.monotonic() + VIEWER_TIMEOUT

    def due(key):
        now = time.monotonic()
        seen_at.setdefault(key, now)
        return now - seen_at[key] >= ANSWER_DELAY

    while True:
        ht = host.text()[hmark:]
        vt = v.text()
        now = time.monotonic()
        # --- host: pairing question
        hp = blocks(ht, r"PAIRING REQUEST", r"refuses \(60 s\):")
        if len(hp) > answered["hp"] and hp[answered["hp"]] is not None:
            r["pair_host_asked"] = True
            blk = hp[answered["hp"]]
            m = re.search(r"code: " + CODE, blk)
            typed = "Type the 6-digit code the other device shows" in blk
            if m:
                r["host_code"] = m.group(1)
            vm = re.search(r"must be exactly " + CODE, vt)
            if vm:
                r["viewer_code"] = vm.group(1)
            k = f"hp{answered['hp']}"
            waited = now - seen_at.get(k, now)
            if due(k) and (vm or waited > 30):
                if not expect_pairing:
                    ans = "no"
                    r["fails"].append("the host asked for a pairing that should not happen: "
                                      + blk.strip().splitlines()[0])
                elif typed:
                    r["notes"].append("host showed the TYPED-code variant (look-alike or "
                                      "unchecked alarm): " + " / ".join(blk.strip().splitlines()[:3]))
                    ans = digits(r["viewer_code"]) if vm else "no"
                    if not vm:
                        r["fails"].append("host wanted the viewer's code; viewer showed none")
                elif not vm:
                    ans = "no"
                    r["fails"].append("viewer printed no code within 30 s of the host question")
                elif digits(r["host_code"]) != digits(r["viewer_code"]) or not r["host_code"]:
                    ans = "no"
                    r["fails"].append(f"CODES DIFFER: host {r['host_code']} viewer "
                                      f"{r['viewer_code']}")
                else:
                    ans = "yes"
                    r["notes"].append(f"codes compared: host `{r['host_code']}` == viewer "
                                      f"`{r['viewer_code']}` -> host answered yes")
                host.send(ans)
                answered["hp"] += 1
        # --- viewer: did the codes match?
        vc = list(re.finditer(r"Did it show " + CODE + r"\?[^\n]*codes matched[^\n]*:", vt))
        if len(vc) > answered["vc"]:
            r["pair_viewer_asked"] = True
            m = vc[answered["vc"]]
            r["confirm_code"] = m.group(1)
            if due(f"vc{answered['vc']}"):
                hc = digits(r["host_code"])
                if not expect_pairing:
                    ans = "no"
                    r["fails"].append("the viewer asked to confirm a pairing that should not "
                                      "happen")
                elif not hc or hc != digits(m.group(1)):
                    ans = "no"
                    r["fails"].append(f"CODES DIFFER: viewer asks about {m.group(1)}, host "
                                      f"showed {r['host_code']}")
                else:
                    ans = "yes"
                    r["notes"].append(f"codes compared: viewer asks `{m.group(1)}` == host "
                                      f"`{r['host_code']}` -> viewer answered yes")
                v.send(ans)
                answered["vc"] += 1
        if re.search(r"new host: pairing first|PAIRING: the host now shows a code", vt):
            r["pair_viewer_asked"] = True
        # --- viewer: unattended password
        if unattended_pw is not None:
            pw = re.findall(r"Unattended password \(not shown\):", vt)
            if len(pw) > answered["pw"] and due(f"pw{answered['pw']}"):
                v.send(unattended_pw)
                answered["pw"] += 1
        # --- host: session question
        hs = blocks(ht, r"SESSION REQUEST", r"refuses \(60 s\):")
        if len(hs) > answered["hs"] and hs[answered["hs"]] is not None:
            r["session_asked"] = True
            blk = hs[answered["hs"]]
            if due(f"hs{answered['hs']}"):
                ans = "a" if "`a`" in blk else "v"
                r["session_answer"] = ans
                host.send(ans)
                answered["hs"] += 1
        # --- viewer: the session and its picture
        if "the session stays alive" in vt:
            r["accepted"] = True
        m = re.search(r"^ROUTE [^\n]*", vt, re.M)
        if m and route_at is None:
            route_at = now
            r["route"] = m.group(0).strip()
        # --- ending
        if route_at is not None and stop_sent is None and kill_at is None:
            if end_mode == "viewer" and now - route_at >= MEDIA_SECS:
                v.send("^C")
                stop_sent = now
            elif end_mode == "host-kill" and now - route_at >= MEDIA_SECS:
                vmark_kill = len(vt)
                host.send("^C")
                kill_at = now
                say(f"  [{time.strftime('%H:%M:%S')}] Ctrl-C sent to the host "
                    f"({host.name}) mid-session")
        if stop_sent and not second_ctrl_c and v.alive() and now - stop_sent > 60:
            r["fails"].append("viewer did not end within 60 s of Ctrl-C; sent a second one")
            v.send("^C")
            second_ctrl_c = True
        if not v.alive():
            break
        if kill_at and now - kill_at > 120:
            r["fails"].append("viewer still running 120 s after the host ended (hang)")
            break
        if now > deadline:
            r["fails"].append(f"viewer attempt exceeded {VIEWER_TIMEOUT:.0f} s: " + tail(vt))
            break
        time.sleep(0.3)

    if v.alive():
        r["notes"].append("viewer stopped by the script: " + v.stop())
    vt = v.text()
    ht = host.text()[hmark:]
    r["exit"] = v.exit_status()
    if kill_at is not None:
        r["end_secs"] = (v.ended_at or time.monotonic()) - kill_at
        r["end_lines"] = [x.strip() for x in vt[vmark_kill:].splitlines()
                          if x.strip() and not x.startswith("[ptydrive")]
        r["host_lines"] = [x.strip() for x in ht.splitlines()[-12:] if x.strip()]
    m = re.search(r"^PATH [^\n]*", vt, re.M)
    r["path"] = m.group(0).strip() if m else None
    m = re.search(r"^MEDIA BOUND [^\n]*", vt, re.M)
    r["bound"] = m.group(0).strip() if m else None
    m = re.search(r"^MEDIA (OK|EMPTY) pictures=(\d+) [^\n]*?errors=(\d+) size=(\S+) fps=(\S+)"
                  r"[^\n]*", vt, re.M)
    if m:
        r["media"] = dict(line=m.group(0).strip(), ok=m.group(1) == "OK",
                          pictures=int(m.group(2)), errors=int(m.group(3)))
    m = re.findall(r"^(?:SESSION ENDED|MEDIA ENDED|MEDIA FAILED)[^\n]*", vt, re.M)
    r["ended"] = [x.strip() for x in m]
    r["host_route"] = re.findall(r"^SESSION ROUTE [^\n]*", ht, re.M)
    r["viewer_tail"] = tail(vt, 6)

    # A failure before the host saw anything is Tor-side: retry once after 60 s.
    reached_host = bool(re.search(r"PAIRING REQUEST|SESSION REQUEST", ht)) or r["accepted"]
    if not reached_host and retry and kill_at is None:
        why = tail(vt, 3)
        say(f"  RETRY {name}: the viewer ended before reaching the host's user ({why}); "
            f"retrying once after {RETRY_PAUSE:.0f} s")
        time.sleep(RETRY_PAUSE)
        r2 = connect(host, binary, home, onion, name + "-retry", expect_pairing, end_mode,
                     unattended_pw, retry=False)
        r2["retries"] = [f"{name}: {why}"] + r2["retries"]
        r2["logs"] = r["logs"] + r2["logs"]
        return r2
    return r


def judge_session(step, r, expect_pairing, expect_session_prompt=True, label=""):
    """PASS/FAIL line for a full session (pairing as expected, accepted, media)."""
    fails = list(r["fails"])
    if expect_pairing:
        if not (r["pair_host_asked"] and r["pair_viewer_asked"]):
            fails.append(f"pairing expected; host asked={r['pair_host_asked']} "
                         f"viewer asked={r['pair_viewer_asked']}")
        codes = {digits(r["host_code"]), digits(r["viewer_code"]), digits(r["confirm_code"])}
        if len(codes) != 1 or "" in codes:
            fails.append(f"codes: host={r['host_code']} viewer shows={r['viewer_code']} "
                         f"viewer asks={r['confirm_code']}")
    else:
        if r["pair_host_asked"] or r["pair_viewer_asked"]:
            fails.append(f"a NEW PAIRING was asked (host={r['pair_host_asked']}, "
                         f"viewer={r['pair_viewer_asked']})")
    if expect_session_prompt and not r["session_asked"]:
        fails.append("the host never asked for the session")
    if not expect_session_prompt and r["session_asked"]:
        fails.append("the host asked for the session (an unattended session must not ask)")
    if not r["accepted"]:
        fails.append("no accepted session on the viewer")
    med = r["media"]
    if not med:
        fails.append("no MEDIA OK/EMPTY line")
    elif not (med["pictures"] > 0 and med["errors"] == 0):
        fails.append(f"media: {med['line']}")
    ev = (f"{label}{'paired with codes ' + str(r['host_code']) + ' (both sides)' if expect_pairing else 'no pairing asked'}; "
          f"session {'accepted (host answered ' + str(r['session_answer']) + ')' if r['accepted'] else 'NOT accepted'}; "
          f"{r['route']}; {r['path']}; {med['line'] if med else 'no MEDIA line'}; "
          f"host {r['host_route'][-1] if r['host_route'] else 'no SESSION ROUTE'}; "
          f"viewer end {r['ended']}; logs {', '.join(r['logs'])}")
    for n in r["notes"]:
        say(f"  note: {n}")
    for rt in r["retries"]:
        say(f"  retry was needed: {rt}")
    if fails:
        result("FAIL", step, "; ".join(fails) + " || " + ev + " || viewer tail: "
               + r["viewer_tail"])
    else:
        result("PASS", step, ev)
    return not fails


def judge_host_end(step, r):
    fails = []
    lines = r["end_lines"]
    joined = "\n".join(lines)
    if r["end_secs"] is None:
        fails.append("the host was never ended (no session reached)")
    elif any("hang" in f for f in r["fails"]):
        fails.append("viewer did not end within 120 s")
    if lines and not re.search(r"(?i)host|ended|closed|lost", joined):
        fails.append("no line saying the host ended or the connection closed")
    if re.search(r"(?i)connecting to|reconnect", joined):
        fails.append("viewer tried to connect again after the host ended")
    fails += [f for f in r["fails"] if "hang" not in f]
    secs = f"{r['end_secs']:.1f} s" if r["end_secs"] is not None else "n/a"
    ev = (f"viewer ended {secs} after the host's Ctrl-C, exit status {r['exit']}; "
          f"viewer printed after it: {lines}; host printed: {r['host_lines'][-6:]}; "
          f"before: {r['route']}, {r['media']['line'] if r['media'] else 'no MEDIA line'}; "
          f"logs {', '.join(r['logs'])}")
    for rt in r["retries"]:
        say(f"  retry was needed: {rt}")
    result("FAIL" if fails else "PASS", step, ("; ".join(fails) + " || " if fails else "") + ev)


def scan_errors(paths, label):
    """Parse/store/keystore/identity errors and every WARN/ERROR line in the given logs."""
    # A hit: one of the named error words, or a parse/store/keystore/identity word on a line
    # that reports an error or a warning. Other lines naming those words are listed as info.
    strict = re.compile(r"(?i)configparse|identitymismatch|could not read|invalid|corrupt")
    # `\bidentity\b`: Arti's guard warnings name `ed_identity`/`rsa_identity`, not ours.
    broad = re.compile(r"(?i)parse|keystore|\bstore\b|\bidentity\b")
    errorish = re.compile(r"(?i)\b(WARN|ERROR)\b|error|fail")
    level = re.compile(r"\b(WARN|ERROR)\b")
    hits, info, warns = {}, {}, {}
    for p in paths:
        try:
            with open(p, "rb") as f:
                text = ANSI.sub("", f.read().decode("utf-8", "replace")).replace("\r", "")
        except OSError:
            continue
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("[ptydrive") or s.startswith("$ "):
                continue
            if strict.search(s) or (broad.search(s) and errorish.search(s)):
                hits.setdefault(s, set()).add(os.path.basename(p))
            elif broad.search(s):
                info.setdefault(s, set()).add(os.path.basename(p))
            if level.search(s):
                warns.setdefault(s, set()).add(os.path.basename(p))
    say(f"  error search ({label}): configparse|identitymismatch|could not read|invalid|corrupt,"
        f" or parse|keystore|store|identity on an error/warning line: {len(hits)} distinct")
    for s, f in hits.items():
        say(f"    HIT [{', '.join(sorted(f))}] {s[:300]}")
    say(f"  lines naming parse|keystore|store|identity without an error word: {len(info)}")
    for s, f in info.items():
        say(f"    info [{', '.join(sorted(f))}] {s[:200]}")
    say(f"  WARN/ERROR lines ({label}): {len(warns)} distinct")
    for s, f in warns.items():
        say(f"    [{', '.join(sorted(f))}] {s[:300]}")
    return hits


def log_chain(home):
    """sessions.log is hash-chained: each record's `prev` is the sha256 of the line before.
    Returns (lines, good links, bad link line numbers)."""
    path = os.path.join(home, "logs", "sessions.log")
    if not os.path.exists(path):
        return 0, 0, []
    lines = [x for x in open(path, "rb").read().split(b"\n") if x]
    good, bad = 0, []
    for i in range(1, len(lines)):
        try:
            prev = json.loads(lines[i]).get("prev")
        except ValueError:
            bad.append(i + 1)
            continue
        if prev in (hashlib.sha256(lines[i - 1]).hexdigest(),
                    hashlib.sha256(lines[i - 1] + b"\n").hexdigest()):
            good += 1
        else:
            bad.append(i + 1)
    return len(lines), good, bad


def ids(binary, home, name):
    code, out, err, log = run_plain(binary, home, ["id", "--json"], name)
    try:
        j = json.loads(out)
        return j["tornect_id"].removesuffix(".onion"), j["device_id"], j.get("created"), log, err
    except (ValueError, KeyError):
        return None, None, None, log, f"exit {code}: {out.strip()} {err.strip()}"


def set_name(home, name, binary):
    code, out, err, _ = run_plain(binary, home, ["config", "init"], "cfginit-" +
                                  name.replace(" ", "-"))
    cfg = os.path.join(home, "config.toml")
    text = open(cfg).read()
    text2 = re.sub(r'(?m)^device_name = ".*"$', f'device_name = "{name}"', text, count=1)
    if text2 == text:
        say(f"  ! could not set device_name in {cfg}")
    else:
        say(f"  {os.path.basename(home)}: `config init` by {os.path.basename(binary)}, then the "
            f"script set device_name = \"{name}\" (neutral test name)")
    with open(cfg, "w") as f:
        f.write(text2)


def stop_host(host):
    st = host.stop()
    say(f"  [{time.strftime('%H:%M:%S')}] host {host.name}: {st}")
    return st


# ---------------------------------------------------------------- the steps

def main():
    global OUT
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    old, new = (os.path.abspath(a) for a in sys.argv[1:3])
    for b in (old, new):
        if not (os.path.isfile(b) and os.access(b, os.X_OK)):
            print(f"not an executable: {b}")
            return 2
    os.makedirs(LOG_DIR, exist_ok=True)
    OUT = open(os.path.join(LOG_DIR, f"upg3-{RUN}-summary.log"), "w")
    atexit.register(stop_all)

    def on_signal(signum, _frame):
        say(f"interrupted (signal {signum}): stopping everything")
        stop_all()
        sys.exit(1)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    def sha(p):
        return hashlib.sha256(open(p, "rb").read()).hexdigest()

    say(f"upgrade-check run {RUN}")
    say(f"OLD {old} sha256 {sha(old)}")
    say(f"NEW {new} sha256 {sha(new)}")
    for b in (old, new):
        say(f"  {os.path.basename(b)} --version: "
            + subprocess.run([b, "--version"], capture_output=True, text=True).stdout.strip())
    say(f"log filter --log {LOG_FILTER}; media window {MEDIA_SECS:.0f} s; logs in {LOG_DIR}")

    H = os.path.join(TEST_DIR, f"upg3-{RUN}-h")
    V = os.path.join(TEST_DIR, f"upg3-{RUN}-v")
    V2 = os.path.join(TEST_DIR, f"upg3-{RUN}-v2")
    H2 = os.path.join(TEST_DIR, f"upg3-{RUN}-h2")
    V3 = os.path.join(TEST_DIR, f"upg3-{RUN}-v3")
    for d in (H, V, V2, H2, V3):
        if os.path.exists(d):
            print(f"home exists already: {d}")
            return 2
    homes = {"H": H, "V": V}
    snaps = {}

    # ---- step 1: OLD pairs and streams
    say("\n== step 1: OLD host + OLD viewer, fresh homes, pairing + session + media")
    set_name(H, "upg3 host A", old)
    set_name(V, "upg3 viewer A", old)
    h_id, h_dev, _, l1, e1 = ids(old, H, "s1-id-h")
    v_id, v_dev, _, l2, e2 = ids(old, V, "s1-id-v")
    say(f"  OLD id: H tornect_id {h_id} device {h_dev} ({l1}); V tornect_id {v_id} device "
        f"{v_dev} ({l2})")
    host = start_host("s1-host-old", old, H)
    ok, onion, secs, note = wait_reachable(host, h_id)
    if not ok:
        result("FAIL", "1-host-reachable", note + f" (log {os.path.basename(host.log)})")
        stop_host(host)
        return finish()
    say(f"  OLD host reachable after {secs:.0f} s as {onion}")
    r = connect(host, old, V, h_id, "s1-viewer-old", expect_pairing=True)
    s1_ok = judge_session("1-old-pair-session-media", r, expect_pairing=True)
    stop_host(host)
    snaps["s1"] = snapshot(homes, "s1")
    say("  state files after step 1 (outside state/arti, cache/arti):")
    for k, h in sorted(snaps["s1"].items()):
        say(f"    {k}  {h[:16] if len(h) == 64 else h}")
    c, devs_old, _, ld = run_plain(old, H, ["devices", "--json"], "s1-devices-h-old")
    if not s1_ok:
        say("  step 1 failed: the upgrade steps have no paired homes to work on")
        return finish()

    # ---- step 2: unattended grant with OLD
    say("\n== step 2: unattended grant with OLD on H for V")
    grant_ok = False
    c, out, err, l = run_plain(old, H, ["unattended", "status"], "s2-ua-status-old")
    say(f"  OLD unattended status (exit {c}, {l}): {tail(out + err, 6)}")
    g = Proc("s2-ua-grant-old", old, H, ["unattended", "grant", v_dev, "--preset",
                                         "my-machines"], timeout=180)
    g_answered = {"n": 0}
    t0 = time.monotonic()
    seen = {}
    while g.alive() and time.monotonic() - t0 < 200:
        t = g.text()
        for i, m in enumerate(re.finditer(r"New unattended password: |Repeat it: |"
                                          r"Use this password anyway\?", t)):
            if i < g_answered["n"]:
                continue
            seen.setdefault(i, time.monotonic())
            if time.monotonic() - seen[i] >= ANSWER_DELAY:
                g.send("yes" if m.group(0).startswith("Use") else TEST_PASSWORD)
                g_answered["n"] += 1
        time.sleep(0.3)
    if g.alive():
        say("  grant: " + g.stop())
    gt = g.text()
    glines = [x.strip() for x in gt.splitlines() if x.strip() and not x.startswith("[ptydrive")
              and TEST_PASSWORD not in x]
    if "Granted." in gt:
        grant_ok = True
        on = Proc("s2-ua-on-old", old, H, ["unattended", "on"], timeout=180)
        on.wait(200)
        if "Unattended access is ON" not in on.text():
            grant_ok = False
            result("FAIL", "2-unattended", "granted, but `unattended on` failed: "
                   + tail(on.text(), 4) + f" ({os.path.basename(on.log)})")
    else:
        msg = " | ".join(glines[-4:])
        if re.search(r"(?i)polkit|re-?authenticat|authentication agent|password dialog", gt):
            result("SKIPPED", "2-unattended", f"granting needs the OS re-authentication "
                   f"(polkit) that cannot be answered here; exact output: {msg} "
                   f"(exit {g.exit_status()}, log {os.path.basename(g.log)})")
        else:
            result("FAIL", "2-unattended", f"grant failed: {msg} (exit {g.exit_status()}, "
                   f"log {os.path.basename(g.log)})")
    if grant_ok:
        host = start_host("s2-host-old", old, H)
        ok, onion, secs, note = wait_reachable(host, h_id)
        if ok:
            r = connect(host, old, V, h_id, "s2-viewer-old-ua", expect_pairing=False,
                        unattended_pw=TEST_PASSWORD)
            judge_session("2-unattended", r, expect_pairing=False, expect_session_prompt=False)
        else:
            result("FAIL", "2-unattended", "host not reachable: " + note)
        stop_host(host)
    snaps["s2"] = snapshot(homes, "s2")
    report_changes(snaps["s1"], snaps["s2"], "s1", "s2")

    # ---- step 3: NEW on the same homes
    say("\n== step 3: NEW on the homes OLD created and paired")
    s3_logs = []
    h_id3, h_dev3, h_created, l1, e1 = ids(new, H, "s3-id-h-new")
    v_id3, v_dev3, v_created, l2, e2 = ids(new, V, "s3-id-v-new")
    s3_logs += [os.path.join(LOG_DIR, l1), os.path.join(LOG_DIR, l2)]
    same = (h_id3, h_dev3, v_id3, v_dev3) == (h_id, h_dev, v_id, v_dev)
    result("PASS" if same and not h_created and not v_created else "FAIL", "3-id",
           f"H {h_id3} (was {h_id}) device {h_dev3} (was {h_dev}) created={h_created}; "
           f"V {v_id3} (was {v_id}) device {v_dev3} (was {v_dev}) created={v_created}; "
           f"logs {l1}, {l2} {e1.strip()} {e2.strip()}")
    for hn, home in (("h", H), ("v", V)):
        c, out, err, l = run_plain(new, home, ["doctor"], f"s3-doctor-{hn}-new")
        s3_logs.append(os.path.join(LOG_DIR, l))
        bad = [x for x in (out + err).splitlines()
               if re.search(r"(?i)error|corrupt|invalid|could not|unreadable|mismatch|"
                            r"\[missing\]|\[absent\]|failed", x)
               and "portal-restore-token [absent]" not in x
               and not x.startswith(DOCTOR_EXPLAINS)]
        notes = [x.strip() for x in (out + err).splitlines() if "UNAVAILABLE" in x]
        result("PASS" if c == 0 and not bad else "FAIL", f"3-doctor-{hn}",
               f"exit {c}; problem lines {bad}; notes {notes}; "
               + " ".join(x.strip() for x in out.splitlines()
                          if re.match(r"\s*(host identity|device identity|config|sessions.log)",
                                      x)) + f" ({l})")
    c, devs_new, err, l = run_plain(new, H, ["devices", "--json"], "s3-devices-h-new")
    s3_logs.append(os.path.join(LOG_DIR, l))
    try:
        same_dev = json.loads(devs_new) == json.loads(devs_old)
    except ValueError:
        same_dev = False
    result("PASS" if c == 0 and same_dev else "FAIL", "3-devices",
           f"NEW `devices --json` on H exit {c}, identical to OLD's: {same_dev}"
           + ("" if same_dev else f"; OLD {devs_old.strip()[:400]} NEW {devs_new.strip()[:400]} "
              f"{err.strip()[:300]}") + f" ({ld}, {l})")
    for hn, home in (("h", H), ("v", V)):
        c1, o1, e1_, l1_ = run_plain(old, home, ["config", "show"], f"s3-config-{hn}-old")
        c2, o2, e2_, l2_ = run_plain(new, home, ["config", "show"], f"s3-config-{hn}-new")
        s3_logs.append(os.path.join(LOG_DIR, l2_))
        d = [x for x in difflib.unified_diff(o1.splitlines(), o2.splitlines(), lineterm="", n=0)
             if x.startswith(("+", "-")) and not x.startswith(("+++", "---"))]
        result("PASS" if c1 == 0 and c2 == 0 else "FAIL", f"3-config-show-{hn}",
               f"OLD exit {c1}, NEW exit {c2}; effective config differs in {len(d)} line(s)"
               + (f": {d[:12]}" if d else "") + f" ({l1_}, {l2_})")
    c, out, err, l = run_plain(new, H, ["unattended", "status"], "s3-ua-status-new")
    s3_logs.append(os.path.join(LOG_DIR, l))
    result("PASS" if c == 0 else "FAIL", "3-unattended-status",
           f"NEW `unattended status` on H exit {c}: {tail(out + err, 6)} ({l})")

    host = start_host("s3-host-new", new, H)
    s3_logs.append(host.log)
    ok, onion, secs, note = wait_reachable(host, h_id)
    if not ok:
        result("FAIL", "3-host-reachable", note + f" (log {os.path.basename(host.log)})")
    else:
        result("PASS", "3-host-reachable", f"NEW host reachable after {secs:.0f} s under the "
               f"same ID {onion} (log {os.path.basename(host.log)})")
        r = connect(host, new, V, h_id, "s3-viewer-new", expect_pairing=False)
        s3_logs += [os.path.join(LOG_DIR, x) for x in r["logs"]]
        judge_session("3-new-session-no-repair", r, expect_pairing=False)
        if grant_ok:
            r = connect(host, new, V, h_id, "s3-viewer-new-ua", expect_pairing=False,
                        unattended_pw=TEST_PASSWORD)
            s3_logs += [os.path.join(LOG_DIR, x) for x in r["logs"]]
            judge_session("3-unattended-after-upgrade", r, expect_pairing=False,
                          expect_session_prompt=False)
        else:
            result("SKIPPED", "3-unattended-after-upgrade", "no grant was made in step 2")
    stop_host(host)
    hits = scan_errors(s3_logs, "step 3")
    result("PASS" if not hits else "FAIL", "3-error-search",
           f"{len(hits)} parse/store/keystore/identity line(s) in {len(s3_logs)} log(s)")
    snaps["s3"] = snapshot(homes, "s3")
    report_changes(snaps["s2"], snaps["s3"], "s2", "s3")

    # ---- step 4b + 6a + 5a: one NEW host on H
    say("\n== steps 4b, 6a, 5a: NEW host on H; OLD viewer V; fresh OLD viewer V2; NEW viewer V "
        "with the host ended mid-session")
    set_name(V2, "upg3 viewer B", old)
    v2_id, v2_dev, _, l, _ = ids(old, V2, "s6a-id-v2-old")
    say(f"  fresh OLD viewer V2 {v2_id} device {v2_dev} ({l})")
    services_note = ("the terminal viewer opens no services stream (clipboard/chat/files): "
                     "`connect` has no switch for it; only the window's viewer opens one")
    all_logs = []
    host = start_host("s4-host-new", new, H)
    all_logs.append(host.log)
    ok, onion, secs, note = wait_reachable(host, h_id)
    if not ok:
        result("FAIL", "4b-old-viewer-new-host", "NEW host not reachable: " + note)
        result("FAIL", "6a-fresh-old-viewer-pairs-new-host", "NEW host not reachable")
        result("FAIL", "5a-new-host-ends-new-viewer", "NEW host not reachable")
        stop_host(host)
    else:
        say(f"  NEW host reachable after {secs:.0f} s as {onion}")
        r = connect(host, old, V, h_id, "s4b-viewer-old", expect_pairing=False)
        all_logs += [os.path.join(LOG_DIR, x) for x in r["logs"]]
        judge_session("4b-old-viewer-new-host", r, expect_pairing=False,
                      label="OLD viewer on V (already used by NEW) -> NEW host: ")
        r = connect(host, old, V2, h_id, "s6a-viewer-old-fresh", expect_pairing=True)
        all_logs += [os.path.join(LOG_DIR, x) for x in r["logs"]]
        judge_session("6a-fresh-old-viewer-pairs-new-host", r, expect_pairing=True)
        r = connect(host, new, V, h_id, "s5a-viewer-new", expect_pairing=False,
                    end_mode="host-kill")
        all_logs += [os.path.join(LOG_DIR, x) for x in r["logs"]]
        judge_host_end("5a-new-host-ends-new-viewer", r)
        if host.wait(45):
            say(f"  host after Ctrl-C: ended, status {host.exit_status()}")
        else:
            say("  host still running 45 s after Ctrl-C: " + stop_host(host))
    say(f"  4-services: {services_note}")

    # ---- step 5b: NEW host on H, OLD viewer V, host ended mid-session
    say("\n== step 5b: NEW host on H ended mid-session, OLD viewer V")
    host = start_host("s5b-host-new", new, H)
    all_logs.append(host.log)
    ok, onion, secs, note = wait_reachable(host, h_id)
    if not ok:
        result("FAIL", "5b-new-host-ends-old-viewer", "NEW host not reachable: " + note)
        stop_host(host)
    else:
        say(f"  NEW host reachable after {secs:.0f} s")
        r = connect(host, old, V, h_id, "s5b-viewer-old", expect_pairing=False,
                    end_mode="host-kill")
        all_logs += [os.path.join(LOG_DIR, x) for x in r["logs"]]
        judge_host_end("5b-new-host-ends-old-viewer", r)
        if host.wait(45):
            say(f"  host after Ctrl-C: ended, status {host.exit_status()}")
        else:
            say("  host still running 45 s after Ctrl-C: " + stop_host(host))

    # ---- step 4a + 6b: OLD host on H (home NEW used), OLD host on fresh H2
    say("\n== steps 4a, 6b: OLD host on H (rolled back) with NEW viewer V; fresh OLD host H2 "
        "with fresh NEW viewer V3")
    set_name(H2, "upg3 host B", old)
    set_name(V3, "upg3 viewer C", new)
    h2_id, h2_dev, _, l, _ = ids(old, H2, "s6b-id-h2-old")
    v3_id, v3_dev, _, l3, _ = ids(new, V3, "s6b-id-v3-new")
    say(f"  fresh OLD host H2 {h2_id} ({l}); fresh NEW viewer V3 {v3_id} device {v3_dev} ({l3})")
    hostA = start_host("s4a-host-old", old, H)
    hostB = start_host("s6b-host-old-fresh", old, H2)
    all_logs += [hostA.log, hostB.log]
    okA, onA, secsA, noteA = wait_reachable(hostA, h_id)
    okB, onB, secsB, noteB = wait_reachable(hostB, h2_id)
    say(f"  OLD host H reachable={okA} after {secsA:.0f} s; OLD host H2 reachable={okB} "
        f"after {secsB:.0f} s")
    if okA:
        r = connect(hostA, new, V, h_id, "s4a-viewer-new", expect_pairing=False)
        all_logs += [os.path.join(LOG_DIR, x) for x in r["logs"]]
        judge_session("4a-new-viewer-old-host", r, expect_pairing=False,
                      label="NEW viewer -> OLD host on H (already used by NEW): ")
    else:
        result("FAIL", "4a-new-viewer-old-host", "OLD host not reachable: " + noteA)
    if okB:
        r = connect(hostB, new, V3, h2_id, "s6b-viewer-new-fresh", expect_pairing=True)
        all_logs += [os.path.join(LOG_DIR, x) for x in r["logs"]]
        judge_session("6b-fresh-new-viewer-pairs-old-host", r, expect_pairing=True)
    else:
        result("FAIL", "6b-fresh-new-viewer-pairs-old-host", "OLD host not reachable: " + noteB)
    stop_host(hostA)
    stop_host(hostB)
    hits = scan_errors(all_logs, "steps 4-6")
    snaps["end"] = snapshot({"H": H, "V": V, "V2": V2, "H2": H2, "V3": V3}, "end")
    report_changes({k: v for k, v in snaps["s3"].items()},
                   {k: v for k, v in snaps["end"].items() if k.split(":")[0] in ("H", "V")},
                   "s3", "end")
    # Written in turn by OLD, NEW, OLD again: the chain must not break at a version change.
    for hn, home in (("H", H), ("V", V)):
        n, good, bad = log_chain(home)
        if hn == "V" and n == 0:
            # A viewer writes sessions.log only for its router-port lines and for its own
            # unattended attempts. An empty log is nothing to check only if it was empty at
            # every snapshot of the run and no unattended connect ran from V: a log that held
            # records earlier and holds none now was lost, and that is a failure.
            empty = hashlib.sha256(b"").hexdigest()
            held = [t for t in snaps
                    if snaps[t].get("V:logs/sessions.log", empty) not in (empty, "special")]
            if held or grant_ok:
                result("FAIL", "log-chain-V",
                       "V sessions.log: no records at the end, although "
                       + (f"it held some at {', '.join(held)}" if held
                          else "an unattended connect ran from V, which writes a line there"))
            else:
                result("SKIPPED", "log-chain-V",
                       "V sessions.log: no records at any snapshot of this run (no "
                       "router-port line and no unattended attempt was written), so there "
                       "is no chain to check")
            continue
        result("PASS" if n and not bad else "FAIL", f"log-chain-{hn}",
               f"{hn} sessions.log: {n} records, {good} links match the previous line's "
               f"sha256, broken at lines {bad or 'none'}")
    say("  state files of H and V across the run (sha256, first 16):")
    keys = sorted(set().union(*[set(s) for s in snaps.values()]))
    for k in keys:
        if k.split(":")[0] not in ("H", "V"):
            continue
        row = "  ".join(f"{t}={(snaps[t].get(k, 'absent'))[:16]}" for t in snaps)
        say(f"    {k}: {row}")
    return finish()


def finish():
    stop_all()
    time.sleep(1)
    pat = f"tornect[^ ]* --home [^ ]*/upg3-{RUN}"
    left = subprocess.run(["pgrep", "-af", pat], capture_output=True, text=True).stdout.strip()
    say(f"\nleft-over processes (pgrep -af '{pat}'): {left or 'none'}")
    try:
        hn = os.uname().nodename
        n = 0
        for fn in os.listdir(LOG_DIR):
            if fn.startswith(f"upg3-{RUN}") and fn.endswith(".log"):
                with open(os.path.join(LOG_DIR, fn), "rb") as f:
                    n += f.read().decode("utf-8", "replace").count(hn) if hn else 0
        say(f"this machine's host name appears {n} time(s) in this run's logs")
    except OSError:
        pass
    failed = [x for x in RESULTS if x[0] == "FAIL"]
    say("\n== summary")
    for st, step, _ in RESULTS:
        say(f"{st} {step}")
    say(f"{len(failed)} failed, {sum(1 for x in RESULTS if x[0] == 'SKIPPED')} skipped, "
        f"{sum(1 for x in RESULTS if x[0] == 'PASS')} passed; summary log "
        f"upg3-{RUN}-summary.log")
    return 1 if failed or not RESULTS else 0


if __name__ == "__main__":
    sys.exit(main())
