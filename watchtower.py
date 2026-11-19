#!/usr/bin/env python3
"""
Watchtower - a QNX boot-and-audit pipeline.

One command takes a QNX 8.0 target image from source to an audited
verdict:

    1. cross-compile the on-target probe (probe/probe.c) with qcc
    2. compile the image security policy with secpolcompile
    3. assemble a bootable IFS with mkifs (image/watchtower.build)
    4. boot it in QEMU (x86_64, multiboot IFS loaded with -kernel)
    5. capture the serial console and parse the probe's report block
    6. statically audit the image (buildfile + dumpifs listing) for
       classic embedded mistakes: setuid binaries, world-writable
       files, debug shells / remote debug agents, missing security
       policy, empty passwords
    7. render a health & security report (text, HTML, JSON)

With --inject-fault the probe kills its supervised worker mid-run and
deliberately overruns a real-time deadline; the report then has to
show both detections, which is the demo centrepiece.

Usage:
    ./watchtower.py run [--inject-fault] [--outdir DIR] [--timeout S]
    ./watchtower.py audit [--buildfile FILE] [--image FILE]
    ./watchtower.py parse SERIAL_LOG [--outdir DIR]

Requirements: QNX SDP 8.0 (qnxsdp-env.sh), qemu-system-x86_64.
Python 3 standard library only.
"""

import argparse
import datetime
import html
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROBE_SRC = ROOT / "probe" / "probe.c"
POLICY_SRC = ROOT / "image" / "secpol.txt"
HARDENED_BUILD = ROOT / "image" / "watchtower.build"
SLOPPY_BUILD = ROOT / "image" / "sloppy.build"
BUILD_DIR = ROOT / "build"

REPORT_BEGIN = "===WATCHTOWER-REPORT-BEGIN==="
REPORT_END = "===WATCHTOWER-REPORT-END==="

# Basenames that should never ship in a production boot image.
REMOTE_DEBUG_AGENTS = {"qconn", "telnetd", "ftpd", "pdebug", "gdb", "sshd", "inetd"}
INTERACTIVE_SHELLS = {"ksh", "sh", "bash", "ash", "csh"}


# --------------------------------------------------------------------------
# Toolchain handling
# --------------------------------------------------------------------------

def find_sdp():
    """Locate the QNX SDP 8.0 installation."""
    env = os.environ.get("QNX_SDP_DIR")
    if env and Path(env, "qnxsdp-env.sh").exists():
        return Path(env)
    default = Path.home() / "qnx" / "qnx800"
    if (default / "qnxsdp-env.sh").exists():
        return default
    raise SystemExit(
        "QNX SDP 8.0 not found. Set QNX_SDP_DIR to the SDP root "
        "(the directory containing qnxsdp-env.sh)."
    )


def licence_home():
    """HOME value under which the SDP licence is registered.

    The toolchain verifies the licence against the licences file in
    $HOME/.qnx/license/. On this machine the licence was activated
    with HOME=/root (the current HOME has only an empty directory
    there), so prefer whichever HOME actually holds a licences file.
    """
    def has_licence(home):
        try:
            f = Path(home) / ".qnx" / "license" / "licenses"
            return f.is_file() and f.stat().st_size > 0
        except OSError:
            return False

    home = str(Path.home())
    if has_licence(home):
        return home
    if has_licence("/root"):
        return "/root"
    return home


_TOOL_ENV = None


def tool_env():
    """Environment for SDP tools, from sourcing qnxsdp-env.sh once."""
    global _TOOL_ENV
    if _TOOL_ENV is not None:
        return _TOOL_ENV
    sdp = find_sdp()
    env = {"HOME": licence_home(), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    out = subprocess.run(
        ["bash", "-c", f'source "{sdp}/qnxsdp-env.sh" >/dev/null 2>&1; env -0'],
        env=env, capture_output=True, text=True, timeout=60,
    )
    parsed = {}
    for item in out.stdout.split("\0"):
        if "=" in item:
            key, value = item.split("=", 1)
            parsed[key] = value
    if "QNX_TARGET" not in parsed:
        raise SystemExit("qnxsdp-env.sh did not produce QNX_TARGET; "
                         "is the SDP installed and licensed?")
    _TOOL_ENV = parsed
    return parsed


def run_cmd(argv, env=None, timeout=600, cwd=None):
    """Run a command, echoing it, and return its stdout. Fail loudly."""
    print(f"+ {' '.join(str(a) for a in argv)}")
    try:
        res = subprocess.run([str(a) for a in argv], env=env, cwd=cwd,
                             capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"command failed to run: {argv[0]}: {exc}")
    if res.stdout.strip():
        print(res.stdout.rstrip())
    if res.returncode != 0:
        if res.stderr.strip():
            print(res.stderr.rstrip(), file=sys.stderr)
        raise SystemExit(f"command failed ({res.returncode}): {argv[0]}")
    return res.stdout


# --------------------------------------------------------------------------
# Build steps
# --------------------------------------------------------------------------

def compile_probe(env, build_dir):
    out = build_dir / "watchtower_probe"
    run_cmd(["qcc", "-Vgcc_ntox86_64", "-O2", "-Wall", "-Wextra",
             "-o", out, PROBE_SRC, "-lsecpol"], env=env)
    return out


def compile_policy(env, build_dir):
    out = build_dir / "secpol.bin"
    run_cmd(["secpolcompile", "-o", out, POLICY_SRC], env=env)
    return out


def resolve_buildfile(template, build_dir, probe_args):
    """Substitute @STAGE@ and PROBE_ARGS in a buildfile template."""
    text = Path(template).read_text()
    text = text.replace("@STAGE@", str(build_dir))
    text = text.replace("PROBE_ARGS", probe_args)
    return text


def build_image(env, resolved_text, build_dir, name):
    buildfile = build_dir / f"{name}.resolved.build"
    buildfile.write_text(resolved_text)
    ifs = build_dir / f"{name}.ifs"
    # mkifs drops a .sym file for the kernel into the working
    # directory; keep it inside build/ instead of the repo root.
    run_cmd(["mkifs", buildfile, ifs], env=env, cwd=build_dir)
    return ifs


def image_listing(env, ifs):
    """Entries inside a built IFS, via dumpifs -v (None if unavailable).

    Returns a list of dicts {name, mode, uid, gid, is_link, target}.
    The verbose listing carries a gid=/uid=/mode= line for every file,
    which is what lets the audit check permissions in the built image
    itself and not just in the buildfile that produced it.
    """
    try:
        out = subprocess.run(["dumpifs", "-v", str(ifs)], env=env,
                             capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    entries = []
    pending = None
    link_re = re.compile(r"(proc/boot/\S+)\s+->\s+(\S+)\s*$")
    name_re = re.compile(r"(proc/boot/\S+)$")
    attr_re = re.compile(r"gid=(\d+)\s+uid=(\d+)\s+mode=([0-7]+)")
    for line in out.stdout.splitlines():
        stripped = line.strip()
        m = attr_re.search(stripped)
        if m and pending is not None:
            pending["gid"] = int(m.group(1))
            pending["uid"] = int(m.group(2))
            pending["mode"] = int(m.group(3), 8)
            entries.append(pending)
            pending = None
            continue
        m = link_re.search(stripped)
        if m:
            if pending is not None:
                entries.append(pending)
            pending = {"name": m.group(1), "mode": None, "uid": None,
                       "gid": None, "is_link": True, "target": m.group(2)}
            continue
        m = name_re.search(stripped)
        if m:
            if pending is not None:
                entries.append(pending)
            pending = {"name": m.group(1), "mode": None, "uid": None,
                       "gid": None, "is_link": False, "target": None}
    if pending is not None:
        entries.append(pending)
    return entries


# --------------------------------------------------------------------------
# QEMU run + serial parsing
# --------------------------------------------------------------------------

def run_qemu(ifs, serial_log, timeout_s):
    """Boot the IFS in QEMU; stop once the probe report is complete."""
    argv = [
        "qemu-system-x86_64", "-smp", "2", "-cpu", "max", "-m", "2048",
        "-kernel", str(ifs),
        "-object", "rng-random,filename=/dev/urandom,id=rng0",
        "-device", "virtio-rng-pci,rng=rng0",
        "-display", "none", "-serial", f"file:{serial_log}",
        "-monitor", "none",
    ]
    print(f"+ {' '.join(argv)}")
    started = time.time()
    # Keep QEMU's own stderr: an early QEMU failure (bad image path,
    # bad option) should not surface only as an unexplained NO REPORT.
    stderr_path = serial_log.parent / (serial_log.name + ".stderr")
    completed = False
    with open(stderr_path, "wb") as stderr_file:
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                                stderr=stderr_file)
        try:
            while time.time() - started < timeout_s:
                # Check the log before the process state: a QEMU that
                # exits on its own just after writing the report end
                # marker is a completed run, not a timeout.
                if serial_log.exists() and REPORT_END in serial_log.read_text(
                        errors="replace"):
                    completed = True
                    time.sleep(1.5)     # let the final lines flush
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.5)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
    return {"completed": completed, "elapsed_s": round(time.time() - started, 1),
            "timed_out": not completed}


_INT_FIELDS = {
    "version", "fault_injected", "policy_type_applied", "process_count",
    "rt.period_ns", "rt.priority_fifo", "rt.samples", "rt.deadline_misses",
    "rt.max_lateness_ns", "rt.last_lateness_ns", "worker.initial_pid",
    "worker.current_pid", "worker.restarts", "worker.crash_detected",
    "ipc.messages_received",
}


# Scalar fields a genuine probe report always carries. A block that
# is missing any of them (or carries one as non-numeric text) is not
# a report at all - it is a truncated or corrupt capture, and the
# verdict logic must never see it: its defaults would read missing
# counters as "zero misses, zero restarts" and call the run healthy.
_REQUIRED_FIELDS = {
    "version", "fault_injected", "policy_type_applied", "process_count",
    "rt.period_ns", "rt.priority_fifo", "rt.samples", "rt.deadline_misses",
    "rt.max_lateness_ns", "rt.last_lateness_ns", "worker.initial_pid",
    "worker.current_pid", "worker.restarts", "worker.crash_detected",
    "ipc.messages_received",
}


def _validate_report(rep):
    """True only for a complete, self-consistent probe report."""
    if rep is None:
        return False
    for key in _REQUIRED_FIELDS:
        if not isinstance(rep.get(key), int):
            return False
    for key in ("sysname", "release", "machine"):
        if key not in rep:
            return False
    # The inventory must list exactly as many processes as it counts.
    if len(rep.get("processes", [])) != rep["process_count"]:
        return False
    for proc in rep["processes"]:
        for key in ("pid", "name", "threads", "uid", "priority", "type_id"):
            if key not in proc:
                return False
    return True


def parse_serial_log(text):
    """Extract the probe's key=value report block from a serial log.

    Returns (report_dict_or_None, progress_lines). The report dict has
    scalar keys plus 'processes': a list of per-process dicts.

    The probe prints exactly one report block per boot, so the first
    complete, valid block in the log is the report; anything after it
    (a concatenated log from another boot, a partial block) is
    ignored rather than allowed to overwrite it. Blocks that fail
    validation - missing fields, a non-numeric counter, a process
    count that disagrees with the rows - are discarded the same way:
    a corrupt capture yields NO REPORT, never a fabricated verdict.
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    report = None
    progress = []
    in_block = False
    current = None
    current_valid = True
    for line in lines:
        stripped = line.strip()
        if stripped == REPORT_BEGIN:
            in_block = True
            current = {"processes": []}
            current_valid = True
            continue
        if stripped == REPORT_END:
            if current is not None and current_valid and \
                    report is None and _validate_report(current):
                report = current
            in_block = False
            current = None
            continue
        if in_block and current is not None and "=" in stripped:
            key, value = stripped.split("=", 1)
            if key == "process":
                proc = {}
                for field in value.split(","):
                    if ":" in field:
                        fkey, fval = field.split(":", 1)
                        proc[fkey] = int(fval) if fval.lstrip("-").isdigit() else fval
                current["processes"].append(proc)
            elif key in _INT_FIELDS:
                try:
                    current[key] = int(value)
                except ValueError:
                    # A counter that is not a number corrupts the
                    # whole block; never pass the string downstream
                    # (the verdict compares these fields numerically).
                    current_valid = False
            else:
                current[key] = value
        elif stripped.startswith("[watchtower]") or stripped.startswith("[supervisor]"):
            progress.append(stripped)
    return report, progress


# --------------------------------------------------------------------------
# Static image audit
# --------------------------------------------------------------------------

class Entry:
    """One file entry parsed from a mkifs buildfile."""

    def __init__(self, path, perms=None, uid=None, gid=None,
                 is_link=False, inline=None, host=None):
        self.path = path
        self.perms = perms
        self.uid = uid
        self.gid = gid
        self.is_link = is_link
        self.inline = inline
        # The host-side source (the right-hand side of path=host).
        # The audit needs it: mkifs inherits a host file's mode when
        # no perms= is spelled out, a debug agent can hide behind an
        # innocent image name, and a passwd/startup script shipped
        # from a host file still has content worth inspecting.
        self.host = host

    @property
    def basename(self):
        return self.path.rsplit("/", 1)[-1]

    @property
    def host_basename(self):
        return self.host.rsplit("/", 1)[-1] if self.host else None


def _strip_comment(line):
    return line.split("#", 1)[0].rstrip()


def parse_buildfile(text):
    """Parse a mkifs buildfile into (entries, startup_script_text).

    Understands the subset of buildfile syntax these images use:
    [attrs] path=hostfile, [attrs] path = { inline content },
    [type=link] a=b, bare filenames, and [+script] blocks.
    """
    entries = []
    script_parts = []
    lines = text.splitlines()
    i = 0
    in_boot_block = False
    while i < len(lines):
        raw = lines[i]
        i += 1
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if in_boot_block:
            if line == "}":
                in_boot_block = False
            continue
        if line.startswith("[virtual"):
            if line.endswith("{"):
                in_boot_block = True
            continue
        if line.startswith("[search") or line.startswith("[image"):
            continue

        # Block openers: [+script] name = {   or   [attrs] path = {
        m = re.match(r"(?:\[([^\]]*)\]\s*)?(\S+)\s*=\s*\{\s*$", line)
        if m:
            attrs, name = m.group(1) or "", m.group(2)
            body = []
            while i < len(lines) and lines[i].strip() != "}":
                body.append(lines[i])
                i += 1
            i += 1  # skip closing brace
            content = "\n".join(body)
            if "+script" in attrs or name == "startup-script":
                script_parts.append(content)
            else:
                entries.append(Entry(name, perms=_parse_perms(attrs),
                                     uid=_parse_int(attrs, "uid"),
                                     gid=_parse_int(attrs, "gid"),
                                     inline=content))
            continue

        # Single-line entries.
        m = re.match(r"(?:\[([^\]]*)\]\s*)?(\S+?)(?:\s*=\s*(\S+))?\s*$", line)
        if not m:
            continue
        attrs, name, host = m.group(1) or "", m.group(2), m.group(3)
        if "+script" in attrs or name == "startup-script":
            # A startup script can also be shipped from a host file
            # ([+script] startup-script=/path/to/script) - a perfectly
            # normal mkifs form. Its content is script text, not a
            # file entry: read it in so the boot checks can scan it.
            if host:
                content = _read_host_text(host)
                if content is not None:
                    script_parts.append(content)
            continue
        entries.append(Entry(name, perms=_parse_perms(attrs),
                             uid=_parse_int(attrs, "uid"),
                             gid=_parse_int(attrs, "gid"),
                             is_link=("type=link" in attrs.replace(" ", "")),
                             host=host))
    return entries, "\n".join(script_parts)


def _read_host_text(host):
    """Content of a host file referenced by a buildfile, or None.

    Only plain existing paths resolve; search-path names and
    unsubstituted @STAGE@-style references return None, and callers
    treat the content as uninspectable rather than as absent.
    """
    if not host:
        return None
    try:
        path = Path(host)
        if not path.is_file():
            return None
        return path.read_text(errors="replace")
    except OSError:
        return None


def _effective_perms(entry):
    """The mode an entry will actually carry in the image.

    An explicit perms= wins. Without one, mkifs inherits the host
    file's mode - so stat the host file when it resolves. Links and
    unresolvable sources return None (not checked here; the built
    image's own listing is cross-checked separately).
    """
    if entry.perms is not None:
        return entry.perms
    if entry.is_link or not entry.host:
        return None
    try:
        path = Path(entry.host)
        if path.is_file():
            return path.stat().st_mode & 0o7777
    except OSError:
        pass
    return None


def _parse_perms(attrs):
    m = re.search(r"perms=([0-7]+)", attrs)
    return int(m.group(1), 8) if m else None


def _parse_int(attrs, key):
    m = re.search(rf"{key}=(\d+)", attrs)
    return int(m.group(1)) if m else None


def _check(name, status, detail):
    return {"name": name, "status": status, "detail": detail}


def _strip_shell_comment(line):
    """Drop a shell comment: a # at the start of a word ends the line."""
    for i, ch in enumerate(line):
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _launched_agents(text):
    """Debug agents a script text actually launches.

    The text is tokenised the way a shell would read it: comments are
    stripped, words are split on whitespace and the shell operators
    ; & | ( ) < > and quotes, and a word counts as a launch when it
    sits in command position (start of a command, after an operator,
    after `on`, or after an environment assignment) - or when it is
    the value of an assignment, which is how a launch gets hidden
    behind a variable. Matching is on the basename, case-insensitive,
    so /proc/boot/qconn, `qconn;`, `qconn>/dev/null`, "qconn" and
    AGENT=qconn are all the same launch.
    """
    agents = {a.lower() for a in REMOTE_DEBUG_AGENTS}
    found = set()
    for raw_line in (text or "").splitlines():
        line = _strip_shell_comment(raw_line)
        tokens = [t for t in re.split(r"([\s;&|()<>\"']+)", line) if t != ""]
        command_position = True
        for tok in tokens:
            if re.fullmatch(r"[\s;&|()<>\"']+", tok):
                if any(c in tok for c in ";&|()"):
                    command_position = True
                continue
            base = tok.rsplit("/", 1)[-1].lower()
            if "=" in tok and not tok.startswith("/"):
                # NAME=value: an agent bound to a variable is a
                # launch waiting for its $NAME line.
                value_base = tok.split("=", 1)[1].rsplit("/", 1)[-1].lower()
                if value_base in agents:
                    found.add(value_base)
                continue    # the command itself may still follow
            if command_position and base in agents:
                found.add(base)
            command_position = (tok == "on")
    return sorted(found)


# Passwords that are "set" but might as well not be.
KNOWN_DEFAULT_PASSWORDS = {
    "password", "admin", "qnx", "root", "default", "123456", "letmein",
}


def audit_entries(entries, script_text, source):
    """Run the named audit checks over parsed buildfile entries."""
    checks = []

    setuid = [e.path for e in entries
              if (p := _effective_perms(e)) is not None and (p & 0o6000)]
    if setuid:
        checks.append(_check(
            "setuid/setgid binaries", "FAIL",
            f"{source}: setuid/setgid bits on: {', '.join(setuid)}"))
    else:
        checks.append(_check(
            "setuid/setgid binaries", "PASS",
            f"{source}: no file carries setuid/setgid bits"))

    writable = [e.path for e in entries
                if (p := _effective_perms(e)) is not None and (p & 0o002)]
    if writable:
        checks.append(_check(
            "world-writable files", "FAIL",
            f"{source}: world-writable: {', '.join(writable)}"))
    else:
        checks.append(_check(
            "world-writable files", "PASS",
            f"{source}: no world-writable files"))

    # A debug agent is caught under its image name or under the name
    # of the host file it was copied in from - shipping qconn as
    # "nethelper" does not make it less of a debug agent. Matching is
    # case-insensitive: QNX file names are case-sensitive, so a
    # case-mangled copy still runs.
    agent_entries = []
    shell_entries = []
    for e in entries:
        names_l = {e.basename.lower()}
        if e.host_basename:
            names_l.add(e.host_basename.lower())
        if names_l & {a.lower() for a in REMOTE_DEBUG_AGENTS}:
            agent_entries.append(e.path)
        elif names_l & {s.lower() for s in INTERACTIVE_SHELLS}:
            shell_entries.append(e.path)
    if agent_entries:
        checks.append(_check(
            "debug shells / remote debug agents", "FAIL",
            f"{source}: remote debug agent in image: {', '.join(sorted(agent_entries))}"
            + (f"; interactive shell also present: {', '.join(sorted(shell_entries))}" if shell_entries else "")))
    elif shell_entries:
        checks.append(_check(
            "debug shells / remote debug agents", "WARN",
            f"{source}: interactive shell in boot image: {', '.join(sorted(shell_entries))}"))
    else:
        checks.append(_check(
            "debug shells / remote debug agents", "PASS",
            f"{source}: no shell, no debug agent in image"))

    # The policy only counts if it is the real thing at the path the
    # boot actually loads (/proc/boot/secpol.bin, the image root):
    # not a link, not an empty placeholder, not a file parked at some
    # other path - and, when the image has a startup script, the
    # script must load it with secpolpush.
    policy_entries = [e for e in entries if e.basename.lower() == "secpol.bin"]
    valid_policy = []
    for e in policy_entries:
        if e.is_link or e.path.lower() != "secpol.bin":
            continue
        if e.inline is not None and not e.inline.strip():
            continue                    # empty placeholder
        host_text = _read_host_text(e.host) if e.host else None
        if e.host and host_text is not None and not host_text.strip():
            continue                    # empty host file
        valid_policy.append(e)
    if valid_policy and script_text and \
            "secpolpush" not in _script_command_names(script_text):
        checks.append(_check(
            "security policy present", "FAIL",
            f"{source}: secpol.bin is in the image but the startup "
            "script never loads it (no secpolpush)"))
    elif valid_policy:
        checks.append(_check(
            "security policy present", "PASS",
            f"{source}: secpol.bin is in the image"))
    elif policy_entries:
        checks.append(_check(
            "security policy present", "FAIL",
            f"{source}: secpol.bin is not a usable policy at "
            "/proc/boot/secpol.bin (link, empty, or wrong path)"))
    else:
        checks.append(_check(
            "security policy present", "FAIL",
            f"{source}: no secpol.bin in the image - the kernel runs "
            "with no security policy"))

    passwd = [e for e in entries
              if e.basename.lower() in ("passwd", "shadow")]
    empty_pw = []
    default_pw = []
    uninspectable = []
    for e in passwd:
        content = e.inline if e.inline is not None \
            else _read_host_text(e.host)
        if content is None:
            # An account database we cannot read is not a PASS: the
            # normal mkifs form ships it from a host file, and its
            # content is exactly what this check exists to inspect.
            uninspectable.append(e.basename)
            continue
        for line in content.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) >= 2:
                if fields[1] == "":
                    empty_pw.append(f"{e.basename}:{fields[0]}")
                elif fields[1] == fields[0] or \
                        fields[1].lower() in KNOWN_DEFAULT_PASSWORDS:
                    default_pw.append(f"{e.basename}:{fields[0]}")
    if empty_pw or default_pw:
        detail = f"{source}: "
        parts = []
        if empty_pw:
            parts.append(f"empty password for: {', '.join(empty_pw)}")
        if default_pw:
            parts.append(f"default password for: {', '.join(default_pw)}")
        checks.append(_check(
            "empty/default passwords", "FAIL", detail + "; ".join(parts)))
    elif uninspectable:
        checks.append(_check(
            "empty/default passwords", "WARN",
            f"{source}: account database present but could not be "
            f"inspected: {', '.join(uninspectable)}"))
    elif passwd:
        checks.append(_check(
            "empty/default passwords", "PASS",
            f"{source}: account database present, no empty or "
            "default passwords"))
    else:
        checks.append(_check(
            "empty/default passwords", "PASS",
            f"{source}: no account database in the image"))

    # Scan the startup script and every inline file body: a second
    # script shipped as a data file and called from the first is a
    # classic place to hide a launch.
    scan_text = script_text or ""
    for e in entries:
        if e.inline:
            scan_text += "\n" + e.inline
    launched = _launched_agents(scan_text)
    if launched:
        checks.append(_check(
            "debug services started at boot", "FAIL",
            f"{source}: startup script launches: {', '.join(launched)}"))
    else:
        checks.append(_check(
            "debug services started at boot", "PASS",
            f"{source}: startup script starts no debug services"))
    return checks


def _script_command_names(text):
    """Basenames of commands a script invokes (first token per command)."""
    names = set()
    for raw_line in (text or "").splitlines():
        line = _strip_shell_comment(raw_line)
        for cmd in re.split(r"[;&|]", line):
            words = cmd.split()
            if words:
                names.add(words[0].rsplit("/", 1)[-1].lower())
    return names


def audit_listing(listing, source, expected=None):
    """Checks over a dumpifs -v listing of a built image.

    `listing` is the entry dicts from image_listing(): the modes the
    files actually carry in the image are checked here, which is the
    point of a cross-check - a buildfile can say anything, the image
    is what ships. When `expected` (a set of basenames) is given, the
    listing must also contain those files: an image that silently
    lost its payload passes every absence check above while being
    useless, so presence of the essentials is verified too.
    """
    checks = []
    basenames = {e["name"].rsplit("/", 1)[-1] for e in listing}
    basenames_l = {b.lower() for b in basenames}

    with_modes = [e for e in listing
                  if e["mode"] is not None and not e["is_link"]]
    if with_modes:
        setuid = sorted(e["name"] for e in with_modes if e["mode"] & 0o6000)
        if setuid:
            checks.append(_check(
                "setuid/setgid binaries", "FAIL",
                f"{source}: setuid/setgid bits on: {', '.join(setuid)}"))
        else:
            checks.append(_check(
                "setuid/setgid binaries", "PASS",
                f"{source}: no file carries setuid/setgid bits"))
        writable = sorted(e["name"] for e in with_modes if e["mode"] & 0o002)
        if writable:
            checks.append(_check(
                "world-writable files", "FAIL",
                f"{source}: world-writable: {', '.join(writable)}"))
        else:
            checks.append(_check(
                "world-writable files", "PASS",
                f"{source}: no world-writable files"))

    agents = sorted(basenames_l & {a.lower() for a in REMOTE_DEBUG_AGENTS})
    shells = sorted(basenames_l & {s.lower() for s in INTERACTIVE_SHELLS})
    if agents:
        checks.append(_check(
            "debug shells / remote debug agents", "FAIL",
            f"{source}: remote debug agent in image: {', '.join(agents)}"))
    elif shells:
        checks.append(_check(
            "debug shells / remote debug agents", "WARN",
            f"{source}: interactive shell in boot image: {', '.join(shells)}"))
    else:
        checks.append(_check(
            "debug shells / remote debug agents", "PASS",
            f"{source}: no shell, no debug agent in image"))
    if "secpol.bin" in basenames_l:
        checks.append(_check(
            "security policy present", "PASS",
            f"{source}: secpol.bin is in the image"))
    else:
        checks.append(_check(
            "security policy present", "FAIL",
            f"{source}: no secpol.bin in the image"))
    if expected is not None:
        missing = sorted({e.lower() for e in expected} - basenames_l)
        if missing:
            checks.append(_check(
                "expected files present", "FAIL",
                f"{source}: image is missing: {', '.join(missing)}"))
        else:
            checks.append(_check(
                "expected files present", "PASS",
                f"{source}: all expected files are in the image"))
    return checks


def audit_buildfile_text(text, source):
    entries, script = parse_buildfile(text)
    return audit_entries(entries, script, source)


# --------------------------------------------------------------------------
# Verdict + rendering
# --------------------------------------------------------------------------

def runtime_verdict(report, mode):
    """(status, explanation) for the runtime half of the report."""
    if report is None:
        return "NO REPORT", "the probe produced no report block - boot or probe failure"
    misses = report.get("rt.deadline_misses", 0)
    restarts = report.get("worker.restarts", 0)
    crash = report.get("worker.crash_detected", 0)
    if mode == "fault":
        if crash and misses >= 1:
            return ("FAULTS DETECTED",
                    f"injected crash detected and worker restarted "
                    f"({restarts} restart(s)); injected deadline overrun "
                    f"recorded ({misses} miss(es))")
        return ("FAULT MISSED",
                f"fault was injected but detection is incomplete "
                f"(crash_detected={crash}, deadline_misses={misses})")
    if misses == 0 and restarts == 0:
        return ("HEALTHY",
                "real-time task met every deadline; supervised worker "
                "never restarted")
    return ("ANOMALIES",
            f"deadline_misses={misses}, worker_restarts={restarts} "
            "in a run with no injected fault")


def security_verdict(checks):
    if not checks:
        # No checks ran (e.g. `parse` re-rendering a serial log):
        # say so, never claim a pass over an empty audit.
        return "NOT RUN (no checks performed)"
    fails = sum(1 for c in checks if c["status"] == "FAIL")
    warns = sum(1 for c in checks if c["status"] == "WARN")
    if fails:
        return f"FAIL ({fails} failing check(s), {warns} warning(s))"
    if warns:
        return f"WARN ({warns} warning(s))"
    return "PASS (all checks)"


def _fmt_ns(ns):
    if ns is None:
        return "-"
    if ns >= 1_000_000:
        return f"{ns / 1e6:.2f} ms"
    if ns >= 1_000:
        return f"{ns / 1e3:.1f} us"
    return f"{ns} ns"


def render_text(report, checks, meta):
    out = []
    out.append("=" * 68)
    out.append("WATCHTOWER - QNX HEALTH & SECURITY AUDIT")
    out.append("=" * 68)
    out.append(f"Generated:  {meta['generated_at']}")
    out.append(f"Mode:       {meta['mode']}")
    if meta.get("image"):
        out.append(f"Image:      {meta['image']}")
    if meta.get("serial_log"):
        out.append(f"Serial log: {meta['serial_log']}")
    out.append("")
    if meta["mode"] == "audit":
        out.append("RUNTIME: not run (static audit only)")
    else:
        rv, why = runtime_verdict(report, meta["mode"])
        out.append(f"RUNTIME: {rv} - {why}")
    out.append(f"SECURITY: {security_verdict(checks)}")
    out.append("")
    if report is not None:
        out.append("-- Target (from the probe, on QNX) " + "-" * 31)
        out.append(f"System:     {report.get('sysname', '?')} "
                   f"{report.get('release', '?')} ({report.get('machine', '?')})")
        out.append(f"Policy:     watchtower_t "
                   f"{'applied' if report.get('policy_type_applied') else 'NOT applied'}")
        out.append(f"Processes:  {report.get('process_count', 0)}")
        for p in report.get("processes", []):
            out.append(f"  pid {p.get('pid', '?'):>6}  {p.get('name', '?'):<20} "
                       f"threads={p.get('threads', '?')} uid={p.get('uid', '?')} "
                       f"prio={p.get('priority', '?')} type_id={p.get('type_id', '?')}")
        out.append("")
        out.append("-- Real-time behaviour " + "-" * 45)
        out.append(f"Period:          {report.get('rt.period_ns', 0) / 1e6:.0f} ms "
                   f"(SCHED_FIFO {'on' if report.get('rt.priority_fifo') else 'unavailable'})")
        out.append(f"Samples:         {report.get('rt.samples', 0)}")
        out.append(f"Deadline misses: {report.get('rt.deadline_misses', 0)}")
        out.append(f"Max lateness:    {_fmt_ns(report.get('rt.max_lateness_ns'))}")
        out.append("")
        out.append("-- Supervised worker " + "-" * 47)
        out.append(f"Initial pid:     {report.get('worker.initial_pid', '?')}")
        out.append(f"Final pid:       {report.get('worker.current_pid', '?')}")
        out.append(f"Restarts:        {report.get('worker.restarts', 0)}")
        out.append(f"Crash detected:  {'yes' if report.get('worker.crash_detected') else 'no'}")
        out.append(f"IPC messages handled by the probe server: "
                   f"{report.get('ipc.messages_received', 0)}")
        out.append("")
    out.append("-- Static image audit " + "-" * 46)
    for c in checks:
        out.append(f"[{c['status']:<4}] {c['name']:<38} {c['detail']}")
    out.append("")
    return "\n".join(out)


def _report_verdicts(report, checks, meta):
    """(runtime_status, runtime_detail) shared by all renderers.

    Audit mode never boots the probe, so its runtime line is
    NOT RUN in every format - not the NO REPORT failure text that
    runtime_verdict(None, ...) would produce.
    """
    if meta["mode"] == "audit":
        return "NOT RUN", "static audit only - the probe was not booted"
    return runtime_verdict(report, meta["mode"])


def render_json(report, checks, meta):
    rv, why = _report_verdicts(report, checks, meta)
    payload = {
        "tool": "watchtower",
        "generated_at": meta["generated_at"],
        "mode": meta["mode"],
        "image": meta.get("image"),
        "serial_log": meta.get("serial_log"),
        "verdict": {
            "runtime": rv,
            "runtime_detail": why,
            "security": security_verdict(checks),
        },
        "target_report": report,
        "audit_checks": checks,
    }
    return json.dumps(payload, indent=2) + "\n"


def render_html(report, checks, meta):
    rv, why = _report_verdicts(report, checks, meta)
    sv = security_verdict(checks)

    def esc(x):
        return html.escape(str(x))

    proc_rows = ""
    if report:
        for p in report.get("processes", []):
            proc_rows += ("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td>"
                          "<td>{}</td><td>{}</td></tr>").format(
                esc(p.get("pid", "?")), esc(p.get("name", "?")),
                esc(p.get("threads", "?")), esc(p.get("uid", "?")),
                esc(p.get("priority", "?")), esc(p.get("type_id", "?")))
    check_rows = ""
    for c in checks:
        cls = {"PASS": "pass", "WARN": "warn", "FAIL": "fail"}[c["status"]]
        check_rows += (f"<tr><td class='{cls}'>{esc(c['status'])}</td>"
                       f"<td>{esc(c['name'])}</td><td>{esc(c['detail'])}</td></tr>")
    rt_section = ""
    if report:
        rt_section = f"""
<h2>Real-time behaviour</h2>
<table>
<tr><th>Period</th><td>{report.get('rt.period_ns', 0) / 1e6:.0f} ms</td></tr>
<tr><th>Samples</th><td>{esc(report.get('rt.samples', 0))}</td></tr>
<tr><th>Deadline misses</th><td>{esc(report.get('rt.deadline_misses', 0))}</td></tr>
<tr><th>Max lateness</th><td>{esc(_fmt_ns(report.get('rt.max_lateness_ns')))}</td></tr>
</table>
<h2>Supervised worker</h2>
<table>
<tr><th>Initial pid</th><td>{esc(report.get('worker.initial_pid', '?'))}</td></tr>
<tr><th>Final pid</th><td>{esc(report.get('worker.current_pid', '?'))}</td></tr>
<tr><th>Restarts</th><td>{esc(report.get('worker.restarts', 0))}</td></tr>
<tr><th>Crash detected</th><td>{'yes' if report.get('worker.crash_detected') else 'no'}</td></tr>
<tr><th>IPC messages handled</th><td>{esc(report.get('ipc.messages_received', 0))}</td></tr>
</table>
<h2>Processes on target</h2>
<table>
<tr><th>pid</th><th>name</th><th>threads</th><th>uid</th><th>priority</th><th>type_id</th></tr>
{proc_rows}
</table>"""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Watchtower - QNX Health &amp; Security Audit</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 56rem;
       padding: 0 1rem; color: #1a1a1a; }}
h1 {{ font-size: 1.4rem; }} h2 {{ font-size: 1.1rem; margin-top: 1.6rem; }}
table {{ border-collapse: collapse; width: 100%; margin: .5rem 0; }}
th, td {{ border: 1px solid #ccc; padding: .35rem .6rem; text-align: left;
         font-size: .92rem; }}
th {{ background: #f2f2f2; }}
.pass {{ color: #0a7d2c; font-weight: 600; }}
.warn {{ color: #b26a00; font-weight: 600; }}
.fail {{ color: #b00020; font-weight: 600; }}
.verdict {{ background: #f7f7f7; border: 1px solid #ddd; padding: .8rem 1rem; }}
code {{ background: #f2f2f2; padding: 0 .3rem; }}
</style>
</head>
<body>
<h1>Watchtower - QNX Health &amp; Security Audit</h1>
<p>Generated {esc(meta['generated_at'])} &middot; mode <code>{esc(meta['mode'])}</code>
&middot; target {esc(report.get('sysname', '?') if report else '?')}
 {esc(report.get('release', '?') if report else '')}</p>
<div class="verdict">
<p><strong>Runtime:</strong> {esc(rv)} - {esc(why)}</p>
<p><strong>Security:</strong> {esc(sv)}</p>
</div>
{rt_section}
<h2>Static image audit</h2>
<table>
<tr><th>Status</th><th>Check</th><th>Detail</th></tr>
{check_rows}
</table>
</body>
</html>
"""


def write_reports(report, checks, meta, outdir):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "report.txt").write_text(render_text(report, checks, meta))
    (outdir / "report.html").write_text(render_html(report, checks, meta))
    (outdir / "report.json").write_text(render_json(report, checks, meta))
    return outdir


def make_meta(mode, image=None, serial_log=None):
    return {
        "generated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "mode": mode,
        "image": str(image) if image else None,
        "serial_log": str(serial_log) if serial_log else None,
    }


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_run(args):
    for opt in ("seconds", "period_ms", "timeout"):
        value = getattr(args, opt)
        if value is not None and value <= 0:
            raise SystemExit(f"--{opt.replace('_', '-')} must be positive")
    env = tool_env()
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    mode = "fault" if args.inject_fault else "healthy"
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = Path(args.outdir) if args.outdir else BUILD_DIR / f"run-{mode}-{stamp}"

    compile_probe(env, BUILD_DIR)
    compile_policy(env, BUILD_DIR)

    probe_args = ""
    if args.inject_fault:
        probe_args += " --inject-fault"
    if args.seconds is not None:
        probe_args += f" --seconds {args.seconds}"
    if args.period_ms is not None:
        probe_args += f" --period-ms {args.period_ms}"
    probe_args = probe_args.strip()

    resolved = resolve_buildfile(HARDENED_BUILD, BUILD_DIR, probe_args)
    ifs = build_image(env, resolved, BUILD_DIR, f"watchtower-{mode}")
    outdir.mkdir(parents=True, exist_ok=True)
    serial_log = outdir / "serial.log"
    # A reused --outdir must not let a previous run's log leak into
    # this one: run_qemu watches the file for the report marker, and
    # a stale marker would end the boot early and mislabel the run.
    serial_log.unlink(missing_ok=True)

    result = run_qemu(ifs, serial_log, args.timeout)
    print(f"QEMU run: completed={result['completed']} "
          f"elapsed={result['elapsed_s']}s timed_out={result['timed_out']}")

    text = serial_log.read_text(errors="replace") if serial_log.exists() else ""
    report, _progress = parse_serial_log(text)

    checks = audit_buildfile_text(resolved, f"buildfile:{HARDENED_BUILD.name}")
    names = image_listing(env, ifs)
    if names is None:
        # The cross-check is part of the run's verdict (cmd_audit
        # treats an unavailable listing as failure too); silently
        # skipping it would let a run pass on half its audit.
        checks.append(_check(
            "built-image cross-check", "FAIL",
            "dumpifs listing unavailable - the built image could "
            "not be cross-checked"))
    else:
        checks += audit_listing(
            names, "image:dumpifs",
            expected={"watchtower_probe", "devc-ser8250"})

    meta = make_meta(mode, image=ifs, serial_log=serial_log)
    write_reports(report, checks, meta, outdir)
    print()
    print(render_text(report, checks, meta))
    print(f"Reports written to {outdir}/")

    rv, _ = runtime_verdict(report, mode)
    ok_runtime = (rv == "HEALTHY") if mode == "healthy" else (rv == "FAULTS DETECTED")
    ok_security = all(c["status"] != "FAIL" for c in checks)
    return 0 if (ok_runtime and ok_security) else 1


def cmd_audit(args):
    checks = []
    status = 0
    targets = []
    if args.buildfile:
        targets.append(Path(args.buildfile))
    else:
        targets = [HARDENED_BUILD, SLOPPY_BUILD]
    for bf in targets:
        text = Path(bf).read_text()
        checks += audit_buildfile_text(text, f"buildfile:{Path(bf).name}")
    if args.image:
        names = image_listing(tool_env(), Path(args.image))
        if names is None:
            print("dumpifs listing unavailable for the image", file=sys.stderr)
            status = 1
        else:
            checks += audit_listing(names, f"image:{Path(args.image).name}")
    meta = make_meta("audit")
    print(render_text(None, checks, meta))
    if any(c["status"] == "FAIL" for c in checks):
        status = 1
    if args.outdir:
        write_reports(None, checks, meta, Path(args.outdir))
        print(f"Reports written to {args.outdir}/")
    return status


def cmd_parse(args):
    text = Path(args.log).read_text(errors="replace")
    report, _progress = parse_serial_log(text)
    mode = "fault" if (report and report.get("fault_injected")) else "healthy"
    checks = []
    meta = make_meta(mode, serial_log=args.log)
    print(render_text(report, checks, meta))
    if args.outdir:
        write_reports(report, checks, meta, Path(args.outdir))
        print(f"Reports written to {args.outdir}/")
    if report is None:
        return 1
    # The exit status means the same thing as in `run`: 0 only when
    # the verdict is the expected one for the mode. A log full of
    # anomalies is not a successful parse just because it parsed.
    rv, _ = runtime_verdict(report, mode)
    ok = (rv == "HEALTHY") if mode == "healthy" else (rv == "FAULTS DETECTED")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="watchtower",
        description="QNX boot-and-audit pipeline: build an image, boot it "
                    "in QEMU, audit what runs.")
    sub = ap.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="full pipeline: build, boot, audit, report")
    p_run.add_argument("--inject-fault", action="store_true",
                       help="kill the worker and overrun a deadline on target")
    p_run.add_argument("--seconds", type=int, default=None,
                       help="probe run duration (default 20)")
    p_run.add_argument("--period-ms", type=int, default=None,
                       help="real-time task period (default 50)")
    p_run.add_argument("--timeout", type=int, default=240,
                       help="QEMU timeout in seconds (default 240)")
    p_run.add_argument("--outdir", default=None,
                       help="where to write serial.log and reports")
    p_run.set_defaults(func=cmd_run)

    p_audit = sub.add_parser("audit", help="static image audit only (no boot)")
    p_audit.add_argument("--buildfile", default=None,
                         help="audit one buildfile (default: both shipped ones)")
    p_audit.add_argument("--image", default=None,
                         help="also cross-check a built IFS via dumpifs")
    p_audit.add_argument("--outdir", default=None)
    p_audit.set_defaults(func=cmd_audit)

    p_parse = sub.add_parser("parse", help="parse an existing serial log")
    p_parse.add_argument("log")
    p_parse.add_argument("--outdir", default=None)
    p_parse.set_defaults(func=cmd_parse)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
