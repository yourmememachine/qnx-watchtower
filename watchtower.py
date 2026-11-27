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
       policy, empty passwords - and audit the security policy
       itself: what it declares, what it grants beyond the
       documented baseline, and whether the processes that ran
       match it
    7. render a health & security report (text, HTML, JSON) with
       finding ids, severities, remediations, and a release
       verdict alongside the runtime and security verdicts

With --inject-fault the probe kills its supervised worker mid-run and
deliberately overruns a real-time deadline; the report then has to
show both detections, which is the demo centrepiece.

Usage:
    ./watchtower.py run [--inject-fault] [--outdir DIR] [--timeout S]
    ./watchtower.py audit [--buildfile FILE] [--image FILE]
    ./watchtower.py parse SERIAL_LOG [--outdir DIR]
    ./watchtower.py verify-evidence   (offline evidence check)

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
    if report is not None:
        # Sample accounting: the probe's own startup line states
        # the configured period and duration, so the expected
        # sample count is derivable from the capture itself -
        # expected = duration / period. (Derived host-side from
        # the probe's line, not a probe counter; see TIMING.md.)
        for line in progress:
            m = re.search(r"period=(\d+)ms duration=(\d+)s", line)
            if m:
                period_ms, duration_s = int(m.group(1)), int(m.group(2))
                if period_ms > 0:
                    report["rt.expected_samples"] = \
                        duration_s * 1000 // period_ms
                break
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
# Security-policy quality audit
# --------------------------------------------------------------------------
#
# The checks above ask whether a policy EXISTS. These ask whether
# it is any good: what it declares, what it grants, and whether the
# processes that actually ran match it. The baseline below is the
# shipped policy's own grant set - the abilities and rules the
# design documents as necessary (see the comments in
# image/secpol.txt). Anything beyond the baseline is attack
# surface the typed process holds for no documented reason;
# anything missing from it is an operation the probe will be
# denied at runtime.

BASELINE_ABILITIES = {
    "watchtower_t": {
        "pathspace", "spawn", "fork", "wait", "signal", "timer",
        "priority", "schedule", "event", "channel_connect",
        "settypeid",
    },
}
BASELINE_CHANNEL_ALLOWS = {
    ("watchtower_t", "watchtower_t"),
    ("watchtower_t", "default"),
    ("default", "watchtower_t"),
}
BASELINE_ATTACHES = {("default", "/dev/ser1")}

# Processes that legitimately run in the default type (id 0): the
# kernel/process manager itself and the serial driver. The probe's
# supervisor is also default-type BY DESIGN (documented in
# image/secpol.txt); audit_policy_correspondence allows exactly
# one instance of the probe's own binary there and flags the rest.
DEFAULT_TYPE_OK = ("procnto", "devc-ser8250")


def parse_policy(text):
    """Parse a secpol source file into its declarations and rules.

    Understands the subset of the secpol language this project
    uses: `type NAME;`, `allow_attach TYPE PATH;`,
    `allow SRC DST : channel connect;`, and
    `allow TYPE self : ability { name, name : params, ... };`.
    Comments (# to end of line) are stripped first.
    """
    clean = "\n".join(_strip_shell_comment(line)
                      for line in (text or "").splitlines())
    stmts = [" ".join(s.split()) for s in clean.split(";")]
    types = []
    for stmt in stmts:
        m = re.fullmatch(r"type (\S+)", stmt)
        if m and m.group(1) not in types:
            types.append(m.group(1))
    declared = set(types)
    abilities = {}
    channel_allows = set()
    attaches = set()
    for stmt in stmts:
        if not stmt:
            continue
        m = re.fullmatch(r"allow_attach (\S+) (\S+)", stmt)
        if m:
            attaches.add((m.group(1), m.group(2)))
            continue
        m = re.fullmatch(r"allow (\S+) (\S+) : channel connect", stmt)
        if m:
            channel_allows.add((m.group(1), m.group(2)))
            continue
        m = re.fullmatch(r"allow (\S+) self : ability \{(.*)\}", stmt)
        if m:
            # Ability names are the words in the block that are
            # not parameters: a parameterised ability reads
            # `name : type, type`, so a word naming a declared
            # type (or the ':' itself) is a parameter, and every
            # other word is an ability name. This holds whether
            # the block is comma- or newline-separated.
            names = {tok for tok in m.group(2).replace(",", " ").split()
                     if tok != ":" and tok not in declared}
            abilities.setdefault(m.group(1), set()).update(names)
            continue
    return {"types": types, "abilities": abilities,
            "channel_allows": channel_allows, "attaches": attaches}


def audit_policy(text, source):
    """Quality checks over a secpol source file (no report needed)."""
    pol = parse_policy(text)
    checks = []
    declared = set(pol["types"])

    if not declared:
        checks.append(_check(
            "policy declares its types", "FAIL",
            f"{source}: the policy declares no types - it confines "
            "nothing"))
    else:
        checks.append(_check(
            "policy declares its types", "PASS",
            f"{source}: types declared: {', '.join(pol['types'])}"))

    referenced = set()
    for src, dst in pol["channel_allows"]:
        referenced.update((src, dst))
    for typ, _path in pol["attaches"]:
        referenced.add(typ)
    referenced.update(pol["abilities"].keys())
    undeclared = sorted(referenced - declared)
    if undeclared:
        checks.append(_check(
            "policy rules reference declared types", "FAIL",
            f"{source}: rules reference undeclared type(s): "
            f"{', '.join(undeclared)}"))
    else:
        checks.append(_check(
            "policy rules reference declared types", "PASS",
            f"{source}: every rule names a declared type"))

    extra = []
    for typ, names in pol["abilities"].items():
        beyond = names - BASELINE_ABILITIES.get(typ, set())
        if beyond:
            extra.append(f"{typ}: {', '.join(sorted(beyond))}")
    extra_rules = sorted(
        f"{s}->{d}" for s, d in pol["channel_allows"]
        - BASELINE_CHANNEL_ALLOWS)
    if extra_rules:
        extra.append(f"channel allows: {', '.join(extra_rules)}")
    if extra:
        checks.append(_check(
            "policy abilities within baseline", "FAIL",
            f"{source}: grants beyond the documented baseline: "
            f"{'; '.join(extra)}"))
    else:
        checks.append(_check(
            "policy abilities within baseline", "PASS",
            f"{source}: no grants beyond the documented baseline"))

    missing = []
    for typ, names in BASELINE_ABILITIES.items():
        gone = names - pol["abilities"].get(typ, set())
        if gone:
            missing.append(f"{typ}: {', '.join(sorted(gone))}")
    if missing:
        checks.append(_check(
            "policy grants the abilities the probe needs", "WARN",
            f"{source}: baseline abilities missing (the probe "
            f"will be denied these at runtime): {'; '.join(missing)}"))
    else:
        checks.append(_check(
            "policy grants the abilities the probe needs", "PASS",
            f"{source}: all baseline abilities granted"))

    extra_attach = sorted(
        f"{t} {p}" for t, p in pol["attaches"] - BASELINE_ATTACHES)
    if extra_attach:
        checks.append(_check(
            "policy attach surface", "FAIL",
            f"{source}: allow_attach beyond the baseline: "
            f"{', '.join(extra_attach)}"))
    else:
        checks.append(_check(
            "policy attach surface", "PASS",
            f"{source}: attach surface is the documented baseline"))
    return checks


def policy_type_names(policy):
    """Type id -> name, as secpolcompile assigns them.

    Id 0 is the default type (the kernel's own, per the policy
    source's comments); the remaining declared types take ids in
    declaration order.
    """
    names = {0: "default"}
    next_id = 1
    for typ in policy["types"]:
        if typ == "default":
            continue
        names[next_id] = typ
        next_id += 1
    return names


def audit_policy_correspondence(report, policy_text, source):
    """Checks tying a probe report to the policy source.

    The booted policy is a compiled binary; the source in the repo
    is the claim. These checks test the claim against what
    actually ran: every type id on a live process must be a type
    the source declares, and processes sitting in the default
    type must be the ones the design documents there.
    """
    if report is None:
        return []
    pol = parse_policy(policy_text)
    names = policy_type_names(pol)
    checks = []

    unknown = sorted({p.get("type_id") for p in report["processes"]
                      if p.get("type_id") not in names})
    if unknown:
        checks.append(_check(
            "policy types match running processes", "FAIL",
            f"{source}: process type id(s) {', '.join(map(str, unknown))} "
            "are not declared in the policy source - the booted "
            "policy is not this policy"))
    else:
        checks.append(_check(
            "policy types match running processes", "PASS",
            f"{source}: every running process carries a declared "
            "type id"))

    supervisor_seen = 0
    outside = []
    for p in report["processes"]:
        if p.get("type_id") != 0:
            continue
        name = p.get("name", "?")
        if name.startswith(DEFAULT_TYPE_OK):
            continue
        if name == "watchtower_probe" and supervisor_seen == 0:
            supervisor_seen += 1     # the supervisor, by design
            continue
        outside.append(f"{name} (pid {p.get('pid', '?')})")
    if outside:
        checks.append(_check(
            "processes outside the policy type", "WARN",
            f"{source}: running in the default type with no "
            f"documented reason: {', '.join(outside)}"))
    else:
        checks.append(_check(
            "processes outside the policy type", "PASS",
            f"{source}: only the kernel, the serial driver and "
            "the documented supervisor run in the default type"))
    return checks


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


# Finding metadata per check name: (finding id, severity when the
# check FAILs, remediation). A check that only warns reports
# severity "medium"; a passing check has no finding. The registry
# is also the report's finding index - ids are stable across runs
# so a finding can be tracked from one report to the next.
CHECK_META = {
    "setuid/setgid binaries": (
        "WT-A01", "high",
        "Remove the setuid/setgid bits, or drop the file from the "
        "image; a boot image should not carry privilege-escalation "
        "bits on any binary."),
    "world-writable files": (
        "WT-A02", "medium",
        "Tighten the file's perms= in the buildfile (0644 or "
        "stricter); world-writable files let any process rewrite "
        "them after boot."),
    "debug shells / remote debug agents": (
        "WT-A03", "high",
        "Remove the debug agent or shell from the production image; "
        "ship it only in a separate debug image."),
    "security policy present": (
        "WT-A04", "high",
        "Ship a compiled secpol.bin at /proc/boot/secpol.bin and "
        "load it with secpolpush in the startup script."),
    "empty/default passwords": (
        "WT-A05", "high",
        "Set a real password or lock the account; empty and "
        "vendor-default passwords are public knowledge."),
    "debug services started at boot": (
        "WT-A06", "high",
        "Remove the debug service from the startup script; start "
        "it only in a debug image."),
    "expected files present": (
        "WT-A07", "medium",
        "Restore the missing file to the buildfile; the image "
        "cannot do its job without its payload."),
    "built-image cross-check": (
        "WT-A08", "medium",
        "Make dumpifs available so the built image itself is "
        "cross-checked; a run that skips the cross-check has only "
        "half an audit."),
    "policy declares its types": (
        "WT-P01", "high",
        "Declare every type the policy uses with a `type` "
        "statement; an empty or typeless policy confines nothing."),
    "policy abilities within baseline": (
        "WT-P02", "high",
        "Remove the ability from the policy, or document why the "
        "probe needs it and extend the baseline deliberately; "
        "every ability is attack surface the typed process holds."),
    "policy grants the abilities the probe needs": (
        "WT-P03", "medium",
        "Restore the missing ability; without it the probe fails "
        "at runtime when it exercises that operation."),
    "policy rules reference declared types": (
        "WT-P04", "high",
        "Declare the type, or fix the rule; a rule naming an "
        "undeclared type does not compile into the policy the "
        "author thinks they wrote."),
    "policy attach surface": (
        "WT-P05", "medium",
        "Remove the allow_attach rule, or document the device; "
        "each attached path is a name any process can open."),
    "policy types match running processes": (
        "WT-P06", "high",
        "A running process carries a type id the policy source "
        "does not declare - the booted policy is not the policy "
        "in this repository. Rebuild the policy from source."),
    "processes outside the policy type": (
        "WT-P07", "medium",
        "Move the process into the policy type with "
        "secpol_set_type_id, or document why it must stay in the "
        "default type the way the supervisor is documented."),
}


def enrich_checks(checks):
    """Copies of the checks with finding id/severity/remediation.

    Severity is the registry severity for a FAIL, "medium" for a
    WARN, and None for a PASS (no finding). Checks with no registry
    entry pass through with id/severity None rather than failing:
    a new check must never break report rendering.
    """
    out = []
    for c in checks:
        meta = CHECK_META.get(c["name"])
        e = dict(c)
        if meta is None:
            e.update({"id": None, "severity": None, "remediation": None})
        else:
            fid, sev, fix = meta
            e["id"] = fid
            e["severity"] = sev if c["status"] == "FAIL" else (
                "medium" if c["status"] == "WARN" else None)
            e["remediation"] = fix if c["status"] != "PASS" else None
        out.append(e)
    return out


def release_verdict(report, checks, meta):
    """(status, detail): one release decision over both halves.

    The runtime and security verdicts stay separate in the report;
    this is the shipping decision a release engineer actually
    makes from them. Audit mode exercises no runtime, so its
    release verdict is the audit's alone and says so.
    """
    fails = sum(1 for c in checks if c["status"] == "FAIL")
    warns = sum(1 for c in checks if c["status"] == "WARN")
    if meta["mode"] == "audit":
        if fails:
            return ("DO NOT SHIP",
                    f"static audit failed ({fails} failing check(s))")
        if warns:
            return ("SHIP WITH WARNINGS (audit only)",
                    f"static audit passed with {warns} warning(s); "
                    "runtime was not exercised")
        if checks:
            return ("SHIP (audit only)",
                    "static audit passed; runtime was not exercised")
        return ("NOT RUN", "no audit checks were performed")
    rv, _why = runtime_verdict(report, meta["mode"])
    if rv in ("NO REPORT", "ANOMALIES", "FAULT MISSED"):
        return ("DO NOT SHIP", f"runtime verdict is {rv}")
    if fails:
        return ("DO NOT SHIP",
                f"security audit failed ({fails} failing check(s))")
    if warns:
        return ("SHIP WITH WARNINGS",
                f"runtime is {rv}; security audit passed with "
                f"{warns} warning(s)")
    if not checks:
        return ("SHIP (runtime only)",
                f"runtime is {rv}; no security audit was run")
    return ("SHIP", f"runtime is {rv}; security audit passed")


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
    rel, rel_why = release_verdict(report, checks, meta)
    out.append(f"RELEASE:  {rel} - {rel_why}")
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
        if report.get("rt.expected_samples") is not None:
            out.append(f"Expected:        {report['rt.expected_samples']} "
                       "(duration / period, from the probe's startup line)")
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
    for c in enrich_checks(checks):
        tag = c["id"] or " " * 6
        out.append(f"[{c['status']:<4}] {tag:<6} {c['name']:<38} {c['detail']}")
        if c["status"] != "PASS" and c["remediation"]:
            out.append(f"       {'':<6} {'':<38} fix: {c['remediation']}")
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
    rel, rel_why = release_verdict(report, checks, meta)
    payload = {
        "tool": "watchtower",
        "schema_version": 2,
        "generated_at": meta["generated_at"],
        "mode": meta["mode"],
        "image": meta.get("image"),
        "serial_log": meta.get("serial_log"),
        "verdict": {
            "runtime": rv,
            "runtime_detail": why,
            "security": security_verdict(checks),
            "release": rel,
            "release_detail": rel_why,
        },
        "target_report": report,
        "audit_checks": enrich_checks(checks),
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
    for c in enrich_checks(checks):
        cls = {"PASS": "pass", "WARN": "warn", "FAIL": "fail"}[c["status"]]
        finding = ""
        if c["id"]:
            finding = c["id"]
            if c["severity"]:
                finding += f" &middot; {esc(c['severity'])}"
        detail = esc(c["detail"])
        if c["status"] != "PASS" and c["remediation"]:
            detail += f"<br><em>Fix: {esc(c['remediation'])}</em>"
        check_rows += (f"<tr><td class='{cls}'>{esc(c['status'])}</td>"
                       f"<td>{finding}</td>"
                       f"<td>{esc(c['name'])}</td><td>{detail}</td></tr>")
    rel, rel_why = release_verdict(report, checks, meta)
    rt_section = ""
    if report:
        rt_section = f"""
<h2>Real-time behaviour</h2>
<table>
<tr><th>Period</th><td>{report.get('rt.period_ns', 0) / 1e6:.0f} ms</td></tr>
<tr><th>Samples</th><td>{esc(report.get('rt.samples', 0))}</td></tr>
{f"<tr><th>Expected samples</th><td>{esc(report['rt.expected_samples'])} (duration / period, from the probe's startup line)</td></tr>" if report.get('rt.expected_samples') is not None else ""}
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
<p><strong>Release:</strong> {esc(rel)} - {esc(rel_why)}</p>
</div>
{rt_section}
<h2>Static image audit</h2>
<table>
<tr><th>Status</th><th>Finding</th><th>Check</th><th>Detail</th></tr>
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
# Evidence package: manifest + offline verification
# --------------------------------------------------------------------------

import hashlib
import platform


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _file_entry(path, root):
    return {"path": str(path.relative_to(root)), "sha256": _sha256(path)}


# Evidence runs and the build image each one booted (where the
# image was kept). The jitter runs' images were not kept under
# distinct names, so they carry no image entry rather than a
# guessed one.
EVIDENCE_RUNS = [
    ("healthy", "run", "watchtower-healthy.ifs"),
    ("fault", "run", "watchtower-fault.ifs"),
    ("jitter-5ms", "run", None),
    ("jitter-10ms", "run", None),
    ("audit-sloppy", "audit", None),
]


def build_manifest(evidence_dir):
    """Assemble evidence/manifest.json from the evidence on disk.

    The manifest is the package's index: what each run was, the
    verdict it produced, and a SHA-256 of every file that backs
    the claim, so `verify-evidence` (or a reader with sha256sum)
    can check the package offline, with no QNX SDP and no QEMU.
    """
    evidence_dir = Path(evidence_dir)
    runs = []
    for name, kind, image_name in EVIDENCE_RUNS:
        run_dir = evidence_dir / name
        if not run_dir.is_dir():
            continue
        entry = {"name": name, "kind": kind}
        report_json = run_dir / "report.json"
        if report_json.exists():
            payload = json.loads(report_json.read_text())
            entry["expected_verdict"] = payload.get("verdict")
            entry["reports"] = {
                f.name: _file_entry(f, evidence_dir)
                for f in sorted(run_dir.glob("report.*"))}
        serial = run_dir / "serial.log"
        if serial.exists():
            entry["serial_log"] = _file_entry(serial, evidence_dir)
        dump = run_dir / "dumpifs.txt"
        if dump.exists():
            entry["dumpifs"] = _file_entry(dump, evidence_dir)
        if image_name and (BUILD_DIR / image_name).exists():
            entry["image"] = {"path": f"build/{image_name}",
                              "sha256": _sha256(BUILD_DIR / image_name)}
        runs.append(entry)
    probe = BUILD_DIR / "watchtower_probe"
    manifest = {
        "package": "watchtower-evidence",
        "schema_version": 1,
        "generated_at": datetime.datetime.now().astimezone()
                        .isoformat(timespec="seconds"),
        "host": {"os": platform.platform(),
                 "python": platform.python_version()},
        "sdp": {"path": str(Path.home() / "qnx" / "qnx800"),
                "present": (Path.home() / "qnx" / "qnx800"
                            / "qnxsdp-env.sh").exists()},
        "build_command": "./watchtower.py run [--inject-fault]",
        "probe": ({"path": "build/watchtower_probe",
                   "sha256": _sha256(probe)} if probe.exists() else None),
        "runs": runs,
        "verify_scope": (
            "verify-evidence checks every listed file's SHA-256, "
            "re-parses each run's serial log and re-derives its "
            "runtime verdict, and re-runs the policy-quality audit "
            "on image/secpol.txt. Files under build/ are local "
            "artefacts (gitignored): absence in a fresh clone is "
            "noted, not failed; a present file must hash-match. "
            "The dumpifs cross-check inside each original run "
            "needs the QNX SDP and is covered by the hashed "
            "report files, not re-executed."),
    }
    return manifest


def cmd_evidence_manifest(args):
    evidence_dir = Path(args.evidence_dir)
    manifest = build_manifest(evidence_dir)
    out = evidence_dir / "manifest.json"
    out.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Manifest written to {out} "
          f"({len(manifest['runs'])} run(s))")
    return 0


def verify_evidence(evidence_dir):
    """Check an evidence package; returns (problems, notes).

    Files under build/ are local artefacts - the directory is
    gitignored, so a fresh clone legitimately does not have them.
    Their absence is a note, not a failure; a build artefact that
    IS present but hashes differently is a problem, because the
    bytes on disk are then not the bytes the manifest records.
    """
    evidence_dir = Path(evidence_dir)
    root = evidence_dir.parent
    problems = []
    notes = []
    manifest_path = evidence_dir / "manifest.json"
    if not manifest_path.exists():
        return ["evidence/manifest.json is missing"], notes
    manifest = json.loads(manifest_path.read_text())

    def check_file(entry, what):
        is_build = entry["path"].startswith("build/")
        path = root / entry["path"] if is_build \
            else evidence_dir / entry["path"]
        if not path.exists():
            if is_build:
                notes.append(
                    f"{what}: build artefact not present "
                    f"({entry['path']}) - expected in a fresh clone")
            else:
                problems.append(f"{what}: missing file {entry['path']}")
        elif _sha256(path) != entry["sha256"]:
            problems.append(f"{what}: SHA-256 mismatch for {entry['path']}")

    if manifest.get("probe"):
        check_file(manifest["probe"], "probe")
    for run in manifest.get("runs", []):
        name = run["name"]
        for entry in run.get("reports", {}).values():
            check_file(entry, name)
        for key in ("serial_log", "dumpifs", "image"):
            if key in run:
                check_file(run[key], name)
        serial = evidence_dir / name / "serial.log"
        expected = (run.get("expected_verdict") or {}).get("runtime")
        if serial.exists() and expected:
            report, _ = parse_serial_log(
                serial.read_text(errors="replace"))
            mode = "fault" if (report and report.get("fault_injected")) \
                else "healthy"
            rv, _why = runtime_verdict(report, mode)
            if rv != expected:
                problems.append(
                    f"{name}: re-parsed runtime verdict is {rv}, "
                    f"manifest expects {expected}")
    if POLICY_SRC.exists():
        fails = [c for c in audit_policy(POLICY_SRC.read_text(),
                                         "policy:secpol.txt")
                 if c["status"] == "FAIL"]
        if fails:
            problems.append(
                "policy audit now FAILs on: "
                + ", ".join(c["name"] for c in fails))
    return problems, notes


def cmd_verify_evidence(args):
    problems, notes = verify_evidence(Path(args.evidence_dir))
    for n in notes:
        print(f"note: {n}")
    if problems:
        for p in problems:
            print(f"FAIL: {p}")
        print(f"Evidence package FAILED verification "
              f"({len(problems)} problem(s))")
        return 1
    print("Evidence package verified: hashes match, serial logs "
          "re-parse to the recorded verdicts, policy audit passes.")
    return 0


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

    policy_text = POLICY_SRC.read_text()
    checks += audit_policy(policy_text, "policy:secpol.txt")
    checks += audit_policy_correspondence(report, policy_text,
                                          "policy:secpol.txt")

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
    if POLICY_SRC.exists():
        checks += audit_policy(POLICY_SRC.read_text(), "policy:secpol.txt")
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
    if POLICY_SRC.exists():
        policy_text = POLICY_SRC.read_text()
        checks += audit_policy(policy_text, "policy:secpol.txt")
        checks += audit_policy_correspondence(report, policy_text,
                                              "policy:secpol.txt")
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

    p_manifest = sub.add_parser(
        "evidence-manifest",
        help="write evidence/manifest.json (hashes + verdicts)")
    p_manifest.add_argument("--evidence-dir", default=str(ROOT / "evidence"))
    p_manifest.set_defaults(func=cmd_evidence_manifest)

    p_verify = sub.add_parser(
        "verify-evidence",
        help="verify the evidence package offline (no SDP/QEMU)")
    p_verify.add_argument("--evidence-dir", default=str(ROOT / "evidence"))
    p_verify.set_defaults(func=cmd_verify_evidence)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
