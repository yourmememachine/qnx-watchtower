# Watchtower — a QNX boot-and-audit pipeline

Every QNX team asks the same three questions before shipping an image:
*What is actually running on the target? Is it meeting its deadlines?
And is the image itself safe?* Watchtower answers all three with one
command. It cross-compiles a small QNX-native probe, assembles a
bootable image around it, boots the image in QEMU, listens to what the
probe reports over the serial console, statically audits the image for
classic embedded-security mistakes, and renders a health & security
report (terminal, HTML, JSON).

```
$ ./watchtower.py run
...
RUNTIME: HEALTHY - real-time task met every deadline; supervised worker never restarted
SECURITY: PASS (all checks)
```

Run it again with `--inject-fault` and the probe kills its own
supervised worker mid-run and deliberately overruns a real-time
deadline — the report then has to show both detections:

```
$ ./watchtower.py run --inject-fault
...
RUNTIME: FAULTS DETECTED - injected crash detected and worker restarted (1 restart(s)); injected deadline overrun recorded (1 miss(es))
```

**Category: Developer Tooling & Host Tools.** Watchtower is a host
tool (Python 3, standard library only) whose whole purpose is to make
building *for* QNX safer and easier to verify — and its on-target half
is genuinely QNX-native code (see *Evidence of QNX use* below).

## What the probe does on target

Three processes, one binary (`probe/probe.c`):

- **Server** — a message-passing server built on `ChannelCreate()` /
  `MsgReceive()` / `MsgReply()`. It runs a periodic **real-time
  thread** (SCHED_FIFO, woken by a kernel timer delivering pulses to
  its own channel) that measures wakeup lateness against
  `ClockCycles()` and counts deadline misses, and it takes the
  **process inventory** the way `pidin` does: walk `/proc`, read
  `/proc/<pid>/cmdline`, `devctl(DCMD_PROC_INFO)` on `/proc/<pid>/as`.
- **Worker** — a supervised component in its own process. It connects
  back with `ConnectAttach()` and sends heartbeat messages every
  200 ms. If heartbeats stop for 700 ms, the server asks the
  supervisor to restart the worker; the crash is recorded once the
  supervisor confirms the old worker is dead.
- **Supervisor** — a small single-threaded process that owns the
  worker's lifecycle (create, reap, respawn), so restarts are handled
  by something that is not itself busy serving messages.

If the image's compiled security policy is present (it is — see
below), the server and worker switch themselves into the
`watchtower_t` security type at startup with `secpol_set_type_id()`;
the supervisor deliberately stays in the default type so it can
manage processes. The inventory in every report shows the type ids,
so this is verifiable from the output, not just claimed.

After 20 seconds the server prints one machine-readable report block
to the serial console; the host parses exactly that block.

## Evidence of QNX use

Stage One asks whether a project *genuinely* applies QNX 8.0. Here is
where to look:

| QNX-specific technology | Where | Proof in the output |
|---|---|---|
| Native message passing (`ChannelCreate`, `ConnectAttach`, `MsgSend`, `MsgReceive`, `MsgReply`) | `probe/probe.c` — server loop, worker heartbeats, RT statistics, supervisor handshake | `ipc.messages_received` in every report (~100 per run); the restart itself is proven by the fault run's restart fields (next rows) |
| Pulses + kernel timers (`SIGEV_PULSE`, `timer_create`, `timer_settime`) | `probe/probe.c` — RT thread wakeup, server housekeeping tick | `rt.samples` ≈ 401 per 20 s run at a 50 ms period |
| Real-time scheduling (SCHED_FIFO priority, `ClockCycles()` deadline measurement) | `probe/probe.c` — `rt_thread()` | `rt.deadline_misses`, `rt.max_lateness_ns`; the injected overrun shows up as exactly 1 miss |
| Microkernel process supervision (heartbeat + reap + respawn across three processes) | `probe/probe.c` — server detects, supervisor restarts | fault run: `worker.crash_detected=1`, `worker.restarts=1`, pid changes 8197 → 16389 |
| procfs introspection (`/proc/<pid>/cmdline`, `devctl(DCMD_PROC_INFO)`) | `probe/probe.c` — `collect_processes()` | the per-process table (pid, name, threads, uid, priority, type_id) in every report |
| Security policies (`secpolcompile`, `secpolpush`, `secpol_set_type_id`, types & abilities) | `image/secpol.txt`, boot script in `image/watchtower.build`, `try_set_policy_type()` in `probe/probe.c` | `policy_type_applied=1`; inventory shows `type_id:1` for the probe processes, `0` for kernel/driver/supervisor |
| Boot/image customisation (`mkifs` buildfile, custom startup, multiboot IFS) | `image/watchtower.build` | the image contains only the kernel, loader, C library, serial driver, policy tooling and the probe — full `dumpifs -v` listings are saved in `evidence/healthy/dumpifs.txt` and `evidence/fault/dumpifs.txt`, and the audit cross-checks the built image's contents and modes, not just the buildfile |
| Resource-manager serial console (`devc-ser8250`) | `image/watchtower.build` startup script | the whole report arrives over the serial console |

Sample captured output from real runs is in `evidence/` (serial logs
and rendered reports for the healthy and fault runs, an audit report
for the sloppy image, `dumpifs` listings of both built images, and
two tighter-period jitter runs).

## Build and run

### Prerequisites

- Linux host with **QNX SDP 8.0** installed and licensed (the free
  QNX Everywhere non-commercial licence is enough). `watchtower.py`
  finds the SDP at `$QNX_SDP_DIR` or `~/qnx/qnx800`, and sources
  `qnxsdp-env.sh` itself.
- **QEMU** (`qemu-system-x86_64`). No target hardware is needed; no
  KVM is needed either — the image boots fine under pure emulation,
  just slower.
- Python 3.10+ (standard library only).

### From a clean clone

```sh
git clone <this repo> watchtower
cd watchtower

# Full pipeline: compile, build image, boot, audit, report.
./watchtower.py run

# Same, with the fault-injection demo.
./watchtower.py run --inject-fault

# Static audit only (both shipped buildfiles; exits 1 if anything FAILs,
# and the sloppy fixture is supposed to FAIL - that is its job).
./watchtower.py audit

# Re-render reports from a captured serial log. Parse also runs
# the policy-quality audit and the policy<->process correspondence
# checks against the log; the buildfile/listing checks need a run.
./watchtower.py parse evidence/healthy/serial.log --outdir /tmp/reparsed

# Verify the shipped evidence package offline (hashes, re-parsed
# verdicts, policy audit) - no SDP or QEMU needed.
./watchtower.py verify-evidence
```

Each `run` writes `serial.log`, `report.txt`, `report.html` and
`report.json` into `build/run-<mode>-<timestamp>/` (or `--outdir`).
Exit status is 0 only when the runtime verdict is the expected one
*and* no audit check FAILs — including the built-image cross-check,
which FAILs the run if `dumpifs` cannot read the image.

Useful options: `--seconds N` (probe run duration, default 20),
`--period-ms N` (RT period, default 50), `--timeout S` (QEMU timeout,
default 240 — generous because emulation without KVM is slow).

### Tests

Host-side logic (serial parser, buildfile parser, audit checks,
policy-quality checks, verdicts, rendering, evidence verifier)
is covered by unit tests that need neither the SDP nor QEMU:

```sh
python3 -m unittest discover -s tests -v    # 79 tests
```

The same suite runs in GitHub Actions on every push, together
with `verify-evidence`, so the parts of this project that do not
need the SDP are reproducible from a clean clone anywhere.

## Static audit checks

The audit parses the mkifs buildfile — including the host files it
pulls in, whose modes and contents are what actually land in the
image — and cross-checks the built image's `dumpifs -v` listing
(names, modes, owners). Each check is named, with PASS/WARN/FAIL:

| Check | What it catches |
|---|---|
| setuid/setgid binaries | any file entry whose perms carry setuid/setgid bits — including modes inherited from the host file when the buildfile sets no `perms=` |
| world-writable files | any file entry writable by everyone (same host-mode inheritance) |
| debug shells / remote debug agents | `qconn`, `telnetd`, `ftpd`, `pdebug`, `gdb`, `sshd`, `inetd` in the image, under its image name or its host name (FAIL); an interactive shell with no debug agent (WARN) |
| security policy present | `secpol.bin` missing from the image, present only as a link or empty file, or never pushed by the startup script |
| empty/default passwords | a `passwd`/`shadow` entry with an empty or well-known default password, inline or in a host file |
| debug services started at boot | the startup script (inline or a host file) launching any of the debug agents, in any quoting or punctuation form |

### Policy-quality checks

Presence is not quality: a policy can sit in the image and still
grant far more than the design needs, or fail to match what
actually ran. A second family of checks parses the policy source
(`image/secpol.txt`) and, when a probe report is available, ties
it to the running processes:

| Check | What it catches |
|---|---|
| policy declares its types | a policy with no `type` declarations confines nothing |
| policy rules reference declared types | an `allow`/`allow_attach` naming a type that was never declared |
| policy abilities within baseline | abilities or channel rules beyond the documented baseline grant set — attack surface with no documented reason |
| policy grants the abilities the probe needs | a baseline ability missing from the policy (WARN: the probe will be denied it at runtime) |
| policy attach surface | `allow_attach` paths beyond the one documented device |
| policy types match running processes | a live process carrying a type id the policy source does not declare — the booted policy is not this policy |
| processes outside the policy type | a process in the default type with no documented reason (the kernel, the serial driver and the supervisor are there by design, and are named as such) |

The baseline is the shipped policy's own grant set, taken from
the design comments in `image/secpol.txt`. The unit tests mutate
that policy five ways (extra ability, missing ability, undeclared
type, extra attach, empty policy) and assert the matching check
fires.

### The report is a release deliverable

`report.json` is schema version 2. Every check carries a stable
finding id (`WT-A01`…`WT-P07`), a severity and a remediation when
it fails or warns, and the verdict block separates the **runtime**
verdict, the **security** verdict, and one **release** decision
(SHIP / SHIP WITH WARNINGS / DO NOT SHIP) computed from the two —
so a report can be filed, diffed and acted on like any other
release artefact. The timing numbers in it are defined in
[TIMING.md](TIMING.md): how lateness is measured, what counts as
a miss, how accumulated pulses are handled, and why QEMU numbers
are not hardware numbers.

The rendered HTML report for the healthy run in `evidence/healthy/`
(first page):

![Watchtower HTML report — healthy run](evidence/report-healthy.png)

The same report for the deliberately misconfigured image below
(failing checks, each with its fix) is at
`evidence/report-audit-sloppy.png`.

### The sloppy fixture

`image/sloppy.build` is an intentionally misconfigured image —
setuid-root `ksh`, `qconn` left in and started at boot, a
world-writable config file, an empty root password, no security
policy. It exists so the audit has something real to catch:

```sh
./watchtower.py audit --buildfile image/sloppy.build
# SECURITY: FAIL (6 failing check(s), 0 warning(s)) - every planted mistake is named
```

The saved output in `evidence/audit-sloppy/` was produced with the
built sloppy image as well, which adds the image-side cross-checks
(the same mistakes seen in the `dumpifs` listing):

```sh
./watchtower.py audit --buildfile image/sloppy.build --image build/watchtower-sloppy.ifs
# SECURITY: FAIL (10 failing check(s), 0 warning(s))
```

Never ship anything like it.

## Repository layout

```
watchtower.py            host pipeline (build -> boot -> parse -> audit -> report)
probe/probe.c            the on-target probe (server + supervisor + worker + RT thread)
image/watchtower.build   hardened mkifs buildfile (the production image)
image/sloppy.build       intentionally misconfigured audit fixture
image/secpol.txt         security policy source (secpolcompile -> secpol.bin)
tests/test_watchtower.py host-side unit tests (no SDP/QEMU needed)
tests/fixtures/          a real captured serial log from a fault run
TIMING.md                how the real-time numbers are produced and bounded
evidence/                captured serial logs + reports from real runs,
                         indexed by manifest.json (SHA-256 of every file,
                         checked by `watchtower.py verify-evidence`)
LICENSE                  Apache License 2.0
build/                   generated artifacts (gitignored)
```

## Design notes

A few things I learned building this, recorded because they are the
kind of thing that costs a day if you hit them cold:

- **Process creation duplicates your connections — mind the circular
  wait.** Creating a process (spawn or fork) duplicates the creator's
  open connections. If the creator holds a connection whose owner
  cannot service the duplication at that moment — worst case: the
  owner is blocked waiting for a reply *from the creator* — the
  create deadlocks. This is why the supervisor is a separate,
  single-threaded process that detaches its one client connection
  right after the startup handshake, and why the server starts it
  before creating any threads.
- **Reply before you reap.** At shutdown the worker can be blocked in
  `MsgSend` to a server that has stopped receiving; trying to kill
  and reap it *before* replying to that server stalls the whole
  shutdown. The supervisor replies to the shutdown request first,
  then cleans up: once the server exits, its channel disappears, the
  worker's heartbeat send fails, and the worker exits on its own.
- **Boot the IFS directly.** The image is a multiboot IFS loaded with
  QEMU's `-kernel`. Booting through the disk IPL stalls under
  emulation; loading the IFS the way QNX's own `mkqnximage` runimage
  script does works every time.
- **Emulation jitter is real.** At the default 50 ms period a
  healthy run is genuinely clean (max lateness 2.7 ms in the saved
  run), and the deliberate 3-period overrun stands out clearly
  (114 ms max lateness in the fault run). Tighten the period and
  emulator scheduling noise takes over: at 5 ms the probe recorded
  955 misses in 4,000 samples (`evidence/jitter-5ms/`), while a
  10 ms run was clean on an idle host (`evidence/jitter-10ms/`) but
  showed 221 misses in an early development run under load — the
  threshold moves with the host, which is why 50 ms is the default.
- **The policy has to be loaded to be believed.** Early on,
  `secpolpush` failed because the policy contained no path-manager
  attach rules; the fix was to spell out the one attach the image
  performs (`/dev/ser1`). (The boot log from that failing stage is
  saved as `evidence/early-policy-failure.log`.) `secpolpush` still
  prints a
  `secpol_resmgr_attach() failed` line at boot: the policy grants
  attach rights only for `/dev/ser1`, so the push tool's own
  policy-update endpoint is denied — the push itself succeeds, as
  the `type_id:1` entries in the probe's inventory prove.

## Licence

Apache License 2.0 — see `LICENSE`. The QNX SDP itself is used under
its own (free non-commercial) licence; this repository contains only
my own code and configuration.
