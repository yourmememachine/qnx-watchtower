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
  200 ms. If heartbeats stop, the server declares a crash.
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
| Native message passing (`ChannelCreate`, `ConnectAttach`, `MsgSend`, `MsgReceive`, `MsgReply`) | `probe/probe.c` — server loop, worker heartbeats, RT statistics, supervisor handshake and restart protocol | `ipc.messages_received` in every report (~100 per run) |
| Pulses + kernel timers (`SIGEV_PULSE`, `timer_create`, `timer_settime`) | `probe/probe.c` — RT thread wakeup, server housekeeping tick | `rt.samples` ≈ 401 per 20 s run at a 50 ms period |
| Real-time scheduling (SCHED_FIFO priority, `ClockCycles()` deadline measurement) | `probe/probe.c` — `rt_thread()` | `rt.deadline_misses`, `rt.max_lateness_ns`; the injected overrun shows up as exactly 1 miss |
| Microkernel process supervision (heartbeat + reap + respawn across three processes) | `probe/probe.c` — server detects, supervisor restarts | fault run: `worker.crash_detected=1`, `worker.restarts=1`, pid changes 8197 → 16389 |
| procfs introspection (`/proc/<pid>/cmdline`, `devctl(DCMD_PROC_INFO)`) | `probe/probe.c` — `collect_processes()` | the per-process table (pid, name, threads, uid, priority, type_id) in every report |
| Security policies (`secpolcompile`, `secpolpush`, `secpol_set_type_id`, types & abilities) | `image/secpol.txt`, boot script in `image/watchtower.build`, `try_set_policy_type()` in `probe/probe.c` | `policy_type_applied=1`; inventory shows `type_id:1` for the probe processes, `0` for kernel/driver/supervisor |
| Boot/image customisation (`mkifs` buildfile, custom startup, multiboot IFS) | `image/watchtower.build` | the image boots with *only* kernel, serial driver, loader, policy and probe inside — `dumpifs` listing is cross-checked by the audit |
| Resource-manager serial console (`devc-ser8250`) | `image/watchtower.build` startup script | the whole report arrives over the serial console |

Sample captured output from real runs is in `evidence/` (serial logs
and rendered reports for the healthy run, the fault run, and the
sloppy-image audit).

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

# Re-render reports from a captured serial log.
./watchtower.py parse evidence/healthy/serial.log --outdir /tmp/reparsed
```

Each `run` writes `serial.log`, `report.txt`, `report.html` and
`report.json` into `build/run-<mode>-<timestamp>/` (or `--outdir`).
Exit status is 0 only when the runtime verdict is the expected one
*and* the hardened image passes every audit check.

Useful options: `--seconds N` (probe run duration, default 20),
`--period-ms N` (RT period, default 50), `--timeout S` (QEMU timeout,
default 240 — generous because emulation without KVM is slow).

### Tests

Host-side logic (serial parser, buildfile parser, audit checks,
verdicts, rendering) is covered by unit tests that need neither the
SDP nor QEMU:

```sh
python3 -m unittest discover -s tests -v    # 20 tests
```

## Static audit checks

The audit parses the mkifs buildfile and cross-checks the built
image's `dumpifs` listing. Each check is named, with PASS/WARN/FAIL:

| Check | What it catches |
|---|---|
| setuid/setgid binaries | any file entry whose perms carry setuid/setgid bits |
| world-writable files | any file entry writable by everyone |
| debug shells / remote debug agents | `qconn`, `telnetd`, `ftpd`, `pdebug`, `gdb`, `sshd`, `inetd` in the image (FAIL); an interactive shell (WARN/FAIL) |
| security policy present | `secpol.bin` missing from the image |
| empty/default passwords | a `passwd`/`shadow` entry with an empty password field |
| debug services started at boot | the startup script launching any of the debug agents |

### The sloppy fixture

`image/sloppy.build` is an intentionally misconfigured image —
setuid-root `ksh`, `qconn` left in and started at boot, a
world-writable config file, an empty root password, no security
policy. It exists so the audit has something real to catch:

```sh
./watchtower.py audit --buildfile image/sloppy.build
# SECURITY: FAIL (6 failing checks) - every planted mistake is named
```

Its audit output is saved in `evidence/audit-sloppy/`. Never ship
anything like it.

## Repository layout

```
watchtower.py            host pipeline (build -> boot -> parse -> audit -> report)
probe/probe.c            the on-target probe (server + supervisor + worker + RT thread)
image/watchtower.build   hardened mkifs buildfile (the production image)
image/sloppy.build       intentionally misconfigured audit fixture
image/secpol.txt         security policy source (secpolcompile -> secpol.bin)
tests/test_watchtower.py host-side unit tests (no SDP/QEMU needed)
tests/fixtures/          a real captured serial log from a fault run
evidence/                captured serial logs + reports from real runs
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
- **Emulation jitter is real.** Under QEMU/TCG a 10 ms RT period is
  dominated by emulator scheduling noise (I measured hundreds of
  spurious "misses"). The default period is 50 ms: tight enough that
  the deliberate 3-period overrun is unmistakable (max lateness
  ~115 ms in the fault run vs ~6 ms healthy), loose enough that a
  healthy run is genuinely clean.
- **The policy has to be loaded to be believed.** Early on,
  `secpolpush` failed because the policy contained no path-manager
  attach rules; the fix was to spell out the one attach the image
  performs (`/dev/ser1`). `secpolpush` still prints a
  `secpol_resmgr_attach() failed` line at boot: the policy grants
  attach rights only for `/dev/ser1`, so the push tool's own
  policy-update endpoint is denied — the push itself succeeds, as
  the `type_id:1` entries in the probe's inventory prove.

## Licence

Apache License 2.0 — see `LICENSE`. The QNX SDP itself is used under
its own (free non-commercial) licence; this repository contains only
my own code and configuration.
