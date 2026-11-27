# Timing methodology — what the real-time numbers mean

Every number in a Watchtower report comes from the probe's
real-time thread (`probe/probe.c`). This document states exactly
how those numbers are produced, so a reader can judge what they
do and do not establish.

## Clock and conversion

- The thread timestamps wakeups with `ClockCycles()`, the
  processor cycle counter.
- The conversion to nanoseconds uses the counter frequency read
  **from the target at runtime**: `SYSPAGE_ENTRY(qtime)->
  cycles_per_sec`, the value the QNX system page publishes for
  the machine the probe is running on. No frequency is assumed,
  hardcoded, or taken from the host.
- `cycles_to_ns()` splits the multiply/divide
  (`(cycles / cps) * 1e9 + ((cycles % cps) * 1e9) / cps`) so the
  intermediate never overflows 64 bits.

## Schedule and lateness

- The schedule is **absolute, not relative**: the ideal wakeup
  instants are `start + k * period`, anchored *before* the timer
  is armed so the arming gap cannot bias measurements low.
- A kernel timer delivers one pulse per period to the thread's
  own channel. Each received pulse is one sample.
- Lateness of a sample = actual time − its ideal instant.
  Arriving early counts as zero lateness, never negative.
- **Deadline miss = lateness of one full period or more.**
  Misses are counted per sample.

## Delayed servicing and accumulated pulses

If the thread is delayed (host load under emulation, a higher
priority thread, the injected overrun), pulses queue on the
channel. Each queued pulse is still measured against *its own*
ideal instant when it is finally received, so lateness grows
across a backlog — that growth is the signal, and it is not
smoothed away. One guard applies: after advancing the ideal
schedule by one period, if the thread is *still* a full period
or more behind, the schedule re-anchors to `now + period`.
A single overrun episode therefore counts as **one** miss, not
a cascade of misses on every subsequent sample.

The three cases this design has to get right:

1. **One-period overrun** — lateness crosses exactly one
   period: one miss, by the definition above.
2. **Multi-period overrun** — the injected fault busy-waits for
   three periods at three quarters of the expected samples.
   Recorded in `evidence/fault/`: 1 miss, max lateness
   114.26 ms at a 50 ms period (the busy-wait plus the backlog
   draining against the re-anchor rule).
3. **Delayed servicing with accumulated pulses** — happens
   naturally under QEMU host load. Recorded in
   `evidence/jitter-5ms/`: at a 5 ms period the emulator could
   not keep up — 955 of 4,000 samples missed, max lateness
   20.98 ms. That is the emulator's ceiling showing, reported
   as measured, not a defect the report hides.

## Sample accounting

Every report carries three counts, and they must reconcile:

- **Expected** = duration / period, derived from the probe's own
  startup line in the serial capture (e.g. 20 s at 50 ms = 400).
- **Received** = pulses the thread actually processed
  (`rt.samples`). It can exceed the expected count by a few:
  the timer keeps firing while the shutdown drain completes.
  Healthy run: 401 received of 400 expected.
- **Misses** = samples whose lateness reached a full period
  (`rt.deadline_misses`).

A corrupt or truncated capture is never partially counted: the
parser validates the report block as a whole, and a block that
fails validation yields NO REPORT rather than statistics.

## What is not measured

The probe retains only the **maximum** and **most recent**
lateness across the run. No per-sample series is kept, so this
report does **not** publish a median or a p99 — computing them
would require data the probe does not collect, and inventing
them would be fabrication. The planned extension is a
fixed-bucket lateness histogram in the report block, which
would support honest distribution bounds; until it lands, max
and last are the distribution facts on offer.

## Scope: QEMU is not hardware

All recorded runs boot under QEMU on a shared host. The cycle
counter is virtualised, the host scheduler sits underneath
every measurement, and the jitter runs above show the effect
plainly. These numbers establish that the measurement mechanism
works and quantify *this emulated environment*; they do not
establish timing behaviour on physical QNX hardware, and no
claim in the report should be read as hardware validation.
A physical-device run remains the open item that would close
that gap.
