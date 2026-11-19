/*
 * watchtower_probe - on-target health probe for the Watchtower pipeline.
 *
 * Runs inside a QNX 8.0 image and reports what is actually happening on
 * the target: which processes exist, whether a periodic real-time task
 * is meeting its deadlines, and whether a supervised component that
 * dies gets noticed and restarted.
 *
 * Three processes, all from this one binary:
 *
 *   server      The probe itself. A message-passing server: it creates
 *               a channel with ChannelCreate() and everything else
 *               talks to it with MsgSend()/MsgReceive()/MsgReply(),
 *               the microkernel's native IPC. It also runs the
 *               real-time thread and takes the process inventory.
 *
 *   supervisor  A small single-threaded process the server starts
 *               before it creates any threads. It owns the worker's
 *               lifecycle (spawn, reap, respawn) so that process
 *               creation never has to happen in the multithreaded
 *               server. The server asks it for restarts by message.
 *
 *   worker      A supervised component. It connects back to the server
 *               with ConnectAttach() and sends heartbeat messages.
 *               If heartbeats stop, the server asks the supervisor to
 *               restart it - crash detection and restart, the way a
 *               high-availability manager would do it.
 *
 * The real-time thread runs at SCHED_FIFO priority, woken by a kernel
 * timer that delivers a pulse (SIGEV_PULSE) to its own channel every
 * period. It measures wakeup lateness against ClockCycles(), counts
 * deadline misses, and sends a statistics snapshot to the server by
 * message every 200 samples; the final counters are read from shared
 * state once the thread has been joined.
 *
 * The process inventory is taken the same way pidin(1) does it: walk
 * /proc, read /proc/<pid>/cmdline, and devctl(DCMD_PROC_INFO) on
 * /proc/<pid>/as for thread counts, uid, priority and security type.
 *
 * If a compiled security policy is present at /proc/boot/secpol.bin
 * (the image ships one), the server and worker switch themselves into
 * the watchtower_t type with secpol_set_type_id() at startup; the
 * supervisor stays in the default type so it can manage processes.
 *
 * With --inject-fault the server kills the worker with SIGKILL mid-run
 * and the real-time thread deliberately overruns one period, so the
 * report shows both detections. Without it, a healthy run reports zero
 * restarts and zero deadline misses.
 *
 * Output: progress lines on the console, then one machine-readable
 * block delimited by WATCHTOWER-REPORT-BEGIN/END markers with
 * key=value lines, which the host pipeline parses.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdatomic.h>
#include <limits.h>
#include <inttypes.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <signal.h>
#include <dirent.h>
#include <fcntl.h>
#include <spawn.h>
#include <process.h>
#include <pthread.h>
#include <sched.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <sys/procfs.h>
#include <sys/utsname.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <secpol/secpol.h>

#define REPORT_BEGIN "===WATCHTOWER-REPORT-BEGIN==="
#define REPORT_END   "===WATCHTOWER-REPORT-END==="

#define PROBE_PATH   "/proc/boot/watchtower_probe"
#define POLICY_TYPE  "watchtower_t"

/* Message types. Server channel: heartbeats, statistics, supervisor
 * handshake. Supervisor channel: restart and shutdown requests. */
#define MSG_HEARTBEAT   1   /* worker -> server */
#define MSG_RT_STATS    2   /* rt thread -> server */
#define MSG_SUP_READY   3   /* supervisor -> server (reply: none needed) */
#define MSG_RESTART     4   /* server -> supervisor */
#define MSG_SHUTDOWN    5   /* server -> supervisor */

/* Pulse codes. */
#define PULSE_TICK      (_PULSE_CODE_MINAVAIL + 1)  /* server housekeeping */
#define PULSE_RT_TIMER  (_PULSE_CODE_MINAVAIL + 2)  /* rt thread period */
#define PULSE_RT_STOP   (_PULSE_CODE_MINAVAIL + 3)  /* rt thread shutdown */

#define RT_PRIORITY     30
#define MAX_PROCS       96

struct hb_msg {
    uint16_t type;
    uint16_t reserved;
    int32_t  pid;
    uint32_t generation;
    uint64_t seq;
};

struct stats_msg {
    uint16_t type;
    uint16_t reserved;
    uint64_t samples;
    uint64_t deadline_misses;
    uint64_t max_lateness_ns;
    uint64_t last_lateness_ns;
};

struct ready_msg {
    uint16_t type;
    uint16_t reserved;
    int32_t  supervisor_chid;
    int32_t  worker_pid;
    int32_t  generation;
};

struct restart_req {
    uint16_t type;
    uint16_t reserved;
};

struct restart_reply {
    int32_t  worker_pid;
    int32_t  was_dead;      /* 1 = corpse reaped, 0 = had to be killed */
    int32_t  generation;
};

union probe_msg {
    uint16_t         type;
    struct hb_msg    hb;
    struct stats_msg stats;
    struct ready_msg ready;
    struct _pulse    pulse;
};

/* ------------------------- shared run state ------------------------- */

static int      g_inject_fault = 0;
static int      g_run_seconds  = 20;
/* 50 ms default period: tight enough to prove deadline behaviour,
 * loose enough that software-emulation scheduling noise (this image
 * usually runs in QEMU without KVM) stays well under one period. */
static int      g_period_ms    = 50;

static int      g_server_chid  = -1;
static int      g_sup_coid     = -1;    /* server -> supervisor */
static int      g_typed        = 0;     /* running under POLICY_TYPE */

static _Atomic int g_rt_stop = 0;   /* main -> RT thread: stop looping */
static _Atomic int g_rt_done = 0;   /* RT thread -> main: fully exited */
static uint64_t g_rt_samples        = 0;
static uint64_t g_rt_misses         = 0;
static uint64_t g_rt_max_lateness   = 0;
static uint64_t g_rt_last_lateness  = 0;
static int      g_rt_prio_ok        = 0;

static uint64_t g_ipc_messages = 0;   /* MsgSend()s received by the server */

/* ------------------------------ helpers ----------------------------- */

static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Parse a non-negative int argument; fall back on malformed input
 * instead of atoi()'s undefined behaviour on out-of-range text. */
static int parse_int_arg(const char *s, int fallback)
{
    if (s == NULL)
        return fallback;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno == ERANGE || end == s || *end != '\0' || v < 0 || v > INT_MAX)
        return fallback;
    return (int)v;
}

static uint64_t cycles_to_ns(uint64_t cycles)
{
    uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    if (cps == 0)
        return 0;
    return (cycles / cps) * 1000000000ull +
           ((cycles % cps) * 1000000000ull) / cps;
}

/*
 * Switch this process into the policy type, if a compiled policy is
 * present. Returns 1 if the switch happened. Failure is not fatal:
 * the probe still runs, and the report's type_id column shows the
 * truth either way.
 */
static int try_set_policy_type(void)
{
    secpol_file_t *pol = secpol_open(NULL, 0);
    if (pol == NULL)
        return 0;
    uint32_t id = secpol_get_type_id(pol, POLICY_TYPE);
    int rc = 0;
    if (id != 0 && secpol_set_type_id(id) == 0)
        rc = 1;
    secpol_close(pol);
    return rc;
}

/* --------------------------- worker process ------------------------- */
/*
 * The worker is this binary re-executed with:
 *   --worker <server-pid> <server-chid> <generation>
 * It connects to the server channel and sends a heartbeat message
 * every 200 ms. It installs no signal handlers: SIGKILL simply
 * removes it, which is exactly the failure the server must notice.
 */
static int run_worker(int server_pid, int server_chid, int generation)
{
    g_typed = try_set_policy_type();

    int coid = ConnectAttach(0, server_pid, server_chid, 0, 0);
    if (coid == -1) {
        fprintf(stderr, "[worker] ConnectAttach failed: %s\n", strerror(errno));
        return 1;
    }

    struct hb_msg hb;
    memset(&hb, 0, sizeof hb);
    hb.type       = MSG_HEARTBEAT;
    hb.pid        = getpid();
    hb.generation = (uint32_t)generation;
    hb.seq        = 0;

    for (;;) {
        hb.seq++;
        if (MsgSend(coid, &hb, sizeof hb, NULL, 0) == -1) {
            /* Server is gone: exit quietly. */
            return 0;
        }
        delay(200);
    }
}

/* ------------------------- supervisor process ----------------------- */
/*
 * The supervisor is this binary re-executed with:
 *   --supervise <server-pid> <server-chid>
 * The server starts it before creating any threads, and the
 * supervisor stays single-threaded for one reason: process creation
 * duplicates the creator's open connections, and a connection whose
 * owner cannot service the duplication right then - the server's
 * channel, while the server itself is blocked waiting for a reply,
 * or a channel owned by the creating process with other threads
 * attached - deadlocks the create (observed directly, with both
 * spawnl() and fork(): the second process creation in such a state
 * never returned). So all lifecycle work lives in this one
 * single-threaded process, which holds no long-lived client
 * connections at all (see the ConnectDetach after the handshake).
 * It does nothing but own the worker's lifecycle: create it, answer
 * restart requests (reap the old one, create the next generation),
 * and shut it down on request.
 */
static pid_t sup_spawn_worker(int server_pid, int server_chid, int generation)
{
    char pid_arg[16], chid_arg[16], gen_arg[16];
    snprintf(pid_arg,  sizeof pid_arg,  "%d", server_pid);
    snprintf(chid_arg, sizeof chid_arg, "%d", server_chid);
    snprintf(gen_arg,  sizeof gen_arg,  "%d", generation);

    /* fork()+execve() from this single thread; the child execs
     * immediately and calls nothing else in between. Safe here
     * because the supervisor is single-threaded and, per the note at
     * the top of this mode, holds no client connections while it
     * creates processes. */
    pid_t pid = fork();
    if (pid == -1) {
        fprintf(stderr, "[supervisor] fork(worker) failed: %s\n",
                strerror(errno));
        return -1;
    }
    if (pid == 0) {
        execl(PROBE_PATH, "watchtower_probe", "--worker",
              pid_arg, chid_arg, gen_arg, (char *)NULL);
        _exit(127);
    }
    return pid;
}

/* Wait up to tries*10 ms for the worker to be reaped. Returns 1 when
 * the worker is gone (reaped here, or no such child exists). Only
 * ever called with a valid pid - a failed spawn leaves worker_pid
 * at -1, and -1 must never reach waitpid()/kill(): waitpid(-1) waits
 * on any child and kill(-1, ...) signals every process we may signal. */
static int sup_reap_worker(pid_t worker_pid, int tries)
{
    int status = 0;
    for (int t = 0; t < tries; t++) {
        pid_t r = waitpid(worker_pid, &status, WNOHANG);
        if (r == worker_pid)
            return 1;
        if (r == -1 && errno != EINTR)
            return 1;               /* ECHILD: already gone */
        delay(10);
    }
    return 0;
}

static int run_supervisor(int server_pid, int server_chid)
{
    int chid = ChannelCreate(0);
    if (chid == -1)
        return 1;

    int generation = 0;
    pid_t worker_pid = sup_spawn_worker(server_pid, server_chid, generation);
    if (worker_pid == -1)
        return 1;

    /* Tell the server where to reach us and which worker is running. */
    int server_coid = ConnectAttach(0, server_pid, server_chid, 0, 0);
    if (server_coid != -1) {
        struct ready_msg ready;
        memset(&ready, 0, sizeof ready);
        ready.type            = MSG_SUP_READY;
        ready.supervisor_chid = chid;
        ready.worker_pid      = (int32_t)worker_pid;
        ready.generation      = generation;
        MsgSend(server_coid, &ready, sizeof ready, NULL, 0);
        /* Detach again right away: the supervisor never initiates
         * contact after this, and holding a connection to the
         * server's channel across a fork() deadlocks the fork - the
         * connection cannot be duplicated while its owner (the
         * server) is itself blocked waiting for our reply. That
         * circular wait cost real debugging time; do not re-add a
         * long-lived client connection in this process. */
        ConnectDetach(server_coid);
    }

    /* A slow pulse on our own channel so the sweep below runs even
     * when nobody sends us anything - in particular so a dead server
     * is noticed. Without it this loop only wakes for messages, and
     * the one sender that matters is the server itself. Best effort:
     * if the timer cannot be created we still answer requests. */
    int tick_coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (tick_coid != -1) {
        struct sigevent tick_ev;
        SIGEV_PULSE_INIT(&tick_ev, tick_coid, SIGEV_PULSE_PRIO_INHERIT,
                         PULSE_TICK, 0);
        timer_t tick_timer;
        if (timer_create(CLOCK_MONOTONIC, &tick_ev, &tick_timer) == 0) {
            struct itimerspec tick_it;
            memset(&tick_it, 0, sizeof tick_it);
            tick_it.it_value.tv_nsec    = 500 * 1000 * 1000;
            tick_it.it_interval.tv_nsec = 500 * 1000 * 1000;
            timer_settime(tick_timer, 0, &tick_it, NULL);
        }
    }

    int worker_dead_reaped = 0;
    /* The buffer must be at least sizeof(struct _pulse): this
     * channel now receives the sweep timer's pulses, and the kernel
     * refuses to deliver a pulse into a smaller buffer (MsgReceive
     * fails with EFAULT) - which would kill this loop at the first
     * tick. The message payloads are only 4 bytes, but the union is
     * sized by the pulse member. */
    union {
        uint16_t        type;
        struct restart_req req;
        struct _pulse   pulse;
    } msg;

    for (;;) {
        /* Sweep for a dead worker (it may have died on its own
         * before the server noticed). The server is our parent, not
         * our child, so it can never show up in waitpid() - notice
         * its death by reparenting instead: once the server is gone
         * our parent is no longer server_pid. */
        int status = 0;
        pid_t w;
        while ((w = waitpid(-1, &status, WNOHANG)) > 0) {
            if (w == worker_pid)
                worker_dead_reaped = 1;
        }
        if (getppid() != server_pid) {
            /* Server is gone: take the worker down with us. */
            if (worker_pid > 0 && !worker_dead_reaped) {
                kill(worker_pid, SIGKILL);
                sup_reap_worker(worker_pid, 50);
            }
            return 0;
        }

        rcvid_t rcvid = MsgReceive(chid, &msg, sizeof msg, NULL);
        if (rcvid == -1) {
            if (errno == EINTR)
                continue;
            return 1;
        }
        if (rcvid == 0)
            continue;               /* housekeeping pulse: just sweep */

        if (msg.type == MSG_RESTART) {
            struct restart_reply rep;
            memset(&rep, 0, sizeof rep);
            rep.was_dead = worker_dead_reaped ? 1 : 0;
            if (!worker_dead_reaped && worker_pid > 0) {
                /* A short grace for a worker that is already dying,
                 * then stop it ourselves - do not spend seconds
                 * waiting for a death nobody initiated: a hung worker
                 * is the common case here, and the server is blocked
                 * in its restart MsgSend for as long as we take. The
                 * new generation must start regardless; the server
                 * tells generations apart by pid and generation, so a
                 * lingering old worker is harmless. */
                if (sup_reap_worker(worker_pid, 10)) {
                    rep.was_dead = 1;
                } else {
                    kill(worker_pid, SIGKILL);
                    sup_reap_worker(worker_pid, 100);
                }
            }
            worker_dead_reaped = 0;
            generation++;
            /* A failed spawn stores -1 here; every use of worker_pid
             * below and in the shutdown path is guarded by > 0, and
             * the server validates the pid in this reply the same
             * way before adopting it. */
            worker_pid = sup_spawn_worker(server_pid, server_chid, generation);
            rep.worker_pid = (int32_t)worker_pid;
            rep.generation = generation;
            MsgReply(rcvid, 0, &rep, sizeof rep);
        } else if (msg.type == MSG_SHUTDOWN) {
            /* Reply first, then clean up. The worker exits on its
             * own as soon as the server's channel disappears (its
             * next heartbeat MsgSend fails), so give it a short grace
             * period and reap it if it goes. Blocking on its death
             * before replying was observed to stall the whole
             * shutdown: the worker can be SEND-blocked on the very
             * server that is waiting for this reply. */
            MsgReply(rcvid, 0, NULL, 0);
            if (worker_dead_reaped || worker_pid <= 0)
                return 0;
            if (sup_reap_worker(worker_pid, 100))
                return 0;
            kill(worker_pid, SIGKILL);
            sup_reap_worker(worker_pid, 50);
            return 0;
        } else {
            MsgReply(rcvid, ENOSYS, NULL, 0);
        }
    }
}

/* --------------------------- real-time thread ----------------------- */
/*
 * Periodic task: a kernel timer delivers PULSE_RT_TIMER to this
 * thread's own channel every period. For each wakeup the thread
 * compares the actual time against the ideal schedule (start +
 * k*period) using ClockCycles(); lateness of one full period or more
 * is a deadline miss. Every 200 samples it sends a statistics
 * snapshot to the server.
 *
 * In fault mode, once, at three quarters of the expected samples,
 * the thread busy-waits for three periods - a deliberate overrun
 * that must show up as a deadline miss. (At the defaults, 20 s at
 * 50 ms, that is sample 300.)
 *
 * Shutdown protocol: the main thread sets g_rt_stop, then keeps
 * receiving (see the drain loop in main) until this thread sets
 * g_rt_done. The statistics MsgSend below is blocking, so a send
 * that lands after the main loop exited would otherwise leave this
 * thread SEND-blocked forever and the join in main would never
 * return; the drain guarantees every send is answered, and the
 * stop check before sending keeps the window as small as possible.
 */
static void *rt_thread(void *unused)
{
    (void)unused;

    int chid = ChannelCreate(0);
    if (chid == -1) {
        atomic_store(&g_rt_done, 1);
        return NULL;
    }
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) {
        ChannelDestroy(chid);
        atomic_store(&g_rt_done, 1);
        return NULL;
    }

    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, SIGEV_PULSE_PRIO_INHERIT, PULSE_RT_TIMER, 0);

    timer_t timerid;
    if (timer_create(CLOCK_MONOTONIC, &ev, &timerid) == -1) {
        ConnectDetach(coid);
        ChannelDestroy(chid);
        atomic_store(&g_rt_done, 1);
        return NULL;
    }

    int server_coid = ConnectAttach(0, getpid(), g_server_chid, 0, 0);

    const uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    const uint64_t period_cycles =
        (cps / 1000ull) * (uint64_t)g_period_ms +
        ((cps % 1000ull) * (uint64_t)g_period_ms) / 1000ull;

    const uint64_t period_ns = (uint64_t)g_period_ms * 1000000ull;
    struct itimerspec it;
    memset(&it, 0, sizeof it);
    it.it_value.tv_sec     = (time_t)(period_ns / 1000000000ull);
    it.it_value.tv_nsec    = (long)(period_ns % 1000000000ull);
    it.it_interval         = it.it_value;

    /* Anchor the ideal schedule before arming the timer: the first
     * expiry is one period from the timer_settime() call, so an
     * anchor taken after it would sit late by the arming gap and
     * bias every lateness measurement low by that amount. */
    uint64_t start_cycles = ClockCycles();
    uint64_t expected     = start_cycles + period_cycles;
    if (timer_settime(timerid, 0, &it, NULL) == -1) {
        timer_delete(timerid);
        if (server_coid != -1)
            ConnectDetach(server_coid);
        ConnectDetach(coid);
        ChannelDestroy(chid);
        atomic_store(&g_rt_done, 1);
        return NULL;
    }

    /* Fault-injection point, scaled to the run so non-default
     * durations/periods still inject: three quarters through the
     * expected number of samples. */
    uint64_t expected_samples =
        (uint64_t)g_run_seconds * 1000ull / (uint64_t)g_period_ms;
    uint64_t overrun_at = expected_samples * 3 / 4;
    if (overrun_at == 0)
        overrun_at = 1;

    uint64_t samples      = 0;
    int      fault_done   = 0;

    struct _pulse pulse;
    while (!atomic_load(&g_rt_stop)) {
        rcvid_t rcvid = MsgReceive(chid, &pulse, sizeof pulse, NULL);
        if (rcvid == -1) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (rcvid != 0) {
            /* We only expect pulses here, but never leave a sender
             * blocked: answer and move on. */
            MsgReply(rcvid, ENOSYS, NULL, 0);
            continue;
        }
        if (pulse.code == PULSE_RT_STOP)
            break;
        if (pulse.code != PULSE_RT_TIMER)
            continue;

        uint64_t now = ClockCycles();
        samples++;

        int64_t late_cycles = (int64_t)(now - expected);
        uint64_t lateness_ns = late_cycles > 0 ? cycles_to_ns((uint64_t)late_cycles) : 0;
        if (late_cycles > 0 && (uint64_t)late_cycles >= period_cycles)
            g_rt_misses++;
        if (lateness_ns > g_rt_max_lateness)
            g_rt_max_lateness = lateness_ns;
        g_rt_last_lateness = lateness_ns;
        g_rt_samples       = samples;

        /* Keep the ideal schedule anchored; if we fell a full period
         * behind, re-anchor so one overrun counts once, not forever. */
        expected += period_cycles;
        if ((int64_t)(now - expected) >= (int64_t)period_cycles)
            expected = now + period_cycles;

        if (g_inject_fault && !fault_done && samples >= overrun_at) {
            fault_done = 1;
            printf("[watchtower] rt task overrunning one period on purpose (fault injection)\n");
            uint64_t spin_end = ClockCycles() + period_cycles * 3;
            while (ClockCycles() < spin_end) {
                /* busy-wait: the overrun itself is the fault */
            }
        }

        if (server_coid != -1 && !atomic_load(&g_rt_stop) &&
            (samples % 200) == 0) {
            struct stats_msg st;
            memset(&st, 0, sizeof st);
            st.type             = MSG_RT_STATS;
            st.samples          = g_rt_samples;
            st.deadline_misses  = g_rt_misses;
            st.max_lateness_ns  = g_rt_max_lateness;
            st.last_lateness_ns = g_rt_last_lateness;
            MsgSend(server_coid, &st, sizeof st, NULL, 0);
        }
    }

    timer_delete(timerid);
    if (server_coid != -1)
        ConnectDetach(server_coid);
    ConnectDetach(coid);
    ChannelDestroy(chid);
    atomic_store(&g_rt_done, 1);
    return NULL;
}

/* --------------------------- process inventory ---------------------- */

struct proc_row {
    int  pid;
    char name[64];
    int  threads;
    int  uid;
    int  priority;
    int  type_id;
};

static void read_proc_name(int pid, char *out, size_t outlen)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/cmdline", pid);
    int fd = open(path, O_RDONLY);
    if (fd == -1) {
        snprintf(out, outlen, "?");
        return;
    }
    char buf[256];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) {
        snprintf(out, outlen, "?");
        return;
    }
    buf[n] = '\0';
    /* cmdline is NUL-separated argv; keep argv[0]'s basename and make
     * the value safe for the key=value report format. */
    char *base = strrchr(buf, '/');
    const char *src = base ? base + 1 : buf;
    size_t i = 0;
    for (; src[i] != '\0' && i < outlen - 1; i++) {
        unsigned char c = (unsigned char)src[i];
        /* Keep the value to one printable token: separators would
         * corrupt the key=value row, and control characters (a
         * newline above all) would split it into fake rows. */
        out[i] = (c == ',' || c == '=' || c == ' ' || c == '\t' ||
                  c < 0x20 || c == 0x7f) ? '_' : (char)c;
    }
    out[i] = '\0';
    if (out[0] == '\0')
        snprintf(out, outlen, "?");
}

static int collect_processes(struct proc_row *rows, int max_rows)
{
    DIR *dir = opendir("/proc");
    if (dir == NULL)
        return 0;

    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL && count < max_rows) {
        char *end = NULL;
        errno = 0;
        long pid = strtol(ent->d_name, &end, 10);
        if (end == ent->d_name || *end != '\0' || errno == ERANGE ||
            pid <= 0 || pid > INT_MAX)
            continue;               /* not a process directory */

        struct proc_row *row = &rows[count];
        row->pid      = (int)pid;
        row->threads  = -1;
        row->uid      = -1;
        row->priority = -1;
        row->type_id  = -1;
        read_proc_name((int)pid, row->name, sizeof row->name);

        char aspath[64];
        snprintf(aspath, sizeof aspath, "/proc/%ld/as", pid);
        int fd = open(aspath, O_RDONLY);
        if (fd != -1) {
            procfs_info info;
            memset(&info, 0, sizeof info);
            if (devctl(fd, DCMD_PROC_INFO, &info, sizeof info, NULL) == EOK) {
                row->threads  = (int)info.num_threads;
                row->uid      = (int)info.uid;
                row->priority = (int)info.priority;
                row->type_id  = (int)info.type_id;
            }
            close(fd);
        }
        count++;
    }
    closedir(dir);

    /* Sort by pid for a stable report. */
    for (int i = 0; i < count; i++)
        for (int j = i + 1; j < count; j++)
            if (rows[j].pid < rows[i].pid) {
                struct proc_row tmp = rows[i];
                rows[i] = rows[j];
                rows[j] = tmp;
            }
    return count;
}

/* -------------------------------- main ------------------------------ */

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    if (argc >= 5 && strcmp(argv[1], "--worker") == 0)
        return run_worker(parse_int_arg(argv[2], 0),
                          parse_int_arg(argv[3], 0),
                          parse_int_arg(argv[4], 0));
    if (argc >= 4 && strcmp(argv[1], "--supervise") == 0)
        return run_supervisor(parse_int_arg(argv[2], 0),
                              parse_int_arg(argv[3], 0));

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--inject-fault") == 0)
            g_inject_fault = 1;
        else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc)
            g_run_seconds = parse_int_arg(argv[++i], g_run_seconds);
        else if (strcmp(argv[i], "--period-ms") == 0 && i + 1 < argc)
            g_period_ms = parse_int_arg(argv[++i], g_period_ms);
    }
    if (g_run_seconds < 5)  g_run_seconds = 5;
    if (g_period_ms < 1)    g_period_ms = 1;

    struct utsname un;
    memset(&un, 0, sizeof un);
    uname(&un);

    printf("[watchtower] probe starting on %s %s (%s)\n",
           un.sysname, un.release, un.machine);
    printf("[watchtower] mode=%s period=%dms duration=%ds\n",
           g_inject_fault ? "inject-fault" : "healthy",
           g_period_ms, g_run_seconds);

    g_server_chid = ChannelCreate(0);
    if (g_server_chid == -1) {
        fprintf(stderr, "[watchtower] ChannelCreate failed: %s\n", strerror(errno));
        return 1;
    }

    /* Start the supervisor now, while this process is still
     * single-threaded (see the supervisor's comment for why), then
     * switch into the policy type before any real work happens.
     * Keep its pid: it is our child, and shutdown reaps it. */
    pid_t sup_pid = -1;
    {
        char pid_arg[16], chid_arg[16];
        snprintf(pid_arg,  sizeof pid_arg,  "%d", getpid());
        snprintf(chid_arg, sizeof chid_arg, "%d", g_server_chid);
        sup_pid = fork();
        if (sup_pid == 0) {
            execl(PROBE_PATH, "watchtower_probe", "--supervise",
                  pid_arg, chid_arg, (char *)NULL);
            _exit(127);
        }
        if (sup_pid == -1)
            fprintf(stderr, "[watchtower] fork(supervisor) failed: %s\n",
                    strerror(errno));
    }
    g_typed = try_set_policy_type();
    printf("[watchtower] security type %s: %s\n", POLICY_TYPE,
           g_typed ? "applied" : "not applied (no policy?)");

    /* Housekeeping tick: a 100 ms periodic pulse on our own channel.
     * This tick is the only trigger for the fault-injection kill and
     * the heartbeat-timeout restart, so its setup is checked: a
     * silent failure here would disable supervision while the run
     * otherwise looks normal. (The supervisor notices our exit via
     * reparenting and cleans up the worker.) */
    int tick_coid = ConnectAttach(0, 0, g_server_chid, _NTO_SIDE_CHANNEL, 0);
    if (tick_coid == -1) {
        fprintf(stderr, "[watchtower] tick ConnectAttach failed: %s\n",
                strerror(errno));
        return 1;
    }
    struct sigevent tick_ev;
    SIGEV_PULSE_INIT(&tick_ev, tick_coid, SIGEV_PULSE_PRIO_INHERIT, PULSE_TICK, 0);
    timer_t tick_timer;
    if (timer_create(CLOCK_MONOTONIC, &tick_ev, &tick_timer) == -1) {
        fprintf(stderr, "[watchtower] tick timer_create failed: %s\n",
                strerror(errno));
        return 1;
    }
    struct itimerspec tick_it;
    memset(&tick_it, 0, sizeof tick_it);
    tick_it.it_value.tv_nsec    = 100 * 1000 * 1000;
    tick_it.it_interval.tv_nsec = 100 * 1000 * 1000;
    if (timer_settime(tick_timer, 0, &tick_it, NULL) == -1) {
        fprintf(stderr, "[watchtower] tick timer_settime failed: %s\n",
                strerror(errno));
        return 1;
    }

    /* Real-time thread at FIFO priority. */
    pthread_t rt_tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr, SCHED_FIFO);
    struct sched_param sp;
    memset(&sp, 0, sizeof sp);
    sp.sched_priority = RT_PRIORITY;
    pthread_attr_setschedparam(&attr, &sp);
    int rt_rc = pthread_create(&rt_tid, &attr, rt_thread, NULL);
    if (rt_rc != 0) {
        /* Fall back to an unprioritised thread and say so in the report. */
        pthread_attr_destroy(&attr);
        pthread_attr_init(&attr);
        rt_rc = pthread_create(&rt_tid, &attr, rt_thread, NULL);
        g_rt_prio_ok = 0;
    } else {
        g_rt_prio_ok = 1;
    }
    pthread_attr_destroy(&attr);
    if (rt_rc != 0) {
        fprintf(stderr, "[watchtower] pthread_create(rt) failed: %s\n", strerror(rt_rc));
        return 1;
    }

    /* Worker state, learned from the supervisor's READY message and
     * from RESTART replies. */
    pid_t    worker_pid     = -1;
    int      worker_initial = -1;
    int      worker_generation = -1;
    uint64_t last_hb_ns     = now_ns();
    int      restarts       = 0;
    int      crash_detected = 0;
    int      killed_for_fault = 0;

    const uint64_t start_ns   = now_ns();
    const uint64_t run_ns     = (uint64_t)g_run_seconds * 1000000000ull;
    /* Fault-injection kill point, scaled to the run so non-default
     * durations still inject: three tenths in (t = 6 s at the
     * default 20 s). */
    const uint64_t kill_at_ns = start_ns + run_ns * 3 / 10;

    union probe_msg msg;
    struct _msg_info info;

    while (now_ns() - start_ns < run_ns) {
        memset(&msg, 0, sizeof msg);
        rcvid_t rcvid = MsgReceive(g_server_chid, &msg, sizeof msg, &info);
        if (rcvid == -1) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (rcvid == 0) {
            /* Pulse: housekeeping tick. */
            if (msg.pulse.code != PULSE_TICK)
                continue;

            if (g_inject_fault && !killed_for_fault && worker_pid > 0 &&
                now_ns() >= kill_at_ns) {
                printf("[watchtower] killing worker pid=%d with SIGKILL (fault injection)\n",
                       (int)worker_pid);
                kill(worker_pid, SIGKILL);
                killed_for_fault = 1;
            }

            if (worker_pid > 0 && g_sup_coid != -1 &&
                now_ns() - last_hb_ns > 700ull * 1000 * 1000) {
                printf("[watchtower] worker pid=%d missed heartbeats; asking supervisor to restart it\n",
                       (int)worker_pid);
                struct restart_req req;
                memset(&req, 0, sizeof req);
                req.type = MSG_RESTART;
                struct restart_reply rep;
                memset(&rep, 0, sizeof rep);
                if (MsgSend(g_sup_coid, &req, sizeof req, &rep, sizeof rep) != -1) {
                    if (rep.was_dead)
                        crash_detected = 1;
                    if (rep.worker_pid > 0) {
                        /* Count and adopt the restart only when a
                         * new worker really exists: a failed spawn
                         * replies -1, and adopting that would both
                         * fake the restart count and (via the
                         * worker_pid > 0 guards) hide the failure. */
                        restarts++;
                        worker_pid        = rep.worker_pid;
                        worker_generation = rep.generation;
                        printf("[watchtower] supervisor restarted worker: pid=%d (was_dead=%d)\n",
                               rep.worker_pid, rep.was_dead);
                    } else {
                        printf("[watchtower] supervisor could not respawn the worker\n");
                        worker_pid = -1;
                    }
                    last_hb_ns = now_ns();
                }
            }
            continue;
        }

        /* A real message from a client. The receive buffer was
         * zeroed above, but a sender controls how many bytes it
         * actually sent: never read a payload field the message is
         * too short to contain. */
        g_ipc_messages++;
        if (msg.type == MSG_HEARTBEAT) {
            if (info.msglen < (int)sizeof(struct hb_msg)) {
                MsgReply(rcvid, EINVAL, NULL, 0);
            } else {
                if ((pid_t)msg.hb.pid == worker_pid &&
                    (int)msg.hb.generation == worker_generation)
                    last_hb_ns = now_ns();
                MsgReply(rcvid, 0, NULL, 0);
            }
        } else if (msg.type == MSG_RT_STATS) {
            if (info.msglen < (int)sizeof(struct stats_msg))
                MsgReply(rcvid, EINVAL, NULL, 0);
            else
                MsgReply(rcvid, 0, NULL, 0);
        } else if (msg.type == MSG_SUP_READY) {
            if (info.msglen < (int)sizeof(struct ready_msg)) {
                MsgReply(rcvid, EINVAL, NULL, 0);
            } else {
                /* Supervisor handshake: learn its channel and the
                 * worker. */
                g_sup_coid = ConnectAttach(0, info.pid,
                                           msg.ready.supervisor_chid, 0, 0);
                worker_pid        = msg.ready.worker_pid;
                worker_initial    = msg.ready.worker_pid;
                worker_generation = msg.ready.generation;
                last_hb_ns        = now_ns();
                printf("[watchtower] supervisor ready; worker pid=%d\n",
                       (int)worker_pid);
                MsgReply(rcvid, 0, NULL, 0);
            }
        } else {
            MsgReply(rcvid, ENOSYS, NULL, 0);
        }
    }

    /* Inventory first, while everything is still alive and visible;
     * then shut down: stop the RT thread, ask the supervisor to stop
     * the worker.
     *
     * The RT thread cannot simply be joined after setting g_rt_stop:
     * it may be blocked in its statistics MsgSend, which only this
     * thread can answer, and a stopped receive loop would leave it
     * SEND-blocked forever. So keep receiving - with a short timeout,
     * answering whatever arrives - until the RT thread signals that
     * it has fully exited, and only then join it. The loop is
     * bounded; the RT thread leaves within a period of the stop flag
     * unless it is in a send, and a send is exactly what this loop
     * services. */
    static struct proc_row rows[MAX_PROCS];
    int nprocs = collect_processes(rows, MAX_PROCS);

    atomic_store(&g_rt_stop, 1);
    for (int i = 0; i < 50 && !atomic_load(&g_rt_done); i++) {
        uint64_t drain_ns = 100ull * 1000 * 1000;   /* 100 ms */
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL,
                     &drain_ns, NULL);
        memset(&msg, 0, sizeof msg);
        rcvid_t rcvid = MsgReceive(g_server_chid, &msg, sizeof msg, &info);
        if (rcvid > 0)
            MsgReply(rcvid, 0, NULL, 0);
    }
    pthread_join(rt_tid, NULL);
    timer_delete(tick_timer);

    if (g_sup_coid != -1) {
        struct restart_req req;
        memset(&req, 0, sizeof req);
        req.type = MSG_SHUTDOWN;
        if (MsgSend(g_sup_coid, &req, sizeof req, NULL, 0) == -1)
            fprintf(stderr, "[watchtower] supervisor shutdown request failed: %s\n",
                    strerror(errno));
    }
    /* The supervisor replies before it cleans up, so give it a
     * bounded moment to finish and reap it - it is our child. If it
     * outlives the bound it still exits on its own (its worker is
     * gone and its next sweep notices the reparenting). */
    if (sup_pid > 0) {
        int st = 0;
        for (int tries = 0; tries < 200; tries++) {
            if (waitpid(sup_pid, &st, WNOHANG) == sup_pid)
                break;
            delay(10);
        }
    }

    printf("%s\n", REPORT_BEGIN);
    printf("version=1\n");
    printf("sysname=%s\n", un.sysname);
    printf("release=%s\n", un.release);
    printf("machine=%s\n", un.machine);
    printf("fault_injected=%d\n", g_inject_fault);
    printf("policy_type_applied=%d\n", g_typed);
    printf("process_count=%d\n", nprocs);
    for (int i = 0; i < nprocs; i++) {
        printf("process=pid:%d,name:%s,threads:%d,uid:%d,priority:%d,type_id:%d\n",
               rows[i].pid, rows[i].name, rows[i].threads,
               rows[i].uid, rows[i].priority, rows[i].type_id);
    }
    printf("rt.period_ns=%" PRIu64 "\n", (uint64_t)g_period_ms * (uint64_t)1000000);
    printf("rt.priority_fifo=%d\n", g_rt_prio_ok);
    printf("rt.samples=%" PRIu64 "\n", g_rt_samples);
    printf("rt.deadline_misses=%" PRIu64 "\n", g_rt_misses);
    printf("rt.max_lateness_ns=%" PRIu64 "\n", g_rt_max_lateness);
    printf("rt.last_lateness_ns=%" PRIu64 "\n", g_rt_last_lateness);
    printf("worker.initial_pid=%d\n", worker_initial);
    printf("worker.current_pid=%d\n", (int)worker_pid);
    printf("worker.restarts=%d\n", restarts);
    printf("worker.crash_detected=%d\n", crash_detected);
    printf("ipc.messages_received=%" PRIu64 "\n", g_ipc_messages);
    printf("%s\n", REPORT_END);
    printf("[watchtower] probe done: samples=%" PRIu64 " misses=%" PRIu64
           " restarts=%d crash_detected=%d messages=%" PRIu64 "\n",
           g_rt_samples, g_rt_misses, restarts, crash_detected, g_ipc_messages);
    return 0;
}
