#!/usr/bin/env python3
"""
Unit tests for the Watchtower host pipeline.

These cover the host-side logic only - serial-log parsing, buildfile
parsing, the static audit checks, verdicts and report rendering - and
run anywhere Python 3 does, with no QNX SDP and no QEMU:

    python3 -m unittest discover -s tests -v

The end-to-end proof (real QEMU boots) lives in evidence/, produced
by ./watchtower.py run and ./watchtower.py run --inject-fault.
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import watchtower as wt

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ROOT = Path(__file__).resolve().parent.parent

HEALTHY_BLOCK = """\
noise line from the boot process
===WATCHTOWER-REPORT-BEGIN===
version=1
sysname=QNX
release=8.0.0
machine=x86pc
fault_injected=0
policy_type_applied=1
process_count=2
process=pid:1,name:procnto-smp-instr,threads:16,uid:0,priority:10,type_id:0
process=pid:4098,name:watchtower_probe,threads:2,uid:0,priority:10,type_id:1
rt.period_ns=50000000
rt.priority_fifo=1
rt.samples=401
rt.deadline_misses=0
rt.max_lateness_ns=28273222
rt.last_lateness_ns=722300
worker.initial_pid=8196
worker.current_pid=8196
worker.restarts=0
worker.crash_detected=0
ipc.messages_received=102
===WATCHTOWER-REPORT-END===
trailing line
"""


class TestParseSerialLog(unittest.TestCase):
    def test_real_fault_log(self):
        text = (FIXTURES / "serial-fault.log").read_text(errors="replace")
        report, progress = wt.parse_serial_log(text)
        self.assertIsNotNone(report)
        self.assertEqual(report["sysname"], "QNX")
        self.assertEqual(report["release"], "8.0.0")
        self.assertEqual(report["fault_injected"], 1)
        self.assertEqual(report["policy_type_applied"], 1)
        self.assertEqual(report["worker.crash_detected"], 1)
        self.assertEqual(report["worker.restarts"], 1)
        self.assertNotEqual(report["worker.initial_pid"],
                            report["worker.current_pid"])
        self.assertGreaterEqual(report["rt.deadline_misses"], 1)
        self.assertEqual(report["rt.period_ns"], 50_000_000)
        self.assertEqual(len(report["processes"]), report["process_count"])
        typed = [p for p in report["processes"] if p.get("type_id") == 1]
        self.assertTrue(any(p["name"] == "watchtower_probe" for p in typed))
        self.assertTrue(any("killing worker" in line for line in progress))

    def test_healthy_block(self):
        report, _ = wt.parse_serial_log(HEALTHY_BLOCK)
        self.assertIsNotNone(report)
        self.assertEqual(report["fault_injected"], 0)
        self.assertEqual(report["rt.deadline_misses"], 0)
        self.assertEqual(report["worker.restarts"], 0)
        self.assertEqual(report["worker.initial_pid"],
                         report["worker.current_pid"])
        self.assertEqual(report["ipc.messages_received"], 102)

    def test_no_block_returns_none(self):
        report, _ = wt.parse_serial_log("just boot noise\nnothing here\n")
        self.assertIsNone(report)

    def test_unterminated_block_ignored(self):
        report, _ = wt.parse_serial_log(
            "===WATCHTOWER-REPORT-BEGIN===\nversion=1\n")
        self.assertIsNone(report)

    def test_empty_block_is_not_a_report(self):
        # Delimiters alone must never read as "zero misses, zero
        # restarts" - that would fabricate a HEALTHY verdict.
        report, _ = wt.parse_serial_log(
            "===WATCHTOWER-REPORT-BEGIN===\n===WATCHTOWER-REPORT-END===\n")
        self.assertIsNone(report)

    def test_non_numeric_counter_invalidates_block(self):
        text = HEALTHY_BLOCK.replace("rt.samples=401", "rt.samples=abc")
        report, _ = wt.parse_serial_log(text)
        self.assertIsNone(report)

    def test_process_count_mismatch_invalidates_block(self):
        text = HEALTHY_BLOCK.replace("process_count=2", "process_count=99")
        report, _ = wt.parse_serial_log(text)
        self.assertIsNone(report)

    def test_first_valid_block_wins(self):
        # A concatenated second block must not overwrite the first.
        second = HEALTHY_BLOCK.replace("rt.deadline_misses=0",
                                       "rt.deadline_misses=5")
        report, _ = wt.parse_serial_log(HEALTHY_BLOCK + second)
        self.assertIsNotNone(report)
        self.assertEqual(report["rt.deadline_misses"], 0)

    def test_crlf_block_parses(self):
        report, _ = wt.parse_serial_log(HEALTHY_BLOCK.replace("\n", "\r\n"))
        self.assertIsNotNone(report)
        self.assertEqual(report["sysname"], "QNX")

    def test_supervisor_progress_lines_collected(self):
        text = "[supervisor] worker restarted\n" + HEALTHY_BLOCK
        _, progress = wt.parse_serial_log(text)
        self.assertTrue(any("supervisor" in line for line in progress))

    def test_real_healthy_evidence_log(self):
        text = (ROOT / "evidence" / "healthy" / "serial.log").read_text(
            errors="replace")
        report, _ = wt.parse_serial_log(text)
        self.assertIsNotNone(report)
        self.assertEqual(report["fault_injected"], 0)
        self.assertEqual(report["rt.deadline_misses"], 0)
        self.assertEqual(report["worker.restarts"], 0)
        self.assertEqual(len(report["processes"]), report["process_count"])
        status, _ = wt.runtime_verdict(report, "healthy")
        self.assertEqual(status, "HEALTHY")


class TestParseBuildfile(unittest.TestCase):
    def setUp(self):
        self.hardened = (ROOT / "image" / "watchtower.build").read_text()
        self.sloppy = (ROOT / "image" / "sloppy.build").read_text()

    def test_hardened_entries(self):
        entries, script = wt.parse_buildfile(self.hardened)
        by_name = {e.basename: e for e in entries}
        self.assertIn("secpol.bin", by_name)
        self.assertIn("watchtower_probe", by_name)
        self.assertIn("devc-ser8250", by_name)
        self.assertEqual(by_name["watchtower_probe"].perms, 0o755)
        self.assertEqual(by_name["watchtower_probe"].uid, 0)
        self.assertEqual(by_name["watchtower_probe"].gid, 0)
        self.assertEqual(by_name["secpol.bin"].perms, 0o444)
        self.assertTrue(by_name["waitfor"].is_link)
        self.assertFalse(by_name["watchtower_probe"].is_link)
        self.assertNotIn("ksh", by_name)
        self.assertNotIn("qconn", by_name)
        self.assertIn("watchtower_probe", script)

    def test_sloppy_entries(self):
        entries, script = wt.parse_buildfile(self.sloppy)
        by_name = {e.basename: e for e in entries}
        self.assertEqual(by_name["ksh"].perms, 0o4755)
        self.assertEqual(by_name["app.conf"].perms, 0o666)
        self.assertIn("debug=on", by_name["app.conf"].inline)
        self.assertIn("root::", by_name["passwd"].inline)
        self.assertIn("qconn", script)

    def test_boot_block_not_misparsed(self):
        entries, _ = wt.parse_buildfile(self.hardened)
        names = {e.basename for e in entries}
        # Lines inside the [virtual] boot block are not file entries,
        # including the kernel line, which carries perms and would
        # poison the audit if it leaked in as a file entry.
        self.assertNotIn("startup-x86", names)
        self.assertNotIn("PATH=/proc/boot", names)
        self.assertNotIn("procnto-smp-instr", names)
        self.assertEqual(len(entries), 10)


class TestAudit(unittest.TestCase):
    def _by_name(self, checks):
        return {c["name"]: c["status"] for c in checks}

    def test_hardened_all_pass(self):
        text = (ROOT / "image" / "watchtower.build").read_text()
        checks = wt.audit_buildfile_text(text, "test")
        self.assertEqual(len(checks), 6)
        self.assertTrue(all(c["status"] == "PASS" for c in checks),
                        wt.render_text(None, checks, wt.make_meta("audit")))

    def test_sloppy_all_fail(self):
        text = (ROOT / "image" / "sloppy.build").read_text()
        checks = wt.audit_buildfile_text(text, "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["setuid/setgid binaries"], "FAIL")
        self.assertEqual(by_name["world-writable files"], "FAIL")
        self.assertEqual(by_name["debug shells / remote debug agents"], "FAIL")
        self.assertEqual(by_name["security policy present"], "FAIL")
        self.assertEqual(by_name["empty/default passwords"], "FAIL")
        self.assertEqual(by_name["debug services started at boot"], "FAIL")

    def test_shell_only_is_warn(self):
        text = ("[search=/x]\n"
                "[virtual=x86_64,multiboot] boot = {\n startup-x86\n}\n"
                "ksh\n"
                "[perms=0444] secpol.bin=/tmp/secpol.bin\n")
        checks = wt.audit_buildfile_text(text, "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["debug shells / remote debug agents"], "WARN")
        self.assertEqual(by_name["security policy present"], "PASS")

    def _listing(self, *names_modes):
        return [{"name": n, "mode": m, "uid": 0, "gid": 0,
                 "is_link": False, "target": None} for n, m in names_modes]

    def test_listing_checks(self):
        good = self._listing(("proc/boot/procnto-smp-instr", 0o700),
                             ("proc/boot/secpol.bin", 0o444),
                             ("proc/boot/watchtower_probe", 0o755))
        checks = wt.audit_listing(good, "test")
        self.assertEqual(len(checks), 4)
        self.assertTrue(all(c["status"] == "PASS" for c in checks))
        bad = good + self._listing(("proc/boot/qconn", 0o755))
        checks = wt.audit_listing(bad, "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["debug shells / remote debug agents"], "FAIL")

    def test_listing_shell_only_is_warn(self):
        listing = self._listing(("proc/boot/secpol.bin", 0o444),
                                ("proc/boot/ksh", 0o755))
        by_name = self._by_name(wt.audit_listing(listing, "test"))
        self.assertEqual(by_name["debug shells / remote debug agents"], "WARN")

    def test_listing_missing_policy_fails(self):
        listing = self._listing(("proc/boot/watchtower_probe", 0o755))
        by_name = self._by_name(wt.audit_listing(listing, "test"))
        self.assertEqual(by_name["security policy present"], "FAIL")

    def test_listing_image_modes_are_checked(self):
        # The cross-check reads the modes in the built image itself:
        # a setuid file the buildfile never mentioned is caught here.
        listing = self._listing(("proc/boot/secpol.bin", 0o444),
                                ("proc/boot/ksh", 0o4755),
                                ("proc/boot/app.conf", 0o666))
        by_name = self._by_name(wt.audit_listing(listing, "test"))
        self.assertEqual(by_name["setuid/setgid binaries"], "FAIL")
        self.assertEqual(by_name["world-writable files"], "FAIL")

    def test_listing_expected_files(self):
        listing = self._listing(("proc/boot/secpol.bin", 0o444),
                                ("proc/boot/watchtower_probe", 0o755))
        checks = wt.audit_listing(
            listing, "test", expected={"watchtower_probe", "devc-ser8250"})
        self.assertEqual(len(checks), 5)
        by_name = self._by_name(checks)
        self.assertEqual(by_name["expected files present"], "FAIL")
        listing += self._listing(("proc/boot/devc-ser8250", 0o755))
        by_name = self._by_name(wt.audit_listing(
            listing, "test", expected={"watchtower_probe", "devc-ser8250"}))
        self.assertEqual(by_name["expected files present"], "PASS")


class TestAuditEvasions(unittest.TestCase):
    """Regression tests for ways a bad image used to pass the audit."""

    def _by_name(self, checks):
        return {c["name"]: c["status"] for c in checks}

    def test_no_perms_inherits_host_mode(self):
        # Without perms=, mkifs copies the host file's mode into the
        # image - the audit must look at that mode, not skip the file.
        with tempfile.TemporaryDirectory() as td:
            host = Path(td) / "hostbin"
            host.write_text("x")
            os.chmod(host, 0o6777)
            checks = wt.audit_buildfile_text(f"helper={host}\n", "test")
            by_name = self._by_name(checks)
            self.assertEqual(by_name["setuid/setgid binaries"], "FAIL")
            self.assertEqual(by_name["world-writable files"], "FAIL")

    def test_renamed_debug_agent_caught(self):
        checks = wt.audit_buildfile_text("nethelper=qconn\n", "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["debug shells / remote debug agents"], "FAIL")

    def test_case_variant_agent_caught(self):
        checks = wt.audit_buildfile_text("Qconn=qconn\n", "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["debug shells / remote debug agents"], "FAIL")

    def test_host_file_passwd_is_read(self):
        with tempfile.TemporaryDirectory() as td:
            pw = Path(td) / "passwd"
            pw.write_text("root::0:0:Superuser:/root:/bin/sh\n")
            checks = wt.audit_buildfile_text(
                f"[perms=0644] passwd={pw}\n", "test")
            by_name = self._by_name(checks)
            self.assertEqual(by_name["empty/default passwords"], "FAIL")

    def test_uninspectable_passwd_is_warn_not_pass(self):
        checks = wt.audit_buildfile_text(
            "passwd=/nonexistent/passwd\n", "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["empty/default passwords"], "WARN")

    def test_passwd_with_real_password_passes(self):
        text = "[perms=0644] passwd = {\nroot:*:0:0::/root:/bin/sh\n}\n"
        checks = wt.audit_buildfile_text(text, "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["empty/default passwords"], "PASS")

    def test_default_password_caught(self):
        text = "[perms=0644] passwd = {\nroot:root:0:0::/root:/bin/sh\n}\n"
        checks = wt.audit_buildfile_text(text, "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["empty/default passwords"], "FAIL")

    def test_setgid_only_caught(self):
        checks = wt.audit_buildfile_text("[perms=2755] tool=/x\n", "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["setuid/setgid binaries"], "FAIL")

    def test_boot_launch_punctuation_caught(self):
        for form in ("qconn;", "(qconn &)", "qconn>/dev/null",
                     '"qconn" &', "AGENT=qconn\n$AGENT &"):
            text = f"[+script] startup-script = {{\n {form}\n}}\n"
            checks = wt.audit_buildfile_text(text, "test")
            by_name = self._by_name(checks)
            self.assertEqual(by_name["debug services started at boot"],
                             "FAIL", form)

    def test_boot_comment_is_not_a_launch(self):
        text = ("[+script] startup-script = {\n"
                " # qconn & was removed, do not re-add\n"
                " devc-ser8250 &\n}\n")
        checks = wt.audit_buildfile_text(text, "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["debug services started at boot"], "PASS")

    def test_host_file_startup_script_is_scanned(self):
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "startup.sh"
            script.write_text("qconn &\n")
            checks = wt.audit_buildfile_text(
                f"[+script] startup-script={script}\n", "test")
            by_name = self._by_name(checks)
            self.assertEqual(by_name["debug services started at boot"], "FAIL")

    def test_secpol_link_is_not_a_policy(self):
        checks = wt.audit_buildfile_text(
            "[type=link] secpol.bin=watchtower_probe\n", "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["security policy present"], "FAIL")

    def test_secpol_never_pushed_fails(self):
        text = ("[+script] startup-script = {\n devc-ser8250 &\n}\n"
                "[perms=0444] secpol.bin=/tmp/secpol.bin\n")
        checks = wt.audit_buildfile_text(text, "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["security policy present"], "FAIL")


class TestVerdict(unittest.TestCase):
    def _report(self, **kw):
        base = {"rt.deadline_misses": 0, "worker.restarts": 0,
                "worker.crash_detected": 0}
        base.update(kw)
        return base

    def test_healthy(self):
        status, _ = wt.runtime_verdict(self._report(), "healthy")
        self.assertEqual(status, "HEALTHY")

    def test_healthy_with_anomaly(self):
        status, _ = wt.runtime_verdict(
            self._report(**{"rt.deadline_misses": 2}), "healthy")
        self.assertEqual(status, "ANOMALIES")

    def test_fault_detected(self):
        status, _ = wt.runtime_verdict(
            self._report(**{"rt.deadline_misses": 1, "worker.restarts": 1,
                            "worker.crash_detected": 1}), "fault")
        self.assertEqual(status, "FAULTS DETECTED")

    def test_fault_missed(self):
        status, _ = wt.runtime_verdict(self._report(), "fault")
        self.assertEqual(status, "FAULT MISSED")

    def test_fault_partial_detection_is_missed(self):
        # The fault verdict needs BOTH detections: a crash with no
        # deadline miss, or a miss with no crash, is a miss.
        status, _ = wt.runtime_verdict(
            self._report(**{"worker.restarts": 1,
                            "worker.crash_detected": 1}), "fault")
        self.assertEqual(status, "FAULT MISSED")
        status, _ = wt.runtime_verdict(
            self._report(**{"rt.deadline_misses": 1}), "fault")
        self.assertEqual(status, "FAULT MISSED")

    def test_no_report(self):
        status, _ = wt.runtime_verdict(None, "healthy")
        self.assertEqual(status, "NO REPORT")

    def test_verdict_explanation_text(self):
        _, why = wt.runtime_verdict(self._report(), "healthy")
        self.assertIn("met every deadline", why)

    def test_security_verdict(self):
        self.assertEqual(wt.security_verdict([{"status": "PASS"}]),
                         "PASS (all checks)")
        self.assertEqual(wt.security_verdict([{"status": "WARN"}]),
                         "WARN (1 warning(s))")
        self.assertEqual(
            wt.security_verdict([{"status": "FAIL"}, {"status": "WARN"},
                                 {"status": "WARN"}]),
            "FAIL (1 failing check(s), 2 warning(s))")

    def test_security_verdict_no_checks_is_not_a_pass(self):
        # An empty check list means no audit ran; it must never be
        # rendered as a pass.
        self.assertEqual(wt.security_verdict([]),
                         "NOT RUN (no checks performed)")


class TestRender(unittest.TestCase):
    def setUp(self):
        self.report, _ = wt.parse_serial_log(HEALTHY_BLOCK)
        self.checks = wt.audit_buildfile_text(
            (ROOT / "image" / "watchtower.build").read_text(), "test")
        self.meta = wt.make_meta("healthy", image="x.ifs", serial_log="s.log")

    def test_json_round_trip(self):
        payload = json.loads(wt.render_json(self.report, self.checks, self.meta))
        self.assertEqual(payload["verdict"]["runtime"], "HEALTHY")
        self.assertEqual(payload["target_report"]["sysname"], "QNX")
        self.assertEqual(len(payload["audit_checks"]), 6)

    def test_html_contents(self):
        page = wt.render_html(self.report, self.checks, self.meta)
        self.assertIn("Watchtower", page)
        self.assertIn("watchtower_probe", page)
        self.assertIn("Static image audit", page)

    def test_html_escapes_process_names(self):
        report, _ = wt.parse_serial_log(HEALTHY_BLOCK)
        report["processes"][0]["name"] = "<script>alert(1)</script>"
        page = wt.render_html(report, self.checks, self.meta)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>alert", page)

    def test_text_contents(self):
        text = wt.render_text(self.report, self.checks, self.meta)
        self.assertIn("RUNTIME: HEALTHY", text)
        self.assertIn("SECURITY: PASS", text)
        self.assertIn("Deadline misses: 0", text)
        self.assertIn("Samples:         401", text)
        self.assertIn("IPC messages handled by the probe server: 102", text)

    def test_audit_mode_runtime_is_not_run_everywhere(self):
        meta = wt.make_meta("audit")
        payload = json.loads(wt.render_json(None, self.checks, meta))
        self.assertEqual(payload["verdict"]["runtime"], "NOT RUN")
        page = wt.render_html(None, self.checks, meta)
        self.assertIn("NOT RUN", page)
        self.assertNotIn("boot or probe failure", page)
        text = wt.render_text(None, self.checks, meta)
        self.assertIn("RUNTIME: not run (static audit only)", text)

    def test_fmt_ns_units(self):
        self.assertEqual(wt._fmt_ns(500), "500 ns")
        self.assertEqual(wt._fmt_ns(1500), "1.5 us")
        self.assertEqual(wt._fmt_ns(2_500_000), "2.50 ms")
        self.assertEqual(wt._fmt_ns(None), "-")


class TestCli(unittest.TestCase):
    """Exit-code behaviour of the subcommands that need no SDP/QEMU."""

    def _quiet(self, func, args):
        with contextlib.redirect_stdout(io.StringIO()):
            return func(args)

    def test_parse_exit_codes(self):
        healthy = types.SimpleNamespace(
            log=str(ROOT / "evidence" / "healthy" / "serial.log"),
            outdir=None)
        self.assertEqual(self._quiet(wt.cmd_parse, healthy), 0)
        fault = types.SimpleNamespace(
            log=str(FIXTURES / "serial-fault.log"), outdir=None)
        self.assertEqual(self._quiet(wt.cmd_parse, fault), 0)
        with tempfile.TemporaryDirectory() as td:
            anomaly = Path(td) / "anomaly.log"
            anomaly.write_text(HEALTHY_BLOCK.replace(
                "rt.deadline_misses=0", "rt.deadline_misses=3"))
            args = types.SimpleNamespace(log=str(anomaly), outdir=None)
            self.assertEqual(self._quiet(wt.cmd_parse, args), 1)
            empty = Path(td) / "empty.log"
            empty.write_text("boot noise only\n")
            args = types.SimpleNamespace(log=str(empty), outdir=None)
            self.assertEqual(self._quiet(wt.cmd_parse, args), 1)

    def test_audit_exit_codes(self):
        both = types.SimpleNamespace(buildfile=None, image=None,
                                     outdir=None)
        self.assertEqual(self._quiet(wt.cmd_audit, both), 1)
        hardened = types.SimpleNamespace(
            buildfile=str(ROOT / "image" / "watchtower.build"),
            image=None, outdir=None)
        self.assertEqual(self._quiet(wt.cmd_audit, hardened), 0)

    def test_resolve_buildfile_substitutes(self):
        text = wt.resolve_buildfile(
            ROOT / "image" / "watchtower.build", Path("/tmp/stage"),
            "--inject-fault")
        self.assertNotIn("@STAGE@", text)
        self.assertNotIn("PROBE_ARGS", text)
        self.assertIn("/tmp/stage", text)
        self.assertIn("--inject-fault", text)


SHIPPED_POLICY = (ROOT / "image" / "secpol.txt").read_text()


def _by_name(checks):
    return {c["name"]: c for c in checks}


class TestPolicy(unittest.TestCase):
    def test_shipped_policy_all_pass(self):
        checks = wt.audit_policy(SHIPPED_POLICY, "policy:secpol.txt")
        self.assertEqual(len(checks), 5)
        for c in checks:
            self.assertEqual(c["status"], "PASS", c)

    def test_parse_parameterised_abilities(self):
        pol = wt.parse_policy(SHIPPED_POLICY)
        self.assertEqual(pol["types"], ["watchtower_t", "default"])
        self.assertEqual(pol["abilities"]["watchtower_t"],
                         wt.BASELINE_ABILITIES["watchtower_t"])

    def test_extra_ability_fails(self):
        text = SHIPPED_POLICY.replace("    fork\n", "    fork\n    run\n")
        checks = _by_name(wt.audit_policy(text, "policy:mutated"))
        c = checks["policy abilities within baseline"]
        self.assertEqual(c["status"], "FAIL")
        self.assertIn("run", c["detail"])

    def test_missing_ability_warns(self):
        text = SHIPPED_POLICY.replace("    signal\n", "")
        checks = _by_name(wt.audit_policy(text, "policy:mutated"))
        c = checks["policy grants the abilities the probe needs"]
        self.assertEqual(c["status"], "WARN")
        self.assertIn("signal", c["detail"])

    def test_undeclared_type_rule_fails(self):
        text = SHIPPED_POLICY + "\nallow ghost_t watchtower_t : channel connect;\n"
        checks = _by_name(wt.audit_policy(text, "policy:mutated"))
        c = checks["policy rules reference declared types"]
        self.assertEqual(c["status"], "FAIL")
        self.assertIn("ghost_t", c["detail"])

    def test_empty_policy_fails(self):
        checks = _by_name(wt.audit_policy("", "policy:empty"))
        self.assertEqual(checks["policy declares its types"]["status"],
                         "FAIL")

    def test_extra_attach_fails(self):
        text = SHIPPED_POLICY + "\nallow_attach default /dev/ser2;\n"
        checks = _by_name(wt.audit_policy(text, "policy:mutated"))
        c = checks["policy attach surface"]
        self.assertEqual(c["status"], "FAIL")
        self.assertIn("/dev/ser2", c["detail"])


def _report(processes):
    return {"processes": processes}


def _proc(name, type_id, pid=1):
    return {"pid": pid, "name": name, "threads": 1, "uid": 0,
            "priority": 10, "type_id": type_id}


class TestPolicyCorrespondence(unittest.TestCase):
    def test_healthy_shape_all_pass(self):
        rep = _report([
            _proc("procnto-smp-instr", 0, 1),
            _proc("devc-ser8250", 0, 4098),
            _proc("watchtower_probe", 1, 4099),
            _proc("watchtower_probe", 0, 4100),   # the supervisor
            _proc("watchtower_probe", 1, 8197),
        ])
        checks = _by_name(wt.audit_policy_correspondence(
            rep, SHIPPED_POLICY, "policy:secpol.txt"))
        for c in checks.values():
            self.assertEqual(c["status"], "PASS", c)

    def test_unknown_type_id_fails(self):
        rep = _report([_proc("watchtower_probe", 7, 4099)])
        checks = _by_name(wt.audit_policy_correspondence(
            rep, SHIPPED_POLICY, "policy:secpol.txt"))
        self.assertEqual(
            checks["policy types match running processes"]["status"],
            "FAIL")

    def test_undocumented_default_type_process_warns(self):
        rep = _report([_proc("rogue", 0, 5000)])
        checks = _by_name(wt.audit_policy_correspondence(
            rep, SHIPPED_POLICY, "policy:secpol.txt"))
        c = checks["processes outside the policy type"]
        self.assertEqual(c["status"], "WARN")
        self.assertIn("rogue", c["detail"])

    def test_second_supervisor_warns(self):
        rep = _report([
            _proc("watchtower_probe", 0, 4100),
            _proc("watchtower_probe", 0, 4200),
        ])
        checks = _by_name(wt.audit_policy_correspondence(
            rep, SHIPPED_POLICY, "policy:secpol.txt"))
        self.assertEqual(
            checks["processes outside the policy type"]["status"],
            "WARN")

    def test_real_healthy_evidence_log(self):
        text = (ROOT / "evidence" / "healthy" / "serial.log").read_text()
        rep, _ = wt.parse_serial_log(text)
        self.assertIsNotNone(rep)
        checks = wt.audit_policy_correspondence(
            rep, SHIPPED_POLICY, "policy:secpol.txt")
        for c in checks:
            self.assertEqual(c["status"], "PASS", c)


class TestReleaseVerdict(unittest.TestCase):
    def _meta(self, mode):
        return {"mode": mode, "generated_at": "2026-01-01T00:00:00",
                "image": None, "serial_log": None}

    def _healthy(self):
        rep, _ = wt.parse_serial_log(HEALTHY_BLOCK)
        return rep

    def test_ship(self):
        checks = [{"name": "x", "status": "PASS", "detail": ""}]
        status, _ = wt.release_verdict(self._healthy(), checks,
                                       self._meta("healthy"))
        self.assertEqual(status, "SHIP")

    def test_security_fail_blocks(self):
        checks = [{"name": "x", "status": "FAIL", "detail": ""}]
        status, _ = wt.release_verdict(self._healthy(), checks,
                                       self._meta("healthy"))
        self.assertEqual(status, "DO NOT SHIP")

    def test_warn_ships_with_warnings(self):
        checks = [{"name": "x", "status": "WARN", "detail": ""}]
        status, _ = wt.release_verdict(self._healthy(), checks,
                                       self._meta("healthy"))
        self.assertEqual(status, "SHIP WITH WARNINGS")

    def test_audit_mode_is_labelled(self):
        checks = [{"name": "x", "status": "PASS", "detail": ""}]
        status, detail = wt.release_verdict(None, checks,
                                            self._meta("audit"))
        self.assertEqual(status, "SHIP (audit only)")
        self.assertIn("runtime was not exercised", detail)

    def test_audit_fail_blocks(self):
        checks = [{"name": "x", "status": "FAIL", "detail": ""}]
        status, _ = wt.release_verdict(None, checks, self._meta("audit"))
        self.assertEqual(status, "DO NOT SHIP")


class TestEnrichment(unittest.TestCase):
    def test_fail_check_gets_finding(self):
        checks = [{"name": "setuid/setgid binaries", "status": "FAIL",
                   "detail": "d"}]
        (e,) = wt.enrich_checks(checks)
        self.assertEqual(e["id"], "WT-A01")
        self.assertEqual(e["severity"], "high")
        self.assertIn("setuid", e["remediation"])

    def test_pass_check_has_no_severity(self):
        checks = [{"name": "setuid/setgid binaries", "status": "PASS",
                   "detail": "d"}]
        (e,) = wt.enrich_checks(checks)
        self.assertIsNone(e["severity"])
        self.assertIsNone(e["remediation"])

    def test_unknown_check_passes_through(self):
        checks = [{"name": "brand new check", "status": "FAIL",
                   "detail": "d"}]
        (e,) = wt.enrich_checks(checks)
        self.assertIsNone(e["id"])

    def test_json_schema_v2(self):
        rep, _ = wt.parse_serial_log(HEALTHY_BLOCK)
        meta = {"mode": "healthy",
                "generated_at": "2026-01-01T00:00:00",
                "image": None, "serial_log": None}
        payload = json.loads(wt.render_json(rep, [], meta))
        self.assertEqual(payload["schema_version"], 2)
        self.assertIn("release", payload["verdict"])


class TestSampleAccounting(unittest.TestCase):
    def test_expected_samples_derived_from_startup_line(self):
        log = ("[watchtower] mode=healthy period=50ms duration=20s\n"
               + HEALTHY_BLOCK)
        rep, _ = wt.parse_serial_log(log)
        self.assertEqual(rep["rt.expected_samples"], 400)

    def test_no_startup_line_no_expected(self):
        rep, _ = wt.parse_serial_log(HEALTHY_BLOCK)
        self.assertNotIn("rt.expected_samples", rep)


class TestEvidencePackage(unittest.TestCase):
    def _package(self, td):
        root = Path(td)
        ev = root / "evidence"
        run = ev / "healthy"
        run.mkdir(parents=True)
        (run / "serial.log").write_text(HEALTHY_BLOCK)
        rep, _ = wt.parse_serial_log(HEALTHY_BLOCK)
        meta = {"mode": "healthy",
                "generated_at": "2026-01-01T00:00:00",
                "image": None, "serial_log": None}
        (run / "report.json").write_text(wt.render_json(rep, [], meta))
        (run / "report.txt").write_text(wt.render_text(rep, [], meta))
        manifest = {
            "package": "watchtower-evidence", "schema_version": 1,
            "probe": None,
            "runs": [{
                "name": "healthy", "kind": "run",
                "expected_verdict": json.loads(
                    (run / "report.json").read_text())["verdict"],
                "reports": {
                    f.name: wt._file_entry(f, ev)
                    for f in sorted(run.glob("report.*"))},
                "serial_log": wt._file_entry(run / "serial.log", ev),
            }],
        }
        (ev / "manifest.json").write_text(json.dumps(manifest))
        return ev

    def test_verify_clean_package(self):
        with tempfile.TemporaryDirectory() as td:
            ev = self._package(td)
            problems, _notes = wt.verify_evidence(ev)
            self.assertEqual(problems, [])

    def test_verify_detects_tampered_log(self):
        with tempfile.TemporaryDirectory() as td:
            ev = self._package(td)
            log = ev / "healthy" / "serial.log"
            log.write_text(log.read_text().replace(
                "rt.deadline_misses=0", "rt.deadline_misses=9"))
            problems, _notes = wt.verify_evidence(ev)
            self.assertTrue(any("SHA-256" in p for p in problems),
                            problems)

    def test_verify_missing_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            problems, _notes = wt.verify_evidence(Path(td))
            self.assertEqual(len(problems), 1)


if __name__ == "__main__":
    unittest.main()
