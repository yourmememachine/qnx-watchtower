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

import json
import sys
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
        # Lines inside the [virtual] boot block are not file entries.
        self.assertNotIn("startup-x86", names)
        self.assertNotIn("PATH=/proc/boot", names)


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

    def test_listing_checks(self):
        good = ["proc/boot/procnto-smp-instr", "proc/boot/secpol.bin",
                "proc/boot/watchtower_probe"]
        checks = wt.audit_listing(good, "test")
        self.assertTrue(all(c["status"] == "PASS" for c in checks))
        bad = good + ["proc/boot/qconn"]
        checks = wt.audit_listing(bad, "test")
        by_name = self._by_name(checks)
        self.assertEqual(by_name["debug shells / remote debug agents"], "FAIL")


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

    def test_no_report(self):
        status, _ = wt.runtime_verdict(None, "healthy")
        self.assertEqual(status, "NO REPORT")

    def test_security_verdict(self):
        self.assertTrue(wt.security_verdict(
            [{"status": "PASS"}]).startswith("PASS"))
        self.assertTrue(wt.security_verdict(
            [{"status": "WARN"}]).startswith("WARN"))
        self.assertTrue(wt.security_verdict(
            [{"status": "PASS"}, {"status": "FAIL"}]).startswith("FAIL"))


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

    def test_text_contents(self):
        text = wt.render_text(self.report, self.checks, self.meta)
        self.assertIn("RUNTIME: HEALTHY", text)
        self.assertIn("SECURITY: PASS", text)
        self.assertIn("Deadline misses: 0", text)


if __name__ == "__main__":
    unittest.main()
