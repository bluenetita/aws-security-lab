"""Offline NTC-03B1 harness safety and contract checks."""

import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ntc03b1_harness", ROOT / "tools/ntc03b1/harness.py")
harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(harness)
PACKAGE_SPEC = importlib.util.spec_from_file_location("ntc03b1_package", ROOT / "tools/ntc03b1/package_review.py")
package = importlib.util.module_from_spec(PACKAGE_SPEC)
PACKAGE_SPEC.loader.exec_module(package)


@unittest.skipUnless(sys.platform == "linux", "Linux process isolation required")
class HarnessTests(unittest.TestCase):
    def test_strict_json_rejects_malformed_duplicate_and_excess(self):
        for raw in (b"{", b'{"a":1,"a":2}', b'{"v":NaN}', b'{"v":1e309}', b"[]", b"{} " * 100):
            with self.subTest(raw=raw[:20]), self.assertRaises(ValueError):
                harness.strict_json(raw, 32)

    def test_root_containment_and_native_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            good = base / "sys"
            good.mkdir()
            harness.validate_tree(base, (good,))
            with self.assertRaises(harness.HarnessError):
                harness.validate_tree(base, (Path("/sys"),))
            with self.assertRaises(harness.HarnessError):
                harness.validate_tree(base, (base.parent,))
            with self.assertRaises(harness.HarnessError):
                harness.validate_tree(base, (base / "sys" / ".." / "sys",))
            (good / "link").symlink_to(base.parent)
            with self.assertRaises(harness.HarnessError):
                harness.validate_tree(base, (good,))
            (good / "link").unlink()
            os.mkfifo(good / "fifo")
            with self.assertRaises(harness.HarnessError):
                harness.validate_tree(base, (good,))
            (base / "outside").symlink_to(base.parent)
            with self.assertRaises(harness.HarnessError):
                harness.validate_tree(base, (base / "outside" / "sys",))

    def test_privilege_fail_closed(self):
        with mock.patch.object(harness.os, "geteuid", return_value=0):
            with self.assertRaises(harness.HarnessError):
                harness.context()
        with mock.patch.object(harness.Path, "read_text", return_value="CapEff:\t0000000000000001\n"):
            with self.assertRaises(harness.HarnessError):
                harness.context()

    def test_supervisor_exit_output_limits_timeout_and_child_cleanup(self):
        env = {"PATH": "/usr/bin:/bin"}
        run = harness.supervise(["/bin/sh", "-c", "exit 7"], env, time.monotonic() + 10)
        self.assertEqual((run["classification"], run["exit_code"], run["cleanup_ok"]),
                         ("nonzero_exit", 7, True))
        out = harness.supervise(["/bin/sh", "-c", "while :; do printf x; done"], env,
                                time.monotonic() + 10, stdout_limit=64)
        self.assertEqual(out["classification"], "stdout_limit")
        self.assertTrue(out["cleanup_ok"])
        err = harness.supervise(["/bin/sh", "-c", "while :; do printf x >&2; done"], env,
                                time.monotonic() + 10, stderr_limit=64)
        self.assertEqual(err["classification"], "stderr_limit")
        self.assertTrue(err["cleanup_ok"])
        with mock.patch.object(harness, "CALL_SECONDS", .1):
            slow = harness.supervise(["/bin/sh", "-c", "sleep 30 & wait"], env,
                                     time.monotonic() + 10)
        self.assertEqual(slow["classification"], "timeout")
        self.assertTrue(slow["cleanup_ok"])
        campaign_stop = harness.supervise(["/bin/sh", "-c", "sleep 30 & wait"], env,
                                          time.monotonic() + .1)
        self.assertEqual(campaign_stop["classification"], "campaign_deadline")
        self.assertTrue(campaign_stop["cleanup_ok"])

    def test_cleanup_failure_stops_collector(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(harness, "supervise") as supervise:
            supervise.return_value = {"cleanup_ok": False}
            with self.assertRaisesRegex(harness.HarnessError, "unresolved process group"):
                harness.run_collector(Path(tmp), time.monotonic() + 10)

    def test_expected_error_envelope_and_success(self):
        harness.context()
        with tempfile.TemporaryDirectory() as tmp:
            with tempfile.TemporaryDirectory(dir=tmp) as good:
                result, obj = harness.run_collector(Path(good), time.monotonic() + 10)
            self.assertEqual((result["classification"], obj["status"]), ("ok", "ok"))
            with tempfile.TemporaryDirectory(dir=tmp) as bad:
                result, obj = harness.run_collector(Path(bad), time.monotonic() + 10, boot="bad-boot")
            self.assertEqual((result["classification"], obj["status"]),
                             ("expected_error_envelope", "error"))
            self.assertEqual(obj["error"], "missing_or_invalid_boot_identity")

    def test_collector_contract_rejects_incomplete_and_malformed(self):
        for raw, code in ((b'{"status":"ok"}', 0),
                          (b'{"schema_version":"ntc-01/v1","status":"error","error":"wrong"}', 2),
                          (b'{"schema_version":"ntc-01/v1","status":"error","error":"missing_timestamp","error":"missing_timestamp"}', 2),
                          (b"x" * (harness.JSON_LIMIT + 1), 0)):
            with self.subTest(raw=raw[:30]), self.assertRaises(harness.HarnessError):
                harness.validate_collector_output(raw, code, boot=harness.BOOT, interfaces=("eth0",))

    def test_oracle_mutations_cannot_pass(self):
        cases = harness.COMPARISON_NAMES
        for case in cases:
            expected = harness.expected_evaluation(case)
            self.assertTrue(harness.compare_evaluation(case, expected)["pass"])
            if expected["interfaces"]:
                for interface in expected["interfaces"]:
                    for field in harness.FIELDS:
                        mutated = copy.deepcopy(expected)
                        target = next(r for r in mutated["interfaces"] if r["interface"] == interface["interface"])
                        target["counters"][field]["delta"] = 1
                        self.assertFalse(harness.compare_evaluation(case, mutated)["pass"])
                    for key, value in (("continuity", "proven"), ("identity_consistency", "observed_match" if interface["identity_consistency"] != "observed_match" else "unknown")):
                        mutated = copy.deepcopy(expected)
                        next(r for r in mutated["interfaces"] if r["interface"] == interface["interface"])[key] = value
                        self.assertFalse(harness.compare_evaluation(case, mutated)["pass"])
                mutated = copy.deepcopy(expected)
                mutated["interfaces"][-1]["counters"]["rx_packets"]["average_rate"] = 1.0
                self.assertFalse(harness.compare_evaluation(case, mutated)["pass"])
            mutated = copy.deepcopy(expected)
            mutated["reason"] = "wrong"
            self.assertFalse(harness.compare_evaluation(case, mutated)["pass"])

    def test_quantiles_small_sample_and_empty(self):
        self.assertEqual(harness.quantiles([])["count"], 0)
        self.assertEqual(harness.quantiles([5, 1, 3])["median"], 3)
        self.assertEqual(harness.quantiles([5, 1, 3])["p95"], 5)
        self.assertEqual(harness.quantiles([5, 1, 3])["p99"], 5)

    def test_profile_rejection_and_budget(self):
        with self.assertRaises(harness.HarnessError):
            harness.campaign("extended")
        with mock.patch.dict(harness.LIMITS, {"smoke": 101}):
            with self.assertRaisesRegex(harness.HarnessError, "invocation budget"):
                harness.campaign("smoke")

    def test_calibration_and_git_provenance_respect_deadline_and_bounds(self):
        timeouts = []
        def direct(command, **kwargs):
            timeouts.append(kwargs["timeout"])
            return mock.Mock(returncode=0)
        with mock.patch.object(harness, "supervise", return_value={"classification": "exit_zero",
                "cleanup_ok": True, "wall_seconds": .001}), mock.patch.object(harness.subprocess, "run", side_effect=direct):
            harness.calibration(time.monotonic() + .5)
        self.assertEqual(len(timeouts), 5)
        self.assertTrue(all(0 < value <= .5 for value in timeouts))
        with mock.patch.object(harness, "supervise", return_value={"classification": "exit_zero",
                "cleanup_ok": True, "wall_seconds": .001}), mock.patch.object(harness.subprocess, "run", side_effect=direct):
            with self.assertRaisesRegex(harness.HarnessError, "campaign deadline"):
                harness.calibration(time.monotonic() - 1)
        git_output = {"classification": "exit_zero", "cleanup_ok": True,
                      "stderr": b"", "stdout": b"0fc3732185377b90b2bb78b9945968675a0042c1\n"}
        with mock.patch.object(harness, "supervise", return_value=git_output) as run:
            source = harness.provenance(time.monotonic() + 5)
        self.assertEqual(source["git_head"], "0fc3732185377b90b2bb78b9945968675a0042c1")
        self.assertEqual(run.call_args.kwargs["stdout_limit"], 128)
        self.assertEqual(run.call_args.kwargs["stderr_limit"], 256)
        self.assertEqual(run.call_args.kwargs["cwd"], harness.ROOT)
        self.assertEqual(run.call_args.args[1]["GIT_CONFIG_NOSYSTEM"], "1")

    def test_timeout_and_cleanup_failure_leave_partial_evidence(self):
        original = harness.supervise
        for classification, cleanup_ok in (("timeout", True), ("timeout", False)):
            def fault(argv, env, deadline, **kwargs):
                if str(harness.COLLECTOR) in argv:
                    return {"exit_code": -9, "classification": classification,
                            "cleanup_ok": cleanup_ok, "wall_seconds": .1,
                            "stdout_bytes": 0, "stderr_bytes": 0,
                            "stdout": b"", "stderr": b""}
                return original(argv, env, deadline, **kwargs)
            with self.subTest(classification=classification, cleanup_ok=cleanup_ok), mock.patch.object(harness, "supervise", side_effect=fault):
                raw = harness.campaign("smoke")
            report = harness.validate_evidence(raw, "smoke", require_complete=False)
            self.assertEqual(report["status"], "aborted")
            self.assertEqual(report["counts"], {"attempted": 1, "completed": 0,
                                                "failed": 1, "timed_out": 1, "excluded": 1})
            self.assertIs(report["abort"]["cleanup_ok"], cleanup_ok)
            with self.assertRaises(ValueError):
                harness.validate_evidence(raw, "smoke")
            with tempfile.TemporaryDirectory() as tmp, mock.patch.object(harness, "campaign", return_value=raw):
                output = Path(tmp) / "failed.json"
                with self.assertRaises(SystemExit) as stopped:
                    harness.main(["--profile", "smoke", "--output", str(output)])
                self.assertEqual(stopped.exception.code, 1)
                self.assertEqual(json.loads(output.read_text())["status"], "aborted")

    def test_unexpected_partial_collector_aborts_with_valid_evidence(self):
        original = harness.run_collector
        calls = 0
        def partial(base, deadline, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                kwargs["mutate"] = lambda sysroot, _: (
                    sysroot / "class/net/eth0/statistics/rx_packets").unlink()
            return original(base, deadline, **kwargs)
        with mock.patch.object(harness, "run_collector", side_effect=partial):
            raw = harness.campaign("smoke")
        report = harness.validate_evidence(raw, "smoke", require_complete=False)
        self.assertEqual(report["status"], "aborted")
        self.assertEqual(report["benchmark"][0]["classification"], "partial")
        self.assertEqual(report["benchmark"][0]["outcome"], "completed")
        self.assertEqual(report["counts"], {"attempted": 1, "completed": 1,
                                            "failed": 0, "timed_out": 0, "excluded": 1})
        with self.assertRaises(ValueError):
            harness.validate_evidence(raw, "smoke")

    def test_provenance_cleanup_failure_is_preserved(self):
        original = harness.supervise
        def failed_git(argv, env, deadline, **kwargs):
            if "rev-parse" in argv:
                return {"classification": "timeout", "cleanup_ok": False,
                        "stderr": b"", "stdout": b""}
            return original(argv, env, deadline, **kwargs)
        with mock.patch.object(harness, "supervise", side_effect=failed_git):
            raw = harness.campaign("smoke")
        report = harness.validate_evidence(raw, "smoke", require_complete=False)
        self.assertEqual(report["abort"]["stage"], "preparation")
        self.assertIs(report["abort"]["cleanup_ok"], False)
        self.assertEqual(report["counts"]["attempted"], 0)

    def test_calibration_cleanup_failure_is_preserved(self):
        original = harness.supervise
        def failed_calibration(argv, env, deadline, **kwargs):
            if argv == ["/bin/sh", "-c", ":"]:
                return {"classification": "exit_zero", "cleanup_ok": False}
            return original(argv, env, deadline, **kwargs)
        with mock.patch.object(harness, "supervise", side_effect=failed_calibration):
            raw = harness.campaign("smoke")
        report = harness.validate_evidence(raw, "smoke", require_complete=False)
        self.assertEqual(report["abort"]["stage"], "preparation")
        self.assertIs(report["abort"]["cleanup_ok"], False)

    def test_unexpected_error_envelope_aborts(self):
        original = harness.run_collector
        calls = 0
        def error(base, deadline, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                kwargs["boot"] = "bad-boot"
            return original(base, deadline, **kwargs)
        with mock.patch.object(harness, "run_collector", side_effect=error):
            raw = harness.campaign("smoke")
        report = harness.validate_evidence(raw, "smoke", require_complete=False)
        self.assertEqual(report["benchmark"][0]["classification"], "expected_error_envelope")
        self.assertEqual(report["benchmark"][0]["outcome"], "completed")
        self.assertEqual(report["counts"]["excluded"], 1)

    def test_baseline_scenario_partial_stops_after_six_and_cli_writes_abort(self):
        original = harness.run_collector
        calls = 0
        def partial(base, deadline, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 6:
                kwargs["mutate"] = lambda sysroot, _: (
                    sysroot / "class/net/eth0/statistics/rx_packets").unlink()
            return original(base, deadline, **kwargs)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
                harness, "run_collector", side_effect=partial):
            output = Path(tmp) / "aborted.json"
            with self.assertRaises(SystemExit) as stopped:
                harness.main(["--profile", "smoke", "--output", str(output)])
            self.assertEqual(stopped.exception.code, 1)
            raw = output.read_bytes()
        report = harness.validate_evidence(raw, "smoke", require_complete=False)
        self.assertEqual(calls, 6)
        self.assertEqual(report["counts"], {"attempted": 6, "completed": 6,
                                            "failed": 0, "timed_out": 0, "excluded": 0})
        self.assertEqual(len(report["scenarios"]), 1)
        self.assertEqual(report["scenarios"][0]["case"], "baseline")
        self.assertEqual(report["scenarios"][0]["outcome"], "completed")
        self.assertEqual(report["scenarios"][0]["classification"], "partial")
        self.assertEqual(report["abort"]["stage"], "scenario")
        self.assertIs(report["abort"]["cleanup_ok"], True)
        self.assertIn("baseline", report["abort"]["reason"])
        with self.assertRaises(ValueError):
            harness.validate_evidence(raw, "smoke")

    def test_ordinary_scenario_error_envelope_stops_immediately(self):
        original = harness.run_collector
        calls = 0
        def error(base, deadline, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 6:
                kwargs["boot"] = "bad-boot"
            return original(base, deadline, **kwargs)
        with mock.patch.object(harness, "run_collector", side_effect=error):
            raw = harness.campaign("smoke")
        report = harness.validate_evidence(raw, "smoke", require_complete=False)
        self.assertEqual(calls, 6)
        self.assertEqual(report["counts"]["attempted"], 6)
        self.assertEqual([r["case"] for r in report["scenarios"]], ["baseline"])
        self.assertEqual(report["scenarios"][0]["classification"], "expected_error_envelope")
        self.assertEqual(report["scenarios"][0]["exit_code"], 2)
        self.assertIn("baseline", report["abort"]["reason"])

    def test_smoke_and_pilot_report(self):
        for profile in ("smoke", "pilot"):
            with self.subTest(profile=profile):
                raw = harness.campaign(profile)
                report = json.loads(raw)
                self.assertEqual(report["schema_version"], "ntc03b1-evidence/v1")
                self.assertEqual(len(report["benchmark"]), harness.LIMITS[profile])
                self.assertEqual(report["configuration"]["total_invocations"],
                                 len(report["benchmark"]) + len(report["scenarios"]))
                self.assertTrue(all(c["pass"] for c in report["comparisons"]))
                classes = {r["case"]: r["classification"] for r in report["scenarios"]}
                self.assertEqual(classes["missing_counter"], "partial")
                self.assertEqual(classes["invalid_counter"], "partial")
                self.assertEqual(classes["error_envelope"], "expected_error_envelope")
                self.assertEqual(report["statistics"]["wall_seconds"]["count"], harness.LIMITS[profile])
                self.assertTrue(all(r["aggregate_tree_rss_kib"] is None for r in report["benchmark"]))
                self.assertLessEqual(len(raw), harness.ARTIFACT_LIMIT)
                harness.validate_evidence(raw, profile)


@unittest.skipUnless(sys.platform == "linux", "Linux process isolation required")
class PackagingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.smoke = harness.campaign("smoke")
        cls.pilot = harness.campaign("pilot")

    def write_reports(self, directory, smoke=None, pilot=None):
        first, second = directory / "smoke.json", directory / "pilot.json"
        first.write_bytes(self.smoke if smoke is None else smoke)
        second.write_bytes(self.pilot if pilot is None else pilot)
        return first, second

    def test_valid_package_and_exclusive_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            smoke, pilot = self.write_reports(base)
            output = base / "review.zip"
            digest, count = package.build(smoke, pilot, output)
            self.assertEqual(count, len(package.FILES) + 3)
            self.assertEqual(len(digest), 64)
            with zipfile.ZipFile(output) as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(len(archive.read("SHA256SUMS").splitlines()), len(package.FILES) + 2)
            with self.assertRaises(ValueError):
                package.build(smoke, pilot, output)
            output.unlink()
            with self.assertRaises(ValueError):
                package.build(smoke, pilot, output)

    def test_genuine_aborted_campaign_cannot_be_packaged(self):
        original = harness.run_collector
        def partial(base, deadline, **kwargs):
            kwargs["mutate"] = lambda sysroot, _: (
                sysroot / "class/net/eth0/statistics/rx_packets").unlink()
            return original(base, deadline, **kwargs)
        with mock.patch.object(harness, "run_collector", side_effect=partial):
            aborted = harness.campaign("smoke")
        harness.validate_evidence(aborted, "smoke", require_complete=False)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            smoke, pilot = self.write_reports(base, smoke=aborted)
            with self.assertRaises(ValueError):
                package.build(smoke, pilot, base / "review.zip")
            self.assertFalse((base / "review.zip").exists())

    def test_aborted_scenario_report_cannot_be_packaged(self):
        original = harness.run_collector
        calls = 0
        def partial(base, deadline, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 6:
                kwargs["mutate"] = lambda sysroot, _: (
                    sysroot / "class/net/eth0/statistics/rx_packets").unlink()
            return original(base, deadline, **kwargs)
        with mock.patch.object(harness, "run_collector", side_effect=partial):
            aborted = harness.campaign("smoke")
        report = harness.validate_evidence(aborted, "smoke", require_complete=False)
        self.assertEqual((calls, report["abort"]["stage"]), (6, "scenario"))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            smoke, pilot = self.write_reports(base, smoke=aborted)
            with self.assertRaises(ValueError):
                package.build(smoke, pilot, base / "review.zip")
            self.assertFalse((base / "review.zip").exists())

    def test_incomplete_and_mutated_reports_rejected(self):
        source = json.loads(self.smoke)
        mutations = []
        mutations.append({"schema_version": source["schema_version"], "profile": "smoke"})
        for edit in (
            lambda r: r["comparisons"].clear(),
            lambda r: r["comparisons"].append(copy.deepcopy(r["comparisons"][0])),
            lambda r: r["scenarios"].pop(),
            lambda r: r["benchmark"][0].update(cleanup_ok=False),
            lambda r: r["benchmark"][0].update(classification="partial"),
            lambda r: r["benchmark"][0].update(stdout_bytes=harness.OUT_LIMIT + 1),
            lambda r: r["benchmark"][0].update(exit_code=False),
            lambda r: r["benchmark"][0].update(sequence=True),
            lambda r: r["benchmark"][0].update(fixture_sha256="a" * 64),
            lambda r: r["calibration"].update(supervised_median_seconds=1000.0),
            lambda r: r["comparisons"][0]["actual"]["delta_counts"].update(qualified_delta=False),
            lambda r: r["comparisons"][0]["actual"]["delta_counts"].update(qualified_delta=1.0),
            lambda r: r["statistics"]["wall_seconds"].update(p99=0),
            lambda r: r["source"].update(collector_sha256="0" * 64),
            lambda r: r["counts"].update(attempted=0),
            lambda r: r.update(mode="native"),
            lambda r: r.update(status="aborted", abort={"reason":"fault","cleanup_ok":True,"stage":"benchmark"}),
        ):
            changed = copy.deepcopy(source)
            edit(changed)
            mutations.append(changed)
        for index, changed in enumerate(mutations):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                smoke, pilot = self.write_reports(base, json.dumps(changed).encode())
                with self.assertRaises(ValueError):
                    package.build(smoke, pilot, base / "review.zip")
                self.assertFalse((base / "review.zip").exists())
        for raw in (b'{"schema_version":1,"schema_version":1}', b'{"x":1e309}',
                    b"x" * (harness.ARTIFACT_LIMIT + 1)):
            with self.subTest(raw=raw[:20]), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                smoke, pilot = self.write_reports(base, raw)
                with self.assertRaises(ValueError):
                    package.build(smoke, pilot, base / "review.zip")


if __name__ == "__main__":
    unittest.main()
