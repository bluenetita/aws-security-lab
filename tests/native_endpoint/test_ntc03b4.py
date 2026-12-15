"""Offline accounting and mock lifecycle tests; no systemd calls."""

import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tools.ntc03b4 import harness as h


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tools/ntc03b4/fixtures"


def fixture(name="ubuntu"):
    return json.loads((FIXTURES / (name + ".json")).read_text(encoding="utf-8"))


def change_property(item, key, value):
    lines = item["properties"].splitlines()
    item["properties"] = "\n".join((key + "=" + value) if line.startswith(key + "=") else line
                                   for line in lines) + "\n"


def change_running(item, key, value):
    lines = item["running_properties"].splitlines()
    item["running_properties"] = "\n".join((key + "=" + value) if line.startswith(key + "=") else line
                                           for line in lines) + "\n"


def parse_fixture(item):
    running = h.parse_running_properties(item["running_properties"].encode(), item["uid"], item["unit"])
    return h.parse_properties(item["properties"].encode(), item["uid"], item["unit"], running)


def rehash(output, key):
    manifest_path = output / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    raw = (output / key).read_bytes()
    manifest["artifacts"][key] = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    manifest_path.chmod(0o600)


class AccountingTests(unittest.TestCase):
    def test_reported_variants_and_integer_units(self):
        expected = (("ubuntu", 1576000, 479232, 5004409),
                    ("rocky", 1326000, 823296, 5000474))
        for name, cpu, memory, lifetime in expected:
            with self.subTest(name=name):
                f = fixture(name)
                values = parse_fixture(f)
                self.assertEqual((values["CPUUsageNSec"], values["MemoryPeak"],
                                  values["MainLifetimeUSec"]), (cpu, memory, lifetime))
                self.assertEqual(values["ControlGroup"], "")

    def test_zero_and_unavailable(self):
        f = fixture()
        change_property(f, "CPUUsageNSec", "0")
        change_property(f, "MemoryPeak", "[not set]")
        change_property(f, "ExecMainExitTimestampMonotonic", "")
        values = parse_fixture(f)
        self.assertEqual(values["CPUUsageNSec"], 0)
        self.assertIsNone(values["MemoryPeak"])
        self.assertIsNone(values["MainLifetimeUSec"])
        change_property(f, "CPUUsageNSec", str(h.MAX_U64))
        self.assertIsNone(parse_fixture(f)["CPUUsageNSec"])
        change_property(f, "ExecMainStartTimestampMonotonic", "0")
        self.assertIsNone(parse_fixture(f)["MainLifetimeUSec"])

    def test_rejects_malformed_properties(self):
        base = fixture()
        variants = []
        missing = copy.deepcopy(base)
        missing["properties"] = "\n".join(line for line in missing["properties"].splitlines()
                                            if not line.startswith("MemoryPeak=")) + "\n"
        variants.append(missing)
        duplicate = copy.deepcopy(base)
        duplicate["properties"] += "CPUUsageNSec=5\n"
        variants.append(duplicate)
        for key, value in (("CPUUsageNSec", "01"), ("MemoryPeak", "-1"),
                           ("MemoryPeak", str(h.MAX_U64 + 1)),
                           ("ExecMainExitTimestampMonotonic", "1"),
                           ("ControlGroup", "/user.slice/wrong.service"),
                           ("ExecMainCode", "0")):
            item = copy.deepcopy(base)
            change_property(item, key, value)
            variants.append(item)
        for item in variants:
            with self.subTest(properties=item["properties"][-70:]), self.assertRaises(h.EvidenceError):
                parse_fixture(item)

    def test_output_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            for key, cap in h.CAPS.items():
                for offset in (-1, 0, 1):
                    with self.subTest(key=key, offset=offset):
                        path = Path(tmp) / (key + str(offset))
                        result = h.bounded_write(path, [b"x" * (cap - 2), b"y" * (2 + offset)], cap)
                        self.assertEqual(result, {"bytes": min(cap + offset, cap),
                                                  "truncated": offset == 1})
                        self.assertEqual(path.stat().st_size, min(cap + offset, cap))

    def test_all_unavailable_sentinels(self):
        for field in ("CPUUsageNSec", "MemoryPeak", "ExecMainStartTimestampMonotonic",
                      "ExecMainExitTimestampMonotonic"):
            for sentinel in ("", "n/a", "[not set]", str(h.MAX_U64)):
                item = fixture()
                change_property(item, field, sentinel)
                with self.subTest(field=field, sentinel=sentinel):
                    values = parse_fixture(item)
                    self.assertIsNone(values[field])

    def test_lifecycle_correlation_rejects_mismatch(self):
        for name in ("ubuntu", "rocky"):
            item = fixture(name)
            self.assertEqual(parse_fixture(item)["ControlGroup"], "")
            for key, value in (("InvocationID", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                               ("ActiveState", "inactive"), ("SubState", "running"),
                               ("MainPID", "5"), ("ControlGroup", "/other")):
                bad = copy.deepcopy(item)
                change_property(bad, key, value)
                with self.subTest(name=name, key=key), self.assertRaises(h.EvidenceError):
                    parse_fixture(bad)
            bad = copy.deepcopy(item)
            change_running(bad, "ControlGroup", "/other")
            with self.assertRaises(h.EvidenceError):
                parse_fixture(bad)
            retained = copy.deepcopy(item)
            change_property(retained, "ControlGroup", h.unit_path(item["uid"], item["unit"]))
            self.assertEqual(parse_fixture(retained)["ControlGroup"],
                             h.unit_path(item["uid"], item["unit"]))

    def test_invocation_identifiers_with_every_leading_hex_digit(self):
        for name in ("ubuntu", "rocky"):
            for digit in "0123456789abcdef":
                item = fixture(name)
                token = digit + "0" * 30 + "1"
                change_running(item, "InvocationID", token)
                change_property(item, "InvocationID", token)
                with self.subTest(name=name, digit=digit):
                    self.assertEqual(parse_fixture(item)["Result"], "success")
            item = fixture(name)
            change_running(item, "InvocationID", "0" * 31 + "1")
            change_property(item, "InvocationID", "0" * 31 + "1")
            self.assertEqual(parse_fixture(item)["Result"], "success")
            for token in ("", "0" * 32, "A" + "0" * 31, "1" * 31, "g" + "0" * 31):
                bad = fixture(name)
                change_running(bad, "InvocationID", token)
                change_property(bad, "InvocationID", token)
                with self.subTest(name=name, invalid=token), self.assertRaises(h.EvidenceError):
                    parse_fixture(bad)
            bad = fixture(name)
            change_running(bad, "InvocationID", "0" * 31 + "1")
            with self.assertRaises(h.EvidenceError):
                parse_fixture(bad)

    def test_json_integer_limits(self):
        for number in (0, 1, h.MAX_U64, -h.MAX_U64):
            with self.subTest(number=number):
                self.assertEqual(h.strict_json(('{"n":%d}' % number).encode())["n"], number)
        for token in (str(h.MAX_U64 + 1), str(-h.MAX_U64 - 1), "9" * 5000):
            with self.subTest(length=len(token)), self.assertRaises(h.EvidenceError):
                h.strict_json(('{"n":' + token + '}').encode())

    def test_signal_result_code_and_number_contract(self):
        for result, code, status in (("signal", 2, 1), ("signal", 2, 64),
                                     ("core-dump", 3, 11), ("timeout", 2, 15),
                                     ("timeout", 1, 0), ("watchdog", 3, 6),
                                     ("resources", 1, 7), ("protocol", 1, 0)):
            item = fixture()
            for key, value in (("Result", result), ("ExecMainCode", str(code)),
                               ("ExecMainStatus", str(status)), ("ActiveState", "failed"),
                               ("SubState", "failed")):
                change_property(item, key, value)
            with self.subTest(result=result, code=code, status=status):
                self.assertEqual(parse_fixture(item)["Result"], result)
        for result, code, status in (("signal", 3, 11), ("core-dump", 2, 11),
                                     ("signal", 2, 0), ("signal", 2, 65),
                                     ("core-dump", 3, 255), ("timeout", 2, 0),
                                     ("watchdog", 3, 65), ("success", 2, 15),
                                     ("exit-code", 1, 0)):
            item = fixture()
            for key, value in (("Result", result), ("ExecMainCode", str(code)),
                               ("ExecMainStatus", str(status))):
                change_property(item, key, value)
            if result != "success":
                change_property(item, "ActiveState", "failed")
                change_property(item, "SubState", "failed")
            with self.subTest(result=result, code=code, status=status), self.assertRaises(h.EvidenceError):
                parse_fixture(item)

    def test_control_characters_and_unicode(self):
        item = fixture()
        for character in ("\v", "\t", "\r", "\x00", "\x7f"):
            bad = copy.deepcopy(item)
            bad["properties"] = bad["properties"].replace("Result=", character + "Result=")
            with self.subTest(character=repr(character)), self.assertRaises(h.EvidenceError):
                parse_fixture(bad)
        item["stdout"] = "\ud800"
        with self.assertRaises(h.EvidenceError):
            h.FixtureAdapter(item)


class LifecycleTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "POSIX shell entry point")
    def test_shell_entry_point_is_fixture_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence"
            result = subprocess.run(["/bin/sh", str(ROOT / "tools/ntc03b4/offline.sh"),
                                     "--fixture", str(FIXTURES / "ubuntu.json"),
                                     "--output", str(output)], cwd=ROOT, capture_output=True,
                                    text=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(h.validate_evidence(output)["outcome"], "success")
            self.assertEqual(json.loads(result.stdout)["outcome"], "success")

    @unittest.skipUnless(sys.platform == "linux", "POSIX shell entry point")
    def test_cli_exit_codes_for_simulated_failure_and_bad_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            item = fixture()
            change_property(item, "Result", "exit-code")
            change_property(item, "ActiveState", "failed")
            change_property(item, "SubState", "failed")
            change_property(item, "ExecMainStatus", "7")
            source = base / "fixture.json"
            source.write_text(json.dumps(item), encoding="utf-8")
            launcher = str(ROOT / "tools/ntc03b4/offline.sh")
            result = subprocess.run(["/bin/sh", launcher, "--fixture", str(source),
                                     "--output", str(base / "failure")], cwd=ROOT,
                                    capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["outcome"], "nonzero_exit")
            bad = base / "bad.json"
            bad.symlink_to(source)
            result = subprocess.run(["/bin/sh", launcher, "--fixture", str(bad),
                                     "--output", str(base / "bad-output")], cwd=ROOT,
                                    capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertFalse((base / "bad-output").exists())

    @unittest.skipUnless(sys.platform == "linux", "POSIX shell entry point")
    def test_cli_rejects_excessive_or_malformed_json_before_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            launcher = str(ROOT / "tools/ntc03b4/offline.sh")
            for name, raw in (("excessive", b'{"uid":' + b'9' * 5000 + b'}'),
                              ("malformed", b'{"uid":1,')):
                source = base / (name + ".json")
                output = base / (name + "-evidence")
                source.write_bytes(raw)
                result = subprocess.run(["/bin/sh", launcher, "--fixture", str(source),
                                         "--output", str(output)], cwd=ROOT, capture_output=True,
                                        text=True, timeout=10, check=False)
                with self.subTest(name=name):
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertFalse(output.exists())

    def run_fixture(self, item):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence"
            meta = h.supervise(h.FixtureAdapter(item), output)
            self.assertEqual(h.validate_evidence(output), meta)
            self.assertEqual(set(output.iterdir()), {output / k for k in (*h.ARTIFACTS, "manifest.json")})
            self.assertEqual((output / "stdout").read_text(), item["stdout"][:h.CAPS["stdout"]])
            return meta

    def test_success_and_failure_states(self):
        self.assertEqual(self.run_fixture(fixture())["outcome"], "success")
        separated = fixture()
        separated["diagnostics"] = "mock systemd diagnostic\n"
        separated["stderr"] = "collector diagnostic\n"
        self.assertEqual(self.run_fixture(separated)["outcome"], "success")
        cases = (("Result", "exit-code", "nonzero_exit"),
                 ("Result", "signal", "signal"),
                 ("Result", "timeout", "timeout"))
        for key, value, expected in cases:
            item = fixture()
            change_property(item, key, value)
            change_property(item, "ActiveState", "failed")
            change_property(item, "SubState", "failed")
            if expected == "nonzero_exit":
                change_property(item, "ExecMainStatus", "7")
            if expected == "signal":
                change_property(item, "ExecMainCode", "2")
                change_property(item, "ExecMainStatus", "15")
            with self.subTest(expected=expected):
                self.assertEqual(self.run_fixture(item)["outcome"], expected)

    def test_leading_zero_identity_and_core_dump_evidence(self):
        for name in ("ubuntu", "rocky"):
            item = fixture(name)
            token = "0" * 31 + "1"
            change_running(item, "InvocationID", token)
            change_property(item, "InvocationID", token)
            with self.subTest(name=name):
                meta = self.run_fixture(item)
                self.assertEqual((meta["outcome"], meta["invocation_id"]), ("success", token))
        item = fixture()
        for key, value in (("Result", "core-dump"), ("ExecMainCode", "3"),
                           ("ExecMainStatus", "11"), ("ActiveState", "failed"),
                           ("SubState", "failed")):
            change_property(item, key, value)
        self.assertEqual(self.run_fixture(item)["outcome"], "signal")

    def test_lost_unit_cleanup_interrupt_and_missing_values(self):
        for field, expected in (("lost_unit", "lost_unit"), ("cleanup_ok", "cleanup_failure"),
                                ("interrupted", "interrupted")):
            item = fixture()
            item[field] = field != "cleanup_ok"
            if field in ("lost_unit", "interrupted"):
                item["properties"] = ""
            with self.subTest(field=field):
                self.assertEqual(self.run_fixture(item)["outcome"], expected)
        item = fixture()
        change_property(item, "MemoryPeak", "")
        meta = self.run_fixture(item)
        self.assertEqual(meta["outcome"], "success")
        self.assertIsNone(meta["metrics"]["MemoryPeak"])
        item = fixture()
        item["properties"] = ""
        self.assertEqual(self.run_fixture(item)["outcome"], "unavailable")

    def test_oversized_output_and_invalid_path(self):
        item = fixture()
        item["stdout"] = "x" * (h.CAPS["stdout"] + 1)
        self.assertEqual(self.run_fixture(item)["outcome"], "output_overflow")
        item = fixture()
        change_property(item, "ControlGroup", "/wrong")
        self.assertEqual(self.run_fixture(item)["outcome"], "unavailable")

    def test_invalid_manifest_and_summary(self):
        item = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence"
            h.supervise(h.FixtureAdapter(item), output)
            (output / "stdout").write_bytes(b"tamper")
            with self.assertRaises(h.EvidenceError):
                h.validate_evidence(output)
        success = {"outcome": "success", "metrics": {"CPUUsageNSec": 0,
                   "MemoryPeak": None, "MainLifetimeUSec": 10}}
        failure = {"outcome": "timeout", "metrics": {"CPUUsageNSec": 100,
                   "MemoryPeak": 999, "MainLifetimeUSec": 20}}
        summary = h.summarize([success, failure])
        self.assertEqual(summary["outcomes"], {"success": 1, "timeout": 1})
        self.assertEqual(summary["metrics"]["CPUUsageNSec"]["min"], 0)
        self.assertEqual(summary["metrics"]["CPUUsageNSec"]["unavailable_or_failed"], 1)
        self.assertIsNone(summary["metrics"]["MemoryPeak"]["p99"])
        high = {"outcome": "success", "metrics": {"CPUUsageNSec": h.MAX_U64 - 2,
                "MemoryPeak": None, "MainLifetimeUSec": None}}
        higher = {"outcome": "success", "metrics": {"CPUUsageNSec": h.MAX_U64 - 1,
                  "MemoryPeak": None, "MainLifetimeUSec": None}}
        self.assertEqual(h.summarize([high, higher])["metrics"]["CPUUsageNSec"]["median"],
                         str(h.MAX_U64 - 2) + ".5")

    def test_bounded_reader_and_manifest_file_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            small = base / "small"
            small.write_bytes(b"abc")
            self.assertEqual(h.read_bounded_regular(small, 3, private=False), b"abc")
            with mock.patch.object(h.os, "read", return_value=b"abcd"):
                with self.assertRaises(h.EvidenceError):
                    h.read_bounded_regular(small, 3, private=False)
            large = base / "large"
            large.write_bytes(b"x" * 5)
            with mock.patch.object(h.os, "open", side_effect=AssertionError("oversized file opened")):
                with self.assertRaises(h.EvidenceError):
                    h.read_bounded_regular(large, 4, private=False)
            link = base / "link"
            link.symlink_to(small)
            with self.assertRaises(h.EvidenceError):
                h.read_bounded_regular(link, 10, private=False)
            if hasattr(os, "mkfifo"):
                fifo = base / "fifo"
                os.mkfifo(fifo)
                with self.assertRaises(h.EvidenceError):
                    h.read_bounded_regular(fifo, 10, private=False)
            output = base / "evidence"
            h.supervise(h.FixtureAdapter(fixture()), output)
            stdout = output / "stdout"
            stdout.write_bytes(b"x" * (h.CAPS["stdout"] + 1))
            rehash(output, "stdout")
            real_open = h.os.open
            def guard_open(path, flags):
                if Path(path) == stdout:
                    raise AssertionError("oversized artifact opened")
                return real_open(path, flags)
            with mock.patch.object(h.os, "open", side_effect=guard_open):
                with self.assertRaises(h.EvidenceError):
                    h.validate_evidence(output)
            stdout.write_bytes(fixture()["stdout"].encode())
            rehash(output, "stdout")
            manifest = output / "manifest.json"
            original = manifest.read_bytes()
            manifest.unlink()
            public = base / "public"
            public.write_bytes(original)
            public.chmod(0o644)
            manifest.symlink_to(public)
            with self.assertRaises(h.EvidenceError):
                h.validate_evidence(output)
            manifest.unlink()
            manifest.write_bytes(original)
            manifest.chmod(0o644)
            with self.assertRaises(h.EvidenceError):
                h.validate_evidence(output)
            manifest.chmod(0o600)
            if hasattr(os, "mkfifo"):
                manifest.unlink()
                os.mkfifo(manifest)
                with self.assertRaises(h.EvidenceError):
                    h.validate_evidence(output)
                manifest.unlink()
                manifest.write_bytes(original)
                manifest.chmod(0o600)
            manifest.write_bytes(b"x" * 8193)
            with mock.patch.object(h.os, "open", side_effect=AssertionError("oversized manifest opened")):
                with self.assertRaises(h.EvidenceError):
                    h.validate_evidence(output)

    def test_strict_metadata_and_lifecycle_records(self):
        mutations = (("metadata", lambda m: m["metrics"].__setitem__("CPUUsageNSec", 1576000.0)),
                     ("metadata", lambda m: m.__setitem__("exec_main_code", True)),
                     ("metadata", lambda m: m.__setitem__("exec_main_status", False)),
                     ("metadata", lambda m: m["bounds"]["stdout"].update(bytes=1, truncated=True)),
                     ("cleanup", lambda m: m.__setitem__("unit_absent_after_stop", 1)),
                     ("metadata", lambda m: m.__setitem__("lost_unit", True)))
        for key, mutate in mutations:
            with self.subTest(key=key, mutate=repr(mutate)), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "evidence"
                h.supervise(h.FixtureAdapter(fixture()), output)
                path = output / key
                obj = json.loads(path.read_text())
                mutate(obj)
                path.write_text(json.dumps(obj), encoding="utf-8")
                rehash(output, key)
                with self.assertRaises(h.EvidenceError):
                    h.validate_evidence(output)

    def test_contradictory_lifecycle_and_partial_adapter_error(self):
        bad = fixture()
        bad["lost_unit"] = True
        with self.assertRaises(h.EvidenceError):
            h.FixtureAdapter(bad)
        bad = fixture()
        bad["interrupted"] = True
        bad["properties"] = ""
        bad["lost_unit"] = True
        with self.assertRaises(h.EvidenceError):
            h.FixtureAdapter(bad)

        class BrokenAdapter(h.FixtureAdapter):
            stopped = False

            def start(self, unit, emit):
                super().start(unit, emit)
                raise h.EvidenceError("mock adapter failure")

            def stop(self, unit):
                self.stopped = True
                return super().stop(unit)

        adapter = BrokenAdapter(fixture())
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence"
            with self.assertRaises(h.EvidenceError):
                h.supervise(adapter, output)
            self.assertTrue(adapter.stopped)
            self.assertFalse((output / "manifest.json").exists())
            with self.assertRaises((h.EvidenceError, OSError)):
                h.validate_evidence(output)

    def test_missing_and_ambiguous_invocation_identity(self):
        item = fixture()
        change_running(item, "InvocationID", "")
        meta = self.run_fixture(item)
        self.assertEqual(meta["outcome"], "identity_unavailable")
        self.assertIsNone(meta["metrics"]["CPUUsageNSec"])
        item = fixture()
        change_property(item, "InvocationID", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        meta = self.run_fixture(item)
        self.assertEqual(meta["outcome"], "unavailable")
        self.assertIsNone(meta["metrics"]["MemoryPeak"])

    def test_invalid_fixture(self):
        item = fixture()
        item["uid"] = 0
        with self.assertRaises(h.EvidenceError):
            h.FixtureAdapter(item)
        with self.assertRaises(h.EvidenceError):
            h.strict_json(b'{"value":1e309}')
        with self.assertRaises(h.EvidenceError):
            h.supervise(h.FixtureAdapter(fixture()), ROOT / "tools/ntc03b4/do-not-create")
        item = fixture()
        item["command"] = "systemd-run --user"
        with self.assertRaises(h.EvidenceError):
            h.FixtureAdapter(item)


if __name__ == "__main__":
    unittest.main()
