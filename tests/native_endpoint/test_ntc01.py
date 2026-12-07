"""Offline synthetic NTC-01 regression; Python is test tooling only."""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
COLLECTOR = ROOT / "blue-team/native-endpoint/ntc-01.sh"
FIXTURE = Path(__file__).parent / "fixtures/normal.json"
COUNTERS = (
    "rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
    "rx_dropped", "tx_dropped", "rx_errors", "tx_errors",
)


class Ntc01Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.sys = self.base / "sys"
        self.proc = self.base / "proc"
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.endpoint = fixture["endpoint_id"]
        self.write(self.proc / "sys/kernel/random/boot_id", fixture["boot_id"])
        for name, fields in fixture["interfaces"].items():
            for key, value in fields.items():
                path = self.sys / "class/net" / name
                if key in COUNTERS:
                    path /= "statistics"
                self.write(path / key, value)

    @staticmethod
    def write(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n", encoding="ascii")

    def run_collector(self, *args, env=None, shell=("sh",)):
        command = [*shell, str(COLLECTOR), "--sys-root", str(self.sys),
                   "--proc-root", str(self.proc), "--endpoint-id", self.endpoint,
                   "--interface", "eth0", *args]
        process = subprocess.Popen(command, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True,
                                   env=env, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            self.fail("collector exceeded five-second fixture deadline")
        self.assertEqual(stderr, "", stderr)
        return process.returncode, json.loads(stdout)

    def test_normal_and_read_only(self):
        before = {p: p.read_bytes() for p in (self.sys, self.proc) for p in p.rglob("*") if p.is_file()}
        code, result = self.run_collector()
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["schema_version"], "ntc-01/v1")
        self.assertEqual(result["interfaces"][0]["identity"],
                         {"state": "stable", "reason": None,
                          "ifindex": "2", "iflink": "2"})
        self.assertEqual(result["interfaces"][0]["operstate"], "up")
        self.assertEqual(result["interfaces"][0]["counters"]["rx_packets"],
                         {"state": "ok", "value": "100"})
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_large_exact_counter_and_bounds(self):
        self.write(self.sys / "class/net/eth0/statistics/rx_bytes", "18446744073709551615")
        code, result = self.run_collector()
        self.assertEqual(code, 0)
        self.assertEqual(result["interfaces"][0]["counters"]["rx_bytes"]["value"],
                         "18446744073709551615")
        self.write(self.sys / "class/net/eth0/statistics/rx_bytes", "18446744073709551616")
        code, result = self.run_collector()
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["interfaces"][0]["counters"]["rx_bytes"]["state"], "invalid")

    def test_missing_and_malformed_counters(self):
        (self.sys / "class/net/eth0/statistics/tx_packets").unlink()
        self.write(self.sys / "class/net/eth0/statistics/rx_errors", "1\n2")
        (self.sys / "class/net/eth0/statistics/tx_errors").write_bytes(b"1\x00\n")
        code, result = self.run_collector()
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "partial")
        counters = result["interfaces"][0]["counters"]
        self.assertEqual(counters["tx_packets"], {"state": "missing", "value": None})
        self.assertEqual(counters["rx_errors"], {"state": "invalid", "value": None})
        self.assertEqual(counters["tx_errors"], {"state": "invalid", "value": None})

    def test_disappearance(self):
        shutil.rmtree(self.sys / "class/net/eth0")
        code, result = self.run_collector()
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["interfaces"][0]["identity"]["state"], "ambiguous")
        self.assertEqual(result["interfaces"][0]["identity"]["reason"], "missing")

    def test_recreation_during_sample(self):
        shim = self.base / "bin"
        shim.mkdir()
        od = shim / "od"
        od.write_text("#!/bin/sh\ncase \"$*\" in *ifindex*)\n"
                      f"if [ -e '{self.base}/seen' ]; then printf '57 10\\n'; exit 0; fi\n"
                      f": > '{self.base}/seen';; esac\n"
                      "exec /usr/bin/od \"$@\"\n", encoding="ascii")
        od.chmod(0o755)
        env = dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}")
        code, result = self.run_collector(env=env)
        self.assertEqual(code, 0)
        self.assertEqual(result["interfaces"][0]["identity"]["state"], "ambiguous")
        self.assertEqual(result["interfaces"][0]["identity"]["reason"], "changed")

    def test_json_escape_and_unsafe_input(self):
        for label in ('test"\\endpoint', "A" * 64,
                      "".join(chr(n) for n in range(32, 96))):
            self.endpoint = label
            code, result = self.run_collector()
            self.assertEqual(code, 0)
            self.assertEqual(result["endpoint_id"], label)
        for label in ("bad\nname", "bad\n"):
            self.endpoint = label
            code, result = self.run_collector()
            self.assertEqual(code, 2)
            self.assertEqual(result["error"], "missing_or_invalid_endpoint_identity")
        code, result = self.run_collector("--interface", "../bad")
        self.assertEqual(code, 2)
        self.assertEqual(result["error"], "invalid_interface")

    def test_review_multiline_regressions(self):
        counter = self.sys / "class/net/eth0/statistics/rx_packets"
        counter.write_bytes(b"100\n\n")
        code, result = self.run_collector()
        self.assertEqual((code, result["status"]), (0, "partial"))
        self.assertEqual(result["interfaces"][0]["counters"]["rx_packets"]["state"], "invalid")
        counter.write_bytes(b"100\n")
        (self.sys / "class/net/eth0/ifindex").write_bytes(b"2\n\n")
        code, result = self.run_collector()
        self.assertEqual((code, result["interfaces"][0]["identity"]["state"]), (0, "ambiguous"))
        self.assertEqual(result["interfaces"][0]["identity"]["reason"], "invalid")
        (self.proc / "sys/kernel/random/boot_id").write_bytes(
            b"12345678-1234-1234-1234-123456789abc\n\n")
        code, result = self.run_collector()
        self.assertEqual((code, result["status"]), (2, "error"))
        self.endpoint = "good"
        code, result = self.run_collector("--interface", "eth0\n")
        self.assertEqual((code, result["error"]), (2, "invalid_interface"))

    def test_read_failures_are_distinct(self):
        shim = self.base / "bin"
        shim.mkdir()
        od = shim / "od"
        od.write_text("#!/bin/sh\ncase \"$*\" in\n"
                      "*rx_packets*) printf '49 50 51 10\\n'; exit 1;;\n"
                      "*tx_packets*) exit 1;;\n"
                      "esac\nexec /usr/bin/od \"$@\"\n", encoding="ascii")
        od.chmod(0o755)
        code, result = self.run_collector(env=dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}"))
        self.assertEqual((code, result["status"]), (0, "partial"))
        counters = result["interfaces"][0]["counters"]
        self.assertEqual(counters["rx_packets"], {"state": "failed", "value": None})
        self.assertEqual(counters["tx_packets"], {"state": "failed", "value": None})
        self.assertEqual(counters["rx_bytes"]["state"], "ok")

    def test_unreadable_attribute_is_failed_when_unprivileged(self):
        if os.geteuid() == 0:
            self.skipTest("permission check needs an unprivileged test process")
        counter = self.sys / "class/net/eth0/statistics/rx_packets"
        counter.chmod(0)
        try:
            code, result = self.run_collector()
        finally:
            counter.chmod(0o600)
        self.assertEqual((code, result["status"]), (0, "partial"))
        self.assertEqual(result["interfaces"][0]["counters"]["rx_packets"]["state"], "failed")

    def test_boot_change_still_fails(self):
        shim = self.base / "bin"
        shim.mkdir()
        od = shim / "od"
        changed = "87654321-1234-1234-1234-123456789abc\n"
        octets = " ".join(str(byte) for byte in changed.encode("ascii"))
        od.write_text("#!/bin/sh\ncase \"$*\" in *boot_id*)\n"
                      f"if [ -e '{self.base}/seen-boot' ]; then printf '{octets}\\n'; exit 0; fi\n"
                      f": > '{self.base}/seen-boot';; esac\n"
                      "exec /usr/bin/od \"$@\"\n", encoding="ascii")
        od.chmod(0o755)
        code, result = self.run_collector(env=dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}"))
        self.assertEqual((code, result["error"]), (2, "boot_changed_during_collection"))

    def test_serializer_utility_failures(self):
        shim = self.base / "bin"
        shim.mkdir()
        od = shim / "od"
        od.write_text("#!/bin/sh\ncase \"$*\" in *'-N 65'*) exec /usr/bin/od \"$@\";; esac\n"
                      f"countfile='{self.base}/od-count'\n"
                      "count=0\n[ ! -e \"$countfile\" ] || count=$(cat \"$countfile\")\n"
                      "count=$((count + 1))\nprintf '%s' \"$count\" > \"$countfile\"\n"
                      "if [ \"$count\" -eq 5 ]; then\n"
                      "  if [ \"$NTC_TEST_OD_MODE\" = fail ]; then exit 1; fi\n"
                      "  printf '*\\n'; exit 0\nfi\n"
                      "exec /usr/bin/od \"$@\"\n", encoding="ascii")
        od.chmod(0o755)
        for mode in ("fail", "malformed"):
            countfile = self.base / "od-count"
            countfile.unlink(missing_ok=True)
            env = dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}",
                       NTC_TEST_OD_MODE=mode)
            code, result = self.run_collector(env=env)
            self.assertEqual((code, result["error"]), (2, "serialization_failed"))

    def test_fifo_rejected_and_sysfs_directory_symlink_allowed(self):
        counter = self.sys / "class/net/eth0/statistics/rx_packets"
        counter.unlink()
        os.mkfifo(counter)
        code, result = self.run_collector()
        self.assertEqual((code, result["status"]), (0, "partial"))
        self.assertEqual(result["interfaces"][0]["counters"]["rx_packets"]["state"], "failed")
        counter.unlink()
        self.write(counter, "100")
        interface = self.sys / "class/net/eth0"
        target = self.base / "real-interface"
        interface.rename(target)
        interface.symlink_to(target, target_is_directory=True)
        code, result = self.run_collector()
        self.assertEqual((code, result["status"]), (0, "ok"))

    def test_missing_identity_and_timestamp(self):
        (self.proc / "sys/kernel/random/boot_id").unlink()
        code, result = self.run_collector()
        self.assertEqual((code, result["error"]), (2, "missing_or_invalid_boot_identity"))
        self.write(self.proc / "sys/kernel/random/boot_id", "12345678-1234-1234-1234-123456789abc")
        shim = self.base / "bin"
        shim.mkdir()
        date = shim / "date"
        date.write_text("#!/bin/sh\nexit 1\n", encoding="ascii")
        date.chmod(0o755)
        code, result = self.run_collector(env=dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}"))
        self.assertEqual((code, result["error"]), (2, "missing_timestamp"))

    def test_bounded_selection_and_output(self):
        for name in ("eth1", "eth2", "eth3"):
            path = self.sys / "class/net" / name
            for key in ("ifindex", "iflink", "operstate", *COUNTERS):
                target = path / ("statistics" if key in COUNTERS else "") / key
                self.write(target, "down" if key == "operstate" else "0")
        args = sum((["--interface", name] for name in ("eth1", "eth2", "eth3")), [])
        code, result = self.run_collector(*args)
        self.assertEqual(code, 0)
        self.assertEqual(len(result["interfaces"]), 4)
        self.assertLess(len(json.dumps(result)), 8192)
        code, result = self.run_collector(*args, "--interface", "eth4")
        self.assertEqual((code, result["error"]), (2, "too_many_interfaces"))
        code, result = self.run_collector(*args, "--endpoint-id", "another",
                                          "--endpoint-id", "third")
        self.assertEqual((code, result["error"]), (2, "too_many_arguments"))

    def test_available_posix_shells(self):
        for shell in (("dash",), ("bash", "--posix")):
            if shutil.which(shell[0]) is None:
                continue
            with self.subTest(shell=shell):
                code, result = self.run_collector(shell=shell)
                self.assertEqual((code, result["status"]), (0, "ok"))

    def test_reversed_wall_clock_is_not_a_duration(self):
        shim = self.base / "bin"
        shim.mkdir()
        date = shim / "date"
        date.write_text("#!/bin/sh\n"
                        f"if [ ! -e '{self.base}/first-date' ]; then\n"
                        f"  : > '{self.base}/first-date'\n"
                        "  printf '2026-12-07T10:00:01Z\\n'\n"
                        "else printf '2026-12-07T10:00:00Z\\n'; fi\n",
                        encoding="ascii")
        date.chmod(0o755)
        code, result = self.run_collector(env=dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}"))
        self.assertEqual((code, result["status"]), (0, "ok"))
        self.assertGreater(result["started_at"], result["finished_at"])

    def test_posix_syntax_and_no_network_primitives(self):
        result = subprocess.run(["sh", "-n", str(COLLECTOR)], capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        source = COLLECTOR.read_text(encoding="utf-8")
        for primitive in ("curl ", "wget ", "nc ", "ssh ", "socket", "/dev/tcp"):
            self.assertNotIn(primitive, source)


if __name__ == "__main__":
    unittest.main()
