"""Deterministic offline NTC-02 contract regressions."""

import copy
import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "applications/blueguard-api/app/ntc02.py"
spec = importlib.util.spec_from_file_location("ntc02", MODULE)
ntc02 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ntc02)
BOOT = "12345678-1234-1234-1234-123456789abc"
FIXTURE = json.loads((Path(__file__).parent / "fixtures/ntc02_cases.json").read_text(encoding="utf-8"))


def sample(value="100", started="2026-12-07T10:00:00Z", finished=None):
    counters = {field: {"state": "ok", "value": value} for field in ntc02.COUNTERS}
    return {"schema_version": "ntc-01/v1", "status": "ok", "endpoint_id": "lab-ep-1",
            "boot_id": BOOT, "started_at": started, "finished_at": finished or started,
            "interfaces": [{"interface": "eth0", "identity": {"state": "stable", "reason": None,
                            "ifindex": "2", "iflink": "2"}, "operstate": "up",
                            "operstate_state": "ok", "counters": counters}]}


class Ntc02Tests(unittest.TestCase):
    def setUp(self):
        base = FIXTURE["baseline"]
        self.old = sample(base["first_counter"], base["first_at"])
        self.new = sample(base["second_counter"], base["second_at"])

    def result(self, field="rx_packets"):
        return ntc02.evaluate(self.old, self.new)["interfaces"][0]["counters"][field]

    @staticmethod
    def add_interface(observation, name, ifindex, iflink="2"):
        record = copy.deepcopy(observation["interfaces"][0])
        record["interface"] = name
        record["identity"]["ifindex"] = ifindex
        record["identity"]["iflink"] = iflink
        observation["interfaces"].append(record)

    def test_increase_zero_and_exact_uint64(self):
        self.assertEqual(self.result()["delta"], FIXTURE["expected"]["increase"])
        self.assertEqual(ntc02.evaluate(self.old, self.new)["status"], "complete")
        self.assertEqual(ntc02.evaluate(self.old, self.new)["pair_eligibility"], "eligible")
        self.assertEqual(self.result()["rate_reason"], "unreliable_time_basis")
        self.new["interfaces"][0]["counters"]["tx_bytes"]["value"] = "100"
        self.assertEqual(self.result("tx_bytes")["delta"], FIXTURE["expected"]["zero"])
        self.old["interfaces"][0]["counters"]["rx_bytes"]["value"] = "9007199254740993"
        self.new["interfaces"][0]["counters"]["rx_bytes"]["value"] = str(ntc02.UINT64_MAX)
        self.assertEqual(self.result("rx_bytes")["delta"], "18437736874454810622")
        self.assertEqual(ntc02.evaluate(self.old, self.new)["interfaces"][0]["continuity"], "unknown")

    def test_counter_states_are_independent(self):
        for field, state in (("rx_packets", "missing"), ("tx_packets", "failed"),
                             ("rx_errors", "invalid")):
            self.new["interfaces"][0]["counters"][field] = {"state": state, "value": None}
        self.new["status"] = "partial"
        result = ntc02.evaluate(self.old, self.new)["interfaces"][0]["counters"]
        for field, state in (("rx_packets", "missing"), ("tx_packets", "failed"),
                             ("rx_errors", "invalid")):
            self.assertEqual((result[field]["state"], result[field]["reason"], result[field]["delta"]),
                             ("unavailable", "counter_" + state, None))
        self.assertEqual(result["tx_bytes"]["delta"], "20")

    def test_malformed_and_range_values(self):
        for value in ("-1", "01", "1.0", str(ntc02.UINT64_MAX + 1), 100, "x" * 10000):
            with self.subTest(value=str(value)[:20]):
                self.new["interfaces"][0]["counters"]["rx_packets"]["value"] = value
                self.new["status"] = "partial"
                self.assertEqual(self.result()["reason"], "counter_invalid")
        self.new["status"] = "ok"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "invalid_sample")
        self.new["status"] = "partial"
        self.new["interfaces"][0]["counters"]["rx_packets"] = {"state": ["ok"], "value": "100"}
        self.assertEqual(self.result()["reason"], "counter_invalid")

    def test_decrease_is_not_wrap_or_reset(self):
        self.new["interfaces"][0]["counters"]["rx_packets"]["value"] = "0"
        self.assertEqual(self.result()["reason"], "counter_decreased")
        self.assertIsNone(self.result()["delta"])

    def test_first_reboot_endpoint_and_identity(self):
        self.assertEqual(ntc02.evaluate(None, self.new)["reason"], "first_observation")
        self.new["boot_id"] = "00000000-0000-0000-0000-000000000000"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "boot_changed")
        self.new["boot_id"] = BOOT
        self.new["endpoint_id"] = "another"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "endpoint_changed")
        self.new["endpoint_id"] = "lab-ep-1"
        self.new["interfaces"][0]["identity"]["ifindex"] = "3"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["interfaces"][0]["reason"], "interface_identity_changed")
        self.new["interfaces"][0]["identity"] = {"state": "ambiguous", "reason": "changed", "ifindex": None, "iflink": None}
        self.new["status"] = "partial"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["interfaces"][0]["reason"], "interface_identity_ambiguous")

    def test_duplicate_conflict_temporal_and_clock(self):
        self.assertEqual(ntc02.evaluate(self.old, copy.deepcopy(self.old))["reason"], "duplicate_sample")
        conflict = copy.deepcopy(self.old)
        conflict["interfaces"][0]["counters"]["rx_packets"]["value"] = "101"
        self.assertEqual(ntc02.evaluate(self.old, conflict)["reason"], "conflicting_observation")
        self.new["started_at"] = "2026-12-07T09:59:59Z"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "out_of_order")
        self.old["finished_at"] = "2026-12-07T09:59:59Z"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "clock_discontinuity")

    def test_overlap_equal_end_and_long_gap(self):
        self.old["finished_at"] = "2026-12-07T10:02:00Z"
        self.new["started_at"] = "2026-12-07T10:01:00Z"
        self.new["finished_at"] = "2026-12-07T10:03:00Z"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "overlapping_windows")
        self.new["started_at"] = self.new["finished_at"] = self.old["finished_at"]
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "identical_timestamp")
        self.new["started_at"] = self.new["finished_at"] = "2026-12-07T11:02:01Z"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "interval_too_long")

    def test_bounded_loader_and_deterministic_serialization(self):
        raw = json.dumps(self.old).encode()
        self.assertEqual(ntc02.load_sample(raw), self.old)
        with self.assertRaises(ntc02.InvalidSample):
            ntc02.load_sample(b'{"a":1,"a":2}')
        with self.assertRaises(ntc02.InvalidSample):
            ntc02.load_sample(b" " * (ntc02.MAX_JSON_BYTES + 1))
        with self.assertRaises(ntc02.InvalidSample):
            ntc02.load_sample(b'{"counter":18446744073709551615}')
        result = ntc02.evaluate(self.old, self.new)
        self.assertEqual(ntc02.dumps(result), ntc02.dumps(ntc02.evaluate(self.old, self.new)))
        self.assertIn('"delta":"20"', ntc02.dumps(result))

    def test_long_collection_window_and_invalid_structure(self):
        self.new["finished_at"] = "2026-12-07T11:01:01Z"
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "interval_too_long")
        self.new["interfaces"].append(copy.deepcopy(self.new["interfaces"][0]))
        self.assertEqual(ntc02.evaluate(self.old, self.new)["reason"], "invalid_sample")

    def test_interface_scope_and_partial_previous(self):
        self.new["interfaces"][0]["interface"] = "eth1"
        result = ntc02.evaluate(self.old, self.new)
        self.assertEqual([item["interface"] for item in result["interfaces"]], ["eth0", "eth1"])
        self.assertTrue(all(item["reason"] == "interface_missing" for item in result["interfaces"]))
        self.assertEqual((result["pair_eligibility"], result["status"]), ("eligible", "unknown"))
        self.new["interfaces"][0]["interface"] = "eth0"
        self.old["interfaces"][0]["counters"]["rx_dropped"] = {"state": "missing", "value": None}
        self.old["status"] = "partial"
        self.assertEqual(self.result("rx_dropped")["reason"], "counter_missing")
        self.assertEqual(self.result("tx_dropped")["delta"], "20")

    def test_f01_aggregate_all_unavailable_all_decreased_and_mixed(self):
        for field in ntc02.COUNTERS:
            self.new["interfaces"][0]["counters"][field] = {"state": "missing", "value": None}
        self.new["status"] = "partial"
        result = ntc02.evaluate(self.old, self.new)
        self.assertEqual((result["pair_eligibility"], result["status"]), ("eligible", "unavailable"))
        self.assertEqual(result["delta_counts"],
                         {"qualified_delta": 0, "unknown": 0, "unavailable": 8})
        self.new = sample("0", "2026-12-07T10:01:00Z")
        result = ntc02.evaluate(self.old, self.new)
        self.assertEqual((result["pair_eligibility"], result["status"]), ("eligible", "unknown"))
        self.assertEqual(result["delta_counts"],
                         {"qualified_delta": 0, "unknown": 8, "unavailable": 0})
        self.new["interfaces"][0]["counters"]["rx_packets"] = {"state": "missing", "value": None}
        self.new["status"] = "partial"
        result = ntc02.evaluate(self.old, self.new)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["delta_counts"],
                         {"qualified_delta": 0, "unknown": 7, "unavailable": 1})
        self.new = sample("120", "2026-12-07T10:01:00Z")
        self.new["interfaces"][0]["counters"]["rx_packets"] = {"state": "missing", "value": None}
        self.new["status"] = "partial"
        result = ntc02.evaluate(self.old, self.new)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["delta_counts"],
                         {"qualified_delta": 7, "unknown": 0, "unavailable": 1})
        self.assertEqual(result["interfaces"][0]["counters"]["tx_packets"]["delta"], "20")

    def test_f02_collisions_in_previous_current_and_both(self):
        for sides in (("old",), ("new",), ("old", "new")):
            with self.subTest(sides=sides):
                old, new = copy.deepcopy(self.old), copy.deepcopy(self.new)
                for side in sides:
                    self.add_interface(old if side == "old" else new, "eth1", "2")
                result = ntc02.evaluate(old, new)
                self.assertEqual(result["pair_eligibility"], "eligible")
                self.assertEqual(result["status"], "unknown")
                self.assertEqual(result["delta_counts"]["qualified_delta"], 0)
                affected = {item["interface"]: item for item in result["interfaces"]}
                for name in ("eth0", "eth1"):
                    self.assertEqual(affected[name]["reason"], "interface_identity_ambiguous")
                    self.assertEqual(affected[name]["identity_consistency"], "unknown")
                    self.assertTrue(all(counter["delta"] is None
                                        for counter in affected[name]["counters"].values()))

    def test_f02_collision_preserves_unaffected_interface_and_shared_iflink(self):
        self.add_interface(self.old, "eth1", "2")
        self.add_interface(self.new, "eth1", "2")
        self.add_interface(self.old, "eth2", "3", iflink="2")
        self.add_interface(self.new, "eth2", "3", iflink="2")
        result = ntc02.evaluate(self.old, self.new)
        by_name = {item["interface"]: item for item in result["interfaces"]}
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["delta_counts"],
                         {"qualified_delta": 8, "unknown": 16, "unavailable": 0})
        self.assertEqual(by_name["eth2"]["identity_consistency"], "observed_match")
        self.assertEqual(by_name["eth2"]["counters"]["rx_packets"]["delta"], "20")
        self.assertEqual(by_name["eth2"]["continuity"], "unknown")


if __name__ == "__main__":
    unittest.main()
