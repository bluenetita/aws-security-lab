"""WP-2A synthetic T2 tests on native Linux temporary SQLite storage."""

import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _support import ROOT

CENTRAL_DIR = ROOT / "infrastructure/blueguard-pipeline/central-ingestion"
LOCAL_DIR = ROOT / "infrastructure/blueguard-pipeline/source-connector"
sys.path.insert(0, str(CENTRAL_DIR))
sys.path.insert(0, str(LOCAL_DIR))
import blueguard_central_store as central  # noqa: E402
import blueguard_local_store as local  # noqa: E402

INSTANCE = "synthetic-manager-1"
PRINCIPAL = "fixture-sender"
SEGMENT = local.SyntheticSegment("synthetic-segment-1", b"a\na\ncc\n")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def fields(ordinal=0, *, event_id=None, payload=None, coverage=None, segment=SEGMENT):
    start, end = segment.complete_ranges[ordinal]
    raw = segment.data[start:end]
    if payload is None:
        payload = {"synthetic": True, "source_type": local.SOURCE_TYPE,
                   "profile": local.SYNTHETIC_PROFILE, "value": ordinal}
    payload_bytes = canonical(payload)
    ranges = json.dumps(segment.complete_ranges).encode()
    context = {"activation_b": 0, "activation_c": 0, "segment_sha256": segment.digest,
               "segment_byte_count": len(segment.data), "range_count": len(segment.complete_ranges),
               "ranges_sha256": hashlib.sha256(ranges).hexdigest(),
               "continuity": "proven", "evidence_kind": "synthetic"}
    context["witness_sha256"] = central._digest(b"BG-T2-witness-v1", canonical(context))
    return {"version": 1, "source_type": local.SOURCE_TYPE, "source_instance_id": INSTANCE,
            "source_event_id": event_id or local.new_source_event_id(),
            "profile": local.SYNTHETIC_PROFILE, "profile_digest": local.SYNTHETIC_PROFILE_DIGEST,
            "epoch": 1, "segment_id": segment.segment_id, "byte_start": start,
            "byte_end": end, "record_ordinal": ordinal, "coverage_sequence": coverage or ordinal + 1,
            "checkpoint_version": 1, "next_byte": end,
            "raw_sha256": hashlib.sha256(raw).hexdigest(), "semantic_fingerprint": "f" * 64,
            "canonical_payload_b64": base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode(),
            "canonical_sha256": hashlib.sha256(payload_bytes).hexdigest(), "context": context}


def from_t1(store, event_id):
    """Test-only adapter; reads actual immutable T1 rows and does not acknowledge locally."""
    db = store.connection
    epoch, segment, start, end, ordinal, raw_digest = db.execute(
        "SELECT epoch,segment_id,byte_start,byte_end,record_ordinal,raw_sha256 "
        "FROM record_assignment WHERE source_event_id=?", (event_id,)).fetchone()
    payload, payload_digest, fingerprint, profile_digest = db.execute(
        "SELECT canonical_payload,canonical_sha256,semantic_fingerprint,profile_digest "
        "FROM record_payload WHERE source_event_id=?", (event_id,)).fetchone()
    sequence, version, next_byte = db.execute(
        "SELECT coverage_sequence,checkpoint_version,next_byte FROM acquisition_coverage "
        "WHERE source_event_id=?", (event_id,)).fetchone()
    b, c = db.execute("SELECT i.cut_b,c.cut_c FROM activation_intent AS i "
        "JOIN activation_completion AS c USING(source_type,source_instance_id,epoch) "
        "WHERE i.source_instance_id=? AND i.epoch=?", (INSTANCE, epoch)).fetchone()
    segment_digest, byte_count, ranges, continuity, kind = db.execute(
        "SELECT content_sha256,byte_count,complete_ranges_json,continuity,evidence_kind "
        "FROM synthetic_witness WHERE source_instance_id=? AND segment_id=?",
        (INSTANCE, segment)).fetchone()
    context = {"activation_b": b, "activation_c": c, "segment_sha256": segment_digest,
               "segment_byte_count": byte_count, "range_count": len(json.loads(ranges)),
               "ranges_sha256": hashlib.sha256(ranges.encode()).hexdigest(),
               "continuity": continuity, "evidence_kind": kind}
    context["witness_sha256"] = central._digest(b"BG-T2-witness-v1", canonical(context))
    return central.encode_envelope({
        "version": 1, "source_type": local.SOURCE_TYPE, "source_instance_id": INSTANCE,
        "source_event_id": event_id, "profile": local.SYNTHETIC_PROFILE,
        "profile_digest": profile_digest, "epoch": epoch, "segment_id": segment,
        "byte_start": start, "byte_end": end, "record_ordinal": ordinal,
        "coverage_sequence": sequence, "checkpoint_version": version, "next_byte": next_byte,
        "raw_sha256": raw_digest, "semantic_fingerprint": fingerprint,
        "canonical_payload_b64": base64.urlsafe_b64encode(payload).rstrip(b"=").decode(),
        "canonical_sha256": payload_digest, "context": context})


class CentralTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "central"

    def create(self, **limits):
        return central.CentralStore.create(self.directory, **limits)

    def reopen(self, **limits):
        return central.CentralStore(self.directory, **limits)

    def ready(self, **limits):
        store = self.create(**limits)
        return store, store.bind_principal(PRINCIPAL, INSTANCE)

    def assert_code(self, code, call):
        with self.assertRaises(central.StoreError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def child(self, code, *args):
        env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(CENTRAL_DIR), str(LOCAL_DIR))))
        return subprocess.Popen([sys.executable, "-B", "-c", code, str(self.directory), *args],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def tamper(self, table, verb, statement):
        trigger = f"immutable_{table}_{verb.lower()}"
        ddl = next(sql for sql in central.SCHEMA if sql.startswith(f"CREATE TRIGGER {trigger} "))
        db = sqlite3.connect(self.directory / "central.sqlite3")
        try:
            db.execute(f"DROP TRIGGER {trigger}")
            db.execute(statement)
            db.execute(ddl)
            db.commit()
        finally:
            db.close()

    def test_creation_owner_settings_and_missing_state(self):
        self.assert_code("missing_state_directory", self.reopen)
        with self.create() as store:
            self.assert_code("state_already_exists", self.create)
            db = store.connection
            for pragma, expected in (("journal_mode", "delete"), ("synchronous", 3),
                                     ("foreign_keys", 1), ("recursive_triggers", 1),
                                     ("locking_mode", "exclusive")):
                self.assertEqual(db.execute("PRAGMA " + pragma).fetchone()[0], expected)
            child = self.child("import sys,blueguard_central_store as m\n"
                "try: m.CentralStore(sys.argv[1])\n"
                "except m.StoreError as e: print(e.code)")
            out, err = child.communicate(timeout=10)
            self.assertEqual((child.returncode, out.strip(), err), (0, "owner_busy", ""))
        self.assertEqual(self.directory.stat().st_mode & 0o077, 0)
        self.assertEqual((self.directory / "central.sqlite3").stat().st_mode & 0o077, 0)
        with self.reopen():
            pass
        (self.directory / "central.sqlite3").unlink()
        self.assert_code("missing_database", self.reopen)

    def test_ingest_replay_and_reopen(self):
        store, ctx = self.ready()
        data = central.encode_envelope(fields())
        with store:
            first = store.receive(ctx, data)
            self.assertEqual(first.status, "committed")
            self.assertEqual(store.receive(ctx, data), central.ReceiptResponse(
                "replayed", first.receipt_bytes, first.receipt_digest))
            self.assertEqual(store.connection.execute("SELECT count(*) FROM committed_envelope").fetchone()[0], 1)
            self.assertEqual(store.connection.execute("SELECT payload_bytes FROM canonical_payload").fetchone()[0],
                             central.inspect_envelope(data)[1])
        with self.reopen() as reopened:
            self.assertEqual(reopened.receive(ctx, data).receipt_bytes, first.receipt_bytes)

    def test_invalid_codec_and_digests(self):
        store, ctx = self.ready()
        with store:
            base = fields()
            for data in (b'{"version":1,"version":1}', b"\xff", b" " * (central.MAX_ENVELOPE + 1),
                         b'{"unknown":1}', canonical({**base, "version": 2})):
                self.assert_code("invalid_envelope", lambda data=data: store.receive(ctx, data))
            unsupported = json.loads(central.encode_envelope(base))
            unsupported["version"] = 2
            unsigned = {key: value for key, value in unsupported.items() if key != "envelope_digest"}
            unsupported["envelope_digest"] = central._digest(b"BG-T2-envelope-v1", canonical(unsigned))
            self.assert_code("invalid_envelope", lambda: store.receive(ctx, canonical(unsupported)))
            for key, code in (("canonical_sha256", "payload_digest_mismatch"),
                              ("context_digest", "context_digest_mismatch"),
                              ("envelope_digest", "envelope_digest_mismatch")):
                value = json.loads(central.encode_envelope(base))
                value[key] = "0" * 64
                self.assert_code(code, lambda: store.receive(ctx, canonical(value)))
            self.assertEqual(store.connection.execute("SELECT count(*) FROM committed_envelope").fetchone()[0], 0)

    def test_strict_envelope_shapes_and_bounds(self):
        store, ctx = self.ready()
        with store:
            valid = json.loads(central.encode_envelope(fields()))
            for mutation in (
                {**valid, "unknown": 1},
                {**valid, "epoch": True},
                {**valid, "canonical_payload_b64": "AA=="},
                {**valid, "context": {**valid["context"], "extra": 1}},
                {**valid, "context": {**valid["context"], "witness_sha256": "0" * 64}},
            ):
                with self.assertRaises(central.StoreError):
                    store.receive(ctx, canonical(mutation))
            oversized = dict(valid)
            oversized["canonical_payload_b64"] = "A" * 87385
            with self.assertRaises(central.StoreError):
                store.receive(ctx, canonical(oversized))
            self.assertEqual(store.connection.execute("SELECT count(*) FROM committed_envelope").fetchone()[0], 0)

    def test_authorization_and_revocation(self):
        store, ctx = self.ready()
        data = central.encode_envelope(fields())
        with store:
            self.assert_code("unauthorized", lambda: store.receive(central.PrincipalContext("unknown", 1), data))
            self.assert_code("stale_authorization", lambda: store.receive(
                central.PrincipalContext(PRINCIPAL, 2), data))
            wrong = central.encode_envelope({**fields(), "source_instance_id": "other"})
            self.assert_code("unauthorized_namespace", lambda: store.receive(ctx, wrong))
            store.revoke_principal(PRINCIPAL)
            self.assert_code("unauthorized", lambda: store.receive(ctx, data))
            fresh = store.bind_principal(PRINCIPAL, INSTANCE)
            self.assert_code("stale_authorization", lambda: store.receive(ctx, data))
            self.assertEqual(store.receive(fresh, data).status, "committed")
        with self.reopen() as reopened:
            self.assertEqual(reopened.receive(fresh, data).status, "replayed")

    def test_conflicts_equal_content_and_out_of_order(self):
        store, ctx = self.ready()
        with store:
            second = fields(1, coverage=2)
            first = fields(0, coverage=1, payload={"synthetic": True,
                "source_type": local.SOURCE_TYPE, "profile": local.SYNTHETIC_PROFILE, "value": 1})
            store.receive(ctx, central.encode_envelope(second))
            store.receive(ctx, central.encode_envelope(first))
            self.assertEqual(store.connection.execute(
                "SELECT coverage_sequence,commit_sequence FROM committed_envelope ORDER BY commit_sequence"
            ).fetchall(), [(2, 1), (1, 2)])
            conflict_payload = canonical({"synthetic": True, "source_type": local.SOURCE_TYPE,
                                          "profile": local.SYNTHETIC_PROFILE, "value": 99})
            same_id = {**first, "canonical_sha256": hashlib.sha256(conflict_payload).hexdigest(),
                       "canonical_payload_b64": base64.urlsafe_b64encode(conflict_payload).rstrip(b"=").decode()}
            self.assert_code("identity_conflict", lambda: store.receive(ctx, central.encode_envelope(same_id)))
            changed_provenance = {**first, "raw_sha256": "0" * 64}
            self.assert_code("identity_conflict", lambda: store.receive(
                ctx, central.encode_envelope(changed_provenance)))
            overlap = {**fields(0), "byte_end": 3, "next_byte": 3}
            self.assert_code("position_conflict", lambda: store.receive(ctx, central.encode_envelope(overlap)))
            self.assert_code("invalid_context", lambda: store.receive(
                ctx, central.encode_envelope(fields(2, coverage=1))))
            other_segment = local.SyntheticSegment("other-segment", SEGMENT.data)
            self.assert_code("context_conflict", lambda: store.receive(
                ctx, central.encode_envelope(fields(2, coverage=3, segment=other_segment))))
            self.assertNotEqual(first["source_event_id"], second["source_event_id"])

    def test_capacity_replay_and_restore(self):
        data = central.encode_envelope(fields())
        store, ctx = self.ready(max_records=1)
        with store:
            receipt = store.receive(ctx, data)
            self.assert_code("capacity_exhausted", lambda: store.receive(
                ctx, central.encode_envelope(fields(1))))
            self.assertEqual(store.receive(ctx, data).receipt_bytes, receipt.receipt_bytes)
            store.declare_restore()
            self.assert_code("declared_restore_blocked", lambda: store.receive(ctx, data))
        self.assert_code("declared_restore_blocked", self.reopen)
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "state"
            with central.CentralStore.create(directory, max_logical_bytes=3000) as small:
                auth = small.bind_principal(PRINCIPAL, INSTANCE)
                self.assert_code("capacity_exhausted", lambda: small.receive(auth, data))

    def test_immutability_and_injected_failure(self):
        store, ctx = self.ready()
        data = central.encode_envelope(fields())
        with store:
            store.receive(ctx, data)
            db = store.connection
            for table in ("committed_envelope", "canonical_payload", "immutable_receipt", "segment_evidence"):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(f"DELETE FROM {table}")
            db.execute("PRAGMA recursive_triggers=OFF")
            row = db.execute("SELECT * FROM immutable_receipt").fetchone()
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT OR REPLACE INTO immutable_receipt VALUES(?,?,?,?,?)", row)
            for table, columns in (("segment_evidence", 6), ("committed_envelope", 14),
                                   ("canonical_payload", 4)):
                row = db.execute(f"SELECT * FROM {table}").fetchone()
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(f"INSERT OR REPLACE INTO {table} VALUES(" +
                               ",".join("?" for _ in range(columns)) + ")", row)
            db.execute("PRAGMA recursive_triggers=ON")
        class Fail(central.CentralStore):
            def _after_envelope_write(self):
                raise RuntimeError("injected")
        with Fail(self.directory) as failing:
            self.assertEqual(failing.receive(ctx, data).status, "replayed")
        with tempfile.TemporaryDirectory() as temp:
            self.directory = Path(temp) / "state"
            store, ctx = self.ready()
            store.close()
            with Fail(self.directory) as failing:
                with self.assertRaises(RuntimeError):
                    failing.receive(ctx, data)
                self.assertEqual(failing.connection.execute(
                    "SELECT count(*) FROM committed_envelope").fetchone()[0], 0)

    def test_startup_refuses_missing_and_corrupt_evidence(self):
        for table, verb, statement in (
            ("canonical_payload", "DELETE", "DELETE FROM canonical_payload"),
            ("immutable_receipt", "DELETE", "DELETE FROM immutable_receipt"),
            ("committed_envelope", "UPDATE", "UPDATE committed_envelope SET commit_sequence=9"),
            ("immutable_receipt", "UPDATE", "UPDATE immutable_receipt SET receipt_digest='" + "0" * 64 + "'"),
        ):
            with self.subTest(table=table, verb=verb, statement=statement), tempfile.TemporaryDirectory() as temp:
                self.directory = Path(temp) / "central"
                store, ctx = self.ready()
                with store:
                    store.receive(ctx, central.encode_envelope(fields()))
                self.tamper(table, verb, statement)
                self.assert_code("inconsistent_commit", self.reopen)
        with tempfile.TemporaryDirectory() as temp:
            self.directory = Path(temp) / "central"
            store, ctx = self.ready()
            with store:
                store.receive(ctx, central.encode_envelope(fields()))
            db = sqlite3.connect(self.directory / "central.sqlite3")
            try:
                db.execute("INSERT INTO immutable_receipt VALUES(?,?,?,?,?)",
                    (local.SOURCE_TYPE, INSTANCE, local.new_source_event_id(), b"{}", "0" * 64))
                db.commit()
            finally:
                db.close()
            self.assert_code("foreign_key_violation", self.reopen)

    def test_replay_refuses_missing_payload_or_receipt(self):
        for table in ("canonical_payload", "immutable_receipt"):
            with self.subTest(table=table), tempfile.TemporaryDirectory() as temp:
                self.directory = Path(temp) / "central"
                store, ctx = self.ready()
                data = central.encode_envelope(fields())
                with store:
                    store.receive(ctx, data)
                self.tamper(table, "DELETE", f"DELETE FROM {table}")
                # Startup refuses before replay is exposed to a new owner.
                self.assert_code("inconsistent_commit", self.reopen)

    def test_serialized_revocation_precedes_new_ingestion(self):
        store, ctx = self.ready()
        data = central.encode_envelope(fields())
        with store:
            store.revoke_principal(PRINCIPAL)
            self.assert_code("unauthorized", lambda: store.receive(ctx, data))
            self.assertEqual(store.connection.execute("SELECT count(*) FROM committed_envelope").fetchone()[0], 0)
            child = self.child("import sys,blueguard_central_store as m\n"
                "try: m.CentralStore(sys.argv[1])\n"
                "except m.StoreError as e: print(e.code)")
            out, err = child.communicate(timeout=10)
            self.assertEqual((child.returncode, out.strip(), err), (0, "owner_busy", ""))

    def test_process_termination_before_and_after_commit(self):
        data = central.encode_envelope(fields())
        code = '''import os,sys,blueguard_central_store as m
class Crash(m.CentralStore):
 def _before_commit(self,stage):
  if stage=="t2" and sys.argv[2]=="before": os._exit(47)
 def _after_commit(self,stage):
  if stage=="t2" and sys.argv[2]=="after": os._exit(47)
s=Crash(sys.argv[1]); s.receive(m.PrincipalContext("fixture-sender",1),bytes.fromhex(sys.argv[3]))
'''
        for moment in ("before", "after"):
            with self.subTest(moment=moment), tempfile.TemporaryDirectory() as temp:
                self.directory = Path(temp) / "central"
                store, ctx = self.ready()
                store.close()
                child = self.child(code, moment, data.hex())
                out, err = child.communicate(timeout=10)
                self.assertEqual((child.returncode, out, err), (47, "", ""))
                with self.reopen() as reopened:
                    count = reopened.connection.execute("SELECT count(*) FROM committed_envelope").fetchone()[0]
                    self.assertEqual(count, int(moment == "after"))
                    response = reopened.receive(ctx, data)
                    self.assertEqual(response.status, "replayed" if moment == "after" else "committed")
                    if moment == "after":
                        stored = reopened.connection.execute("SELECT receipt_bytes FROM immutable_receipt").fetchone()[0]
                        self.assertEqual(response.receipt_bytes, stored)

    def test_t1_integration_fixture(self):
        local_dir = Path(self.temp.name) / "local"
        with local.LocalStore.create(local_dir) as source:
            source.register_namespace(INSTANCE, local.SYNTHETIC_PROFILE_DIGEST)
            source.begin_activation(INSTANCE, 1, 0, SEGMENT)
            source.complete_activation(INSTANCE, 1, SEGMENT)
            raw = b"a\n"
            payload = canonical({"synthetic": True, "source_type": local.SOURCE_TYPE,
                                 "profile": local.SYNTHETIC_PROFILE, "value": 0})
            record = local.SyntheticRecord(INSTANCE, 1, SEGMENT, 0, 2, 0, raw,
                hashlib.sha256(raw).hexdigest(), payload, hashlib.sha256(payload).hexdigest(), "f" * 64)
            event_id = source.acquire(record)
            data = from_t1(source, event_id)
            store, ctx = self.ready()
            with store:
                first = store.receive(ctx, data)
                second = store.receive(ctx, data)
                self.assertEqual(first.receipt_bytes, second.receipt_bytes)
                self.assertEqual(store.connection.execute("SELECT count(*) FROM canonical_payload").fetchone()[0], 1)
                self.assertEqual(store.connection.execute("SELECT count(*) FROM immutable_receipt").fetchone()[0], 1)
            self.assertEqual(source.connection.execute("SELECT count(*) FROM pending_delivery").fetchone()[0], 1)

    def test_control_reserve_survives_byte_exhaustion_and_reopen(self):
        # Owner, namespace, binding, first history and one reserved revoke row.
        limit = 5 * central.CONTROL_METADATA_RESERVE
        store, ctx = self.ready(max_logical_bytes=limit)
        data = central.encode_envelope(fields())
        with store:
            self.assert_code("capacity_exhausted", lambda: store.receive(ctx, data))
            store.revoke_principal(PRINCIPAL)
            self.assert_code("unauthorized", lambda: store.receive(ctx, data))
            store.revoke_principal(PRINCIPAL)
            self.assertEqual(store.connection.execute(
                "SELECT count(*) FROM authorization_history").fetchone()[0], 2)
        with self.reopen(max_logical_bytes=limit) as reopened:
            self.assertEqual(reopened.connection.execute(
                "SELECT generation,enabled FROM principal_binding").fetchone(), (2, 0))

    def test_history_reserve_multiple_principals_and_rebind(self):
        with mock.patch.object(central, "MAX_AUTH_HISTORY", 4):
            with self.create() as store:
                first = store.bind_principal("one", INSTANCE)
                store.bind_principal("two", INSTANCE)
                self.assert_code("capacity_exhausted", lambda: store.bind_principal("one", INSTANCE))
                store.revoke_principal("one")
                self.assert_code("unauthorized", lambda: store.receive(first, central.encode_envelope(fields())))
                store.revoke_principal("two")
                store.revoke_principal("two")
                self.assertEqual(store.connection.execute(
                    "SELECT count(*) FROM authorization_history").fetchone()[0], 4)
        with self.reopen():
            pass
        with tempfile.TemporaryDirectory() as temp:
            self.directory = Path(temp) / "central"
            with mock.patch.object(central, "MAX_AUTH_HISTORY", 5):
                with self.create() as store:
                    old = store.bind_principal(PRINCIPAL, INSTANCE)
                    data = central.encode_envelope(fields())
                    receipt = store.receive(old, data)
                    fresh = store.bind_principal(PRINCIPAL, INSTANCE)
                    self.assert_code("stale_authorization", lambda: store.receive(old, data))
                    self.assertEqual(store.receive(fresh, data).receipt_bytes, receipt.receipt_bytes)
                    store.revoke_principal(PRINCIPAL)
                    self.assert_code("unauthorized", lambda: store.receive(fresh, data))

    def test_source_coordinates_and_segment_identity(self):
        store, ctx = self.ready()
        with store:
            for candidate in ({**fields(1), "coverage_sequence": 1},
                              {**fields(0), "coverage_sequence": 2},
                              {**fields(0), "coverage_sequence": 10001}):
                self.assert_code("invalid_context", lambda candidate=candidate:
                                 store.receive(ctx, central.encode_envelope(candidate)))
            second = fields(1, payload={"synthetic": True, "source_type": local.SOURCE_TYPE,
                "profile": local.SYNTHETIC_PROFILE, "value": "same"})
            first = fields(0, payload={"synthetic": True, "source_type": local.SOURCE_TYPE,
                "profile": local.SYNTHETIC_PROFILE, "value": "same"})
            store.receive(ctx, central.encode_envelope(second))
            store.receive(ctx, central.encode_envelope(first))
            self.assertEqual(first["raw_sha256"], second["raw_sha256"])
            self.assertEqual(first["canonical_sha256"], second["canonical_sha256"])
            self.assertEqual(first["semantic_fingerprint"], second["semantic_fingerprint"])
            alternate = local.SyntheticSegment(SEGMENT.segment_id, b"a\na\ndd\n")
            foreign_epoch = {**fields(2, segment=alternate), "epoch": 2}
            self.assert_code("context_conflict", lambda: store.receive(
                ctx, central.encode_envelope(foreign_epoch)))
            self.assertEqual(store.connection.execute(
                "SELECT count(*) FROM committed_envelope").fetchone()[0], 2)

    def test_nonzero_activation_out_of_order_and_adjacency(self):
        store, ctx = self.ready()
        def activated(ordinal, coverage):
            value = fields(ordinal, coverage=coverage)
            context = dict(value["context"], activation_b=1, activation_c=2)
            context.pop("witness_sha256")
            context["witness_sha256"] = central._digest(b"BG-T2-witness-v1", canonical(context))
            return {**value, "context": context}
        with store:
            store.receive(ctx, central.encode_envelope(activated(2, 2)))
            store.receive(ctx, central.encode_envelope(activated(1, 1)))
            bad = activated(0, 1)
            self.assert_code("invalid_context", lambda: store.receive(ctx, central.encode_envelope(bad)))

    def test_coordinate_space_for_omitted_ordinals(self):
        cases = (("after", 2, b"a\nb\nc\n", 2, 4),
                 ("before", 2, b"a\nb\nc\n", 2, 4),
                 ("multiple", 3, b"a\nb\nc\nd\n", 3, 5))
        for label, ordinal, data, start, end in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temp:
                self.directory = Path(temp) / "central"
                segment = local.SyntheticSegment("coordinate-segment", data)
                first = fields(0, segment=segment)
                later = {**fields(ordinal, segment=segment), "byte_start": start,
                         "byte_end": end, "next_byte": end}
                with self.create() as store:
                    ctx = store.bind_principal(PRINCIPAL, INSTANCE)
                    ordered = (later, first) if label == "before" else (first, later)
                    store.receive(ctx, central.encode_envelope(ordered[0]))
                    self.assert_code("position_conflict", lambda:
                        store.receive(ctx, central.encode_envelope(ordered[1])))
                    self.assertEqual(store.connection.execute(
                        "SELECT count(*) FROM committed_envelope").fetchone()[0], 1)

    def test_valid_nonadjacent_and_adjacent_coordinates(self):
        for ordinals in ((2, 0), (0, 2), (1, 0), (0, 1)):
            with self.subTest(ordinals=ordinals), tempfile.TemporaryDirectory() as temp:
                self.directory = Path(temp) / "central"
                with self.create() as store:
                    ctx = store.bind_principal(PRINCIPAL, INSTANCE)
                    for ordinal in ordinals:
                        store.receive(ctx, central.encode_envelope(fields(ordinal)))
                with self.reopen() as reopened:
                    self.assertEqual(reopened.connection.execute(
                        "SELECT count(*) FROM committed_envelope").fetchone()[0], 2)

    def test_startup_rejects_insufficient_coordinate_space(self):
        segment = local.SyntheticSegment("coordinate-segment", b"a\nb\nc\n")
        first = fields(0, segment=segment)
        later = {**fields(2, segment=segment), "byte_start": 2,
                 "byte_end": 4, "next_byte": 4}
        with self.create() as store:
            ctx = store.bind_principal(PRINCIPAL, INSTANCE)
            store.receive(ctx, central.encode_envelope(first))
            # Inject a validly encoded but inconsistent committed pair to exercise audit.
            with mock.patch.object(central.CentralStore, "_check_coordinates"):
                store.receive(ctx, central.encode_envelope(later))
        self.assert_code("inconsistent_position", self.reopen)

    def test_sqlite_open_begin_commit_and_rollback_failures(self):
        def failure(code):
            error = sqlite3.OperationalError("injected storage failure")
            error.sqlite_errorcode = code
            return error

        with mock.patch.object(central.sqlite3, "connect",
                               side_effect=failure(sqlite3.SQLITE_CANTOPEN)):
            self.assert_code("storage_io_failure", self.create)
        self.directory = Path(self.temp.name) / "central-working"

        class FaultConnection:
            def __init__(self, real, *, begin=None, commit=None, rollback=None):
                self.real, self.begin, self.commit_error, self.rollback_error = (
                    real, begin, commit, rollback)

            def __getattr__(self, name):
                return getattr(self.real, name)

            def execute(self, sql, *args):
                if sql == "BEGIN IMMEDIATE" and self.begin:
                    raise self.begin
                return self.real.execute(sql, *args)

            def commit(self):
                if self.commit_error:
                    raise self.commit_error
                return self.real.commit()

            def rollback(self):
                self.real.rollback()
                if self.rollback_error:
                    raise self.rollback_error

        with self.create() as store:
            real = store.connection
            try:
                store.connection = FaultConnection(real, begin=failure(sqlite3.SQLITE_IOERR))
                self.assert_code("storage_io_failure", lambda:
                    store.bind_principal(PRINCIPAL, INSTANCE))
                self.assertFalse(real.in_transaction)
                store.connection = FaultConnection(real, commit=failure(sqlite3.SQLITE_FULL),
                    rollback=failure(sqlite3.SQLITE_IOERR))
                self.assert_code("storage_io_failure", lambda:
                    store.bind_principal(PRINCIPAL, INSTANCE))
                self.assertFalse(real.in_transaction)
                self.assertEqual(real.execute("SELECT count(*) FROM namespace").fetchone()[0], 0)
            finally:
                store.connection = real

        with self.reopen(max_records=1) as store:
            ctx = store.bind_principal(PRINCIPAL, INSTANCE)
            store.receive(ctx, central.encode_envelope(fields(0)))
            real = store.connection
            try:
                store.connection = FaultConnection(real, rollback=failure(sqlite3.SQLITE_IOERR))
                self.assert_code("capacity_exhausted", lambda:
                    store.receive(ctx, central.encode_envelope(fields(1))))
                self.assertFalse(real.in_transaction)
            finally:
                store.connection = real

    def test_receipt_numeric_types_fail_startup_and_direct_inspection(self):
        data = central.encode_envelope(fields())
        store, ctx = self.ready()
        with store:
            response = store.receive(ctx, data)
            envelope = central.inspect_envelope(data)[0]
            receipt = json.loads(response.receipt_bytes)
            for key, wrong in (("epoch", True), ("coverage_sequence", True),
                               ("commit_sequence", 1.0), ("authorization_generation", True)):
                changed = dict(receipt, **{key: wrong})
                raw = canonical(changed)
                self.assert_code("inconsistent_receipt", lambda raw=raw:
                    store._inspect_receipt(raw, central._digest(b"BG-T2-receipt-v1", raw),
                                           envelope, 1, receipt["commit_id"]))
        db = sqlite3.connect(self.directory / "central.sqlite3")
        try:
            ddl = next(sql for sql in central.SCHEMA if sql.startswith(
                "CREATE TRIGGER immutable_immutable_receipt_update "))
            db.execute("DROP TRIGGER immutable_immutable_receipt_update")
            changed = dict(receipt, epoch=True, coverage_sequence=True)
            raw = canonical(changed)
            db.execute("UPDATE immutable_receipt SET receipt_bytes=?,receipt_digest=?",
                       (raw, central._digest(b"BG-T2-receipt-v1", raw)))
            db.execute(ddl)
            db.commit()
        finally:
            db.close()
        self.assert_code("inconsistent_commit", self.reopen)

    def test_startup_preflight_precedes_evidence_decoding(self):
        store, ctx = self.ready()
        with store:
            for ordinal in range(3):
                store.receive(ctx, central.encode_envelope(fields(ordinal)))
        with mock.patch.object(central, "inspect_envelope", side_effect=AssertionError("decoded")), \
             mock.patch.object(central.CentralStore, "_inspect_receipt", side_effect=AssertionError("decoded")):
            self.assert_code("inconsistent_capacity", lambda: self.reopen(max_records=1))
        self.tamper("immutable_receipt", "UPDATE",
                    "UPDATE immutable_receipt SET receipt_bytes=zeroblob(4097)")
        with mock.patch.object(central, "inspect_envelope", side_effect=AssertionError("decoded")):
            self.assert_code("inconsistent_capacity", self.reopen)

    def test_startup_preflight_control_bounds_and_reserve(self):
        store, ctx = self.ready()
        with store:
            store.bind_principal("second", INSTANCE)
            used = store._logical_usage()
            self.assertEqual(store._enabled_count(), 2)
        with mock.patch.object(central, "MAX_PRINCIPALS", 1), \
             mock.patch.object(central, "inspect_envelope", side_effect=AssertionError("decoded")):
            self.assert_code("inconsistent_capacity", self.reopen)
        with mock.patch.object(central, "MAX_AUTH_HISTORY", 3):
            self.assert_code("inconsistent_capacity", self.reopen)
        self.assert_code("inconsistent_capacity", lambda: self.reopen(max_logical_bytes=used))
        db = sqlite3.connect(self.directory / "central.sqlite3")
        try:
            db.execute("UPDATE principal_binding SET principal=? WHERE principal=?",
                       ("x" * 10000, "second"))
            db.commit()
        finally:
            db.close()
        with mock.patch.object(central, "inspect_envelope", side_effect=AssertionError("decoded")):
            self.assert_code("inconsistent_capacity", self.reopen)

    def test_namespace_control_bound_and_storage_error_classification(self):
        with mock.patch.object(central, "MAX_PRINCIPALS", 2):
            with self.create() as store:
                store.bind_principal(PRINCIPAL, INSTANCE)
                second = store.bind_principal(PRINCIPAL, "second-instance")
                self.assert_code("capacity_exhausted", lambda:
                                 store.bind_principal(PRINCIPAL, "third-instance"))
                self.assertEqual(store.connection.execute(
                    "SELECT source_instance_id,generation FROM principal_binding").fetchone(),
                    ("second-instance", second.generation))
        with self.reopen():
            pass
        error = sqlite3.OperationalError("database or disk is full")
        error.sqlite_errorcode = sqlite3.SQLITE_FULL
        self.assertTrue(central._storage_io_error(error))
        self.assertFalse(central._storage_io_error(central.StoreError("capacity_exhausted")))

    def test_preflight_counts_sqlite_text_as_bytes(self):
        store, ctx = self.ready()
        with store:
            store.receive(ctx, central.encode_envelope(fields()))
        db = sqlite3.connect(self.directory / "central.sqlite3")
        try:
            ddl = next(sql for sql in central.SCHEMA if sql.startswith(
                "CREATE TRIGGER immutable_canonical_payload_update "))
            db.execute("DROP TRIGGER immutable_canonical_payload_update")
            # SQLite length(TEXT) counts characters; the UTF-8 bytes exceed MAX_PAYLOAD.
            db.execute("UPDATE canonical_payload SET payload_bytes=?", ("é" * 40000,))
            db.execute(ddl)
            db.commit()
        finally:
            db.close()
        with mock.patch.object(central, "inspect_envelope", side_effect=AssertionError("decoded")):
            self.assert_code("inconsistent_capacity", self.reopen)


if __name__ == "__main__":
    unittest.main()
