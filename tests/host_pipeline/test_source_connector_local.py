"""WP-1A.1 synthetic local-store tests. SQLite files live on Linux /tmp in WSL."""

import json
import hashlib
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from dataclasses import replace
from unittest.mock import patch

from _support import ROOT


MODULE_DIR = ROOT / "infrastructure/blueguard-pipeline/source-connector"
sys.path.insert(0, str(MODULE_DIR))
import blueguard_local_store as local  # noqa: E402


SEGMENT = local.SyntheticSegment("synthetic-segment-1", b"a\nbb\nccc\n")
INSTANCE = "synthetic-manager-1"
PROFILE = "a" * 64


class LocalStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "state"

    def store(self):
        return local.LocalStore(self.directory)

    def create(self):
        return local.LocalStore.create(self.directory)

    def initialized(self, *, intent=False, active=False, cut_b=0):
        store = self.create()
        store.register_namespace(INSTANCE, PROFILE)
        if intent or active:
            store.begin_activation(INSTANCE, 1, cut_b, SEGMENT)
        if active:
            store.complete_activation(INSTANCE, 1, SEGMENT)
        return store

    def assert_code(self, code, call):
        with self.assertRaises(local.StoreError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def child(self, code, *args):
        env = dict(os.environ, PYTHONPATH=str(MODULE_DIR))
        return subprocess.Popen([sys.executable, "-B", "-c", code,
                                 str(self.directory), *args], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True)

    def t1_store(self, segment=SEGMENT, cut_b=0):
        store = self.create()
        store.register_namespace(INSTANCE, local.SYNTHETIC_PROFILE_DIGEST)
        store.begin_activation(INSTANCE, 1, cut_b, segment)
        store.complete_activation(INSTANCE, 1, segment)
        return store

    def t1_record(self, ordinal=0, segment=SEGMENT, payload=None):
        start, end = segment.complete_ranges[ordinal]
        raw = segment.data[start:end]
        if payload is None:
            payload = {"profile": local.SYNTHETIC_PROFILE,
                       "source_type": local.SOURCE_TYPE, "synthetic": True,
                       "value": ordinal}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return local.SyntheticRecord(
            INSTANCE, 1, segment, start, end, ordinal, raw,
            hashlib.sha256(raw).hexdigest(), canonical,
            hashlib.sha256(canonical).hexdigest(), "f" * 64)

    def test_sqlite_settings_and_private_files(self):
        with self.create() as store:
            conn = store.connection
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "delete")
            self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 3)
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA locking_mode").fetchone()[0], "exclusive")
            self.assertEqual(conn.execute("PRAGMA trusted_schema").fetchone()[0], 0)
            self.assertEqual(conn.execute("PRAGMA recursive_triggers").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA application_id").fetchone()[0], local.APPLICATION_ID)
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], local.SCHEMA_VERSION)
        self.assertEqual(self.directory.stat().st_mode & 0o077, 0)
        self.assertEqual((self.directory / "local.sqlite3").stat().st_mode & 0o077, 0)

    def test_exclusive_owner_and_stable_directory_lock(self):
        code = "import sys,blueguard_local_store as m;\ntry: m.LocalStore(sys.argv[1])\nexcept m.StoreError as e: print(e.code)"
        with self.create():
            # Deleting a conventional lock file cannot bypass the directory-inode lock.
            decoy = self.directory / "owner.lock"
            decoy.touch()
            decoy.unlink()
            child = self.child(code)
            out, err = child.communicate(timeout=10)
            self.assertEqual((child.returncode, out.strip(), err), (0, "owner_busy", ""))
        with self.store():
            pass

    def test_abrupt_harness_child_termination_releases_owner(self):
        code = ("import sys,time,blueguard_local_store as m; "
                "s=m.LocalStore(sys.argv[1]); print('owned',flush=True); time.sleep(60)")
        with self.create():
            pass
        child = self.child(code)
        try:
            self.assertEqual(child.stdout.readline().strip(), "owned")
            child.send_signal(signal.SIGKILL)
            child.communicate(timeout=10)
            self.assertEqual(child.returncode, -signal.SIGKILL)
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=10)
        with self.store():
            pass

    def test_restart_recovers_original_intent_without_new_cut(self):
        with self.initialized(intent=True, cut_b=1) as store:
            self.assertEqual(store.activation_state(INSTANCE),
                             (1, 1, SEGMENT.segment_id, None, None, None, None, None))
        with self.store() as store:
            self.assertEqual(store.activation_state(INSTANCE)[1], 1)
            self.assert_code("activation_already_defined", lambda: store.begin_activation(
                INSTANCE, 2, 0, SEGMENT))
            self.assertEqual(store.complete_activation(INSTANCE, 1, SEGMENT), 2)
        with self.store() as store:
            self.assertEqual(store.activation_state(INSTANCE),
                             (1, 1, SEGMENT.segment_id, 2, 1, 2, 0, "active"))

    def test_t0b_exact_and_mid_record_boundaries(self):
        for b, expected in ((0, 0), (1, 2), (2, 2), (3, 5)):
            with self.subTest(b=b):
                with tempfile.TemporaryDirectory() as temp:
                    with local.LocalStore.create(Path(temp) / "state") as store:
                        store.register_namespace(INSTANCE, PROFILE)
                        store.begin_activation(INSTANCE, 1, b, SEGMENT)
                        self.assertEqual(store.complete_activation(INSTANCE, 1, SEGMENT), expected)
                        self.assertEqual(store.activation_state(INSTANCE)[5], expected)

    def test_uncertain_conflicting_and_incomplete_boundary_refused(self):
        with self.initialized(intent=True, cut_b=1) as store:
            changed = local.SyntheticSegment(SEGMENT.segment_id, b"a\nchanged\n")
            self.assert_code("uncertain_continuity", lambda: store.complete_activation(
                INSTANCE, 1, changed))
            self.assertIsNone(store.activation_state(INSTANCE)[3])
        with self.store() as store:
            self.assertEqual(store.complete_activation(INSTANCE, 1, SEGMENT), 2)
        with tempfile.TemporaryDirectory() as temp:
            uncertain = local.SyntheticSegment("uncertain-segment", b"a\nb\n", "uncertain")
            with local.LocalStore.create(Path(temp) / "state") as store:
                store.register_namespace(INSTANCE, PROFILE)
                store.begin_activation(INSTANCE, 1, 0, uncertain)
                self.assert_code("uncertain_continuity", lambda: store.complete_activation(
                    INSTANCE, 1, uncertain))
        with tempfile.TemporaryDirectory() as temp:
            trailing = local.SyntheticSegment("trailing", b"a\npartial")
            with local.LocalStore.create(Path(temp) / "state") as store:
                store.register_namespace(INSTANCE, PROFILE)
                store.begin_activation(INSTANCE, 1, 1, trailing)
                self.assert_code("no_complete_boundary", lambda: store.complete_activation(
                    INSTANCE, 1, trailing))

    def test_composite_foreign_keys_and_namespace_constraints(self):
        with self.initialized(active=True) as store:
            conn = store.connection
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO synthetic_witness VALUES ('synthetic_fixture_stream','other','s','synthetic',?,1,'[]','proven')", ("b" * 64,))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO record_assignment VALUES (?,?,?,?,?,?,?,?,?)",
                             (local.SOURCE_TYPE, "other", 1, SEGMENT.segment_id, 0, 2, 0,
                              local.new_source_event_id(), "c" * 64))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO namespace VALUES ('wazuh_manager_alert_stream',?,?)",
                             ("other", PROFILE))

    def test_assignment_cross_epoch_uniqueness_overlap_and_immutability(self):
        with self.initialized(active=True) as store:
            conn = store.connection
            event_id = local.new_source_event_id()
            self.assertRegex(event_id, r"^se_[0-9a-f]{32}$")
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("INSERT INTO record_assignment VALUES (?,?,?,?,?,?,?,?,?)",
                             (local.SOURCE_TYPE, INSTANCE, 1, SEGMENT.segment_id, 0, 2, 0,
                              event_id, "d" * 64))
                for start, end, ordinal in ((0, 3, 1), (1, 3, 1)):
                    with self.assertRaises(sqlite3.IntegrityError):
                        conn.execute("INSERT INTO record_assignment VALUES (?,?,?,?,?,?,?,?,?)",
                                     (local.SOURCE_TYPE, INSTANCE, 1, SEGMENT.segment_id,
                                      start, end, ordinal, local.new_source_event_id(), "e" * 64))
                # Direct second-epoch inserts are for a constraint test; the API does not authorize them.
                conn.execute("INSERT INTO activation_intent VALUES (?,?,?,?,?,'synthetic')",
                             (local.SOURCE_TYPE, INSTANCE, 2, 0, SEGMENT.segment_id))
                conn.execute("INSERT INTO activation_completion VALUES (?,?,?,?,?,'active')",
                             (local.SOURCE_TYPE, INSTANCE, 2, 0, SEGMENT.segment_id))
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("INSERT INTO record_assignment VALUES (?,?,?,?,?,?,?,?,?)",
                                 (local.SOURCE_TYPE, INSTANCE, 2, SEGMENT.segment_id, 2, 5, 1,
                                  event_id, "f" * 64))
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("INSERT INTO record_assignment VALUES (?,?,?,?,?,?,?,?,?)",
                                 (local.SOURCE_TYPE, INSTANCE, 2, SEGMENT.segment_id, 1, 3, 1,
                                  local.new_source_event_id(), "f" * 64))
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE record_assignment SET raw_sha256=?", ("e" * 64,))
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("DELETE FROM record_assignment")
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE synthetic_witness SET content_sha256=?", ("e" * 64,))
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("DELETE FROM activation_intent")
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE activation_completion SET cut_c=3")
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE namespace SET profile_digest=?", ("b" * 64,))
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE stream_checkpoint SET coverage_sequence=1")
            finally:
                conn.rollback()
        with self.store():
            pass

    def test_unsupported_and_inconsistent_schema_refused(self):
        with self.create() as store:
            store.connection.execute("PRAGMA user_version=1")
        self.assert_code("unsupported_schema", self.store)
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "state"
            with local.LocalStore.create(directory) as store:
                store.connection.execute("CREATE TABLE unexpected (id INTEGER)")
            self.assert_code("inconsistent_schema", lambda: local.LocalStore(directory))

    def test_corrupt_or_empty_database_is_never_reinitialized(self):
        self.directory.mkdir(mode=0o700)
        database = self.directory / "local.sqlite3"
        database.touch(mode=0o600)
        self.assert_code("unsafe_database", self.store)
        self.assertEqual(database.stat().st_size, 0)
        database.write_bytes(b"not a sqlite database")
        self.assert_code("database_corrupt", self.store)
        self.assertEqual(database.read_bytes(), b"not a sqlite database")

    def test_creation_and_open_are_distinct_and_never_repair_state(self):
        self.assert_code("missing_state_directory", self.store)
        self.assertFalse(self.directory.exists())
        self.directory.mkdir(mode=0o700)
        self.assert_code("state_already_exists", self.create)
        self.assert_code("missing_database", self.store)
        self.assertEqual(list(self.directory.iterdir()), [])
        self.directory.rmdir()
        with self.create():
            pass
        self.assert_code("state_already_exists", self.create)
        database = self.directory / "local.sqlite3"
        database.unlink()
        (self.directory / "local.sqlite3-journal").write_bytes(b"orphan")
        self.assert_code("missing_database", self.store)
        self.assert_code("state_already_exists", self.create)
        self.assertFalse(database.exists())

    def test_missing_previously_initialized_directory_is_not_opened(self):
        with self.create():
            pass
        moved = self.directory.with_name("retained-state")
        self.directory.rename(moved)
        self.assert_code("missing_state_directory", self.store)
        self.assertFalse(self.directory.exists())
        with local.LocalStore(moved):
            pass

    def test_interrupted_initialization_is_not_recreated(self):
        code = '''import os,sys,blueguard_local_store as m
class Crash(m.LocalStore):
    def _before_commit(self, stage):
        if stage == "schema": os._exit(47)
Crash.create(sys.argv[1])
'''
        child = self.child(code)
        out, err = child.communicate(timeout=10)
        self.assertEqual((child.returncode, out, err), (47, "", ""))
        self.assert_code("state_already_exists", self.create)
        self.assert_code("unsafe_database", self.store)

    def test_replace_cannot_change_immutable_rows_even_without_recursive_triggers(self):
        with self.initialized(active=True, cut_b=1):
            pass
        database = self.directory / "local.sqlite3"
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("PRAGMA recursive_triggers=OFF")
            self.assertEqual(conn.execute("PRAGMA recursive_triggers").fetchone()[0], 0)
            conn.execute("INSERT INTO record_assignment VALUES (?,?,?,?,?,?,?,?,?)",
                         (local.SOURCE_TYPE, INSTANCE, 1, SEGMENT.segment_id, 2, 5, 1,
                          local.new_source_event_id(), "d" * 64))
            cases = (
                ("namespace", "SELECT * FROM namespace", 2, "b" * 64),
                ("synthetic_witness", "SELECT * FROM synthetic_witness", 4, "b" * 64),
                ("activation_intent", "SELECT * FROM activation_intent", 3, 0),
                ("activation_completion", "SELECT * FROM activation_completion", 3, 5),
                ("stream_checkpoint", "SELECT * FROM stream_checkpoint", 5, 5),
                ("record_assignment", "SELECT * FROM record_assignment", 8, "e" * 64),
                ("owner_state", "SELECT * FROM owner_state", 1, "replacement-incarnation"),
            )
            for table, query, changed_index, changed_value in cases:
                original = conn.execute(query).fetchone()
                for values in (original, original[:changed_index] + (changed_value,) + original[changed_index + 1:]):
                    with self.subTest(table=table, values=values):
                        placeholders = ",".join("?" for _ in values)
                        with self.assertRaises(sqlite3.IntegrityError):
                            conn.execute(f"INSERT OR REPLACE INTO {table} VALUES ({placeholders})", values)
                self.assertEqual(conn.execute(query).fetchone(), original)
            existing = conn.execute("SELECT * FROM record_assignment").fetchone()
            alternate = existing[:4] + (0, 2, 0, existing[7], existing[8])
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT OR REPLACE INTO record_assignment VALUES (?,?,?,?,?,?,?,?,?)",
                             alternate)
            conn.rollback()
        with self.store():
            pass

    def test_declared_restore_cannot_be_replaced_from_separate_connection(self):
        store = self.initialized(intent=True)
        store.declare_restore()
        with closing(sqlite3.connect(self.directory / "local.sqlite3")) as conn, conn:
            conn.execute("PRAGMA recursive_triggers=OFF")
            owner = conn.execute("SELECT * FROM owner_state").fetchone()
            for values in (owner, (1, owner[1], 0, None)):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("INSERT OR REPLACE INTO owner_state VALUES (?,?,?,?)", values)
        self.assert_code("declared_restore_blocked", self.store)

    def test_recovery_requires_first_eligible_boundary_and_matching_checkpoint(self):
        for completion, checkpoint in ((5, 5), (2, 5)):
            with self.subTest(completion=completion, checkpoint=checkpoint):
                with tempfile.TemporaryDirectory() as temp:
                    directory = Path(temp) / "state"
                    with local.LocalStore.create(directory) as store:
                        store.register_namespace(INSTANCE, PROFILE)
                        store.begin_activation(INSTANCE, 1, 1, SEGMENT)
                        store.complete_activation(INSTANCE, 1, SEGMENT)
                        conn = store.connection
                        for table, column, value in (("activation_completion", "cut_c", completion),
                                                     ("stream_checkpoint", "next_byte", checkpoint)):
                            trigger = f"immutable_{table}_update"
                            statement = next(s for s in local.SCHEMA if s.startswith(f"CREATE TRIGGER {trigger} "))
                            conn.execute(f"DROP TRIGGER {trigger}")
                            conn.execute(f"UPDATE {table} SET {column}=?", (value,))
                            conn.execute(statement)
                    self.assert_code("inconsistent_activation", lambda: local.LocalStore(directory))

    def test_epoch_segment_membership_is_enforced_by_foreign_keys(self):
        with self.initialized(active=True) as store:
            conn = store.connection
            other = local.SyntheticSegment("other-segment", b"x\n")
            conn.execute("INSERT INTO synthetic_witness VALUES (?,?,?,?,?,?,?,?)",
                         (local.SOURCE_TYPE, INSTANCE, other.segment_id, "synthetic",
                          other.digest, len(other.data), json.dumps(other.complete_ranges), "proven"))
            conn.execute("INSERT INTO activation_intent VALUES (?,?,?,?,?,'synthetic')",
                         (local.SOURCE_TYPE, INSTANCE, 2, 0, other.segment_id))
            invalid = (
                ("activation_completion", (local.SOURCE_TYPE, INSTANCE, 2, 0,
                                           SEGMENT.segment_id, "active")),
                ("stream_checkpoint", (local.SOURCE_TYPE, INSTANCE, 1, 1,
                                       other.segment_id, 0, 0)),
                ("record_assignment", (local.SOURCE_TYPE, INSTANCE, 1,
                                       other.segment_id, 0, 2, 0,
                                       local.new_source_event_id(), "d" * 64)),
            )
            for table, values in invalid:
                with self.subTest(table=table):
                    placeholders = ",".join("?" for _ in values)
                    with self.assertRaises(sqlite3.IntegrityError):
                        conn.execute(f"INSERT INTO {table} VALUES ({placeholders})", values)
            self.assertIsNone(conn.execute("PRAGMA foreign_key_check").fetchone())

    def test_owner_refuses_replaced_directory_path(self):
        with self.create() as store:
            moved = self.directory.with_name("moved-state")
            self.directory.rename(moved)
            self.directory.mkdir(mode=0o700)
            self.assert_code("owner_path_changed", lambda: store.register_namespace(
                INSTANCE, PROFILE))

    def test_declared_restore_blocks_current_and_reopened_owner(self):
        store = self.initialized(intent=True)
        store.declare_restore()
        self.assert_code("owner_closed", lambda: store.activation_state(INSTANCE))
        with closing(sqlite3.connect(self.directory / "local.sqlite3")) as connection, connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE owner_state SET recovery_required=0, recovery_reason=NULL")
        self.assert_code("declared_restore_blocked", self.store)

    def test_crash_before_and_after_each_activation_commit(self):
        code = '''import os,sys,blueguard_local_store as m
class Crash(m.LocalStore):
    def _before_commit(self, stage):
        if stage == sys.argv[2] and sys.argv[3] == "before": os._exit(47)
    def _after_commit(self, stage):
        if stage == sys.argv[2] and sys.argv[3] == "after": os._exit(47)
s=Crash(sys.argv[1]); g=m.SyntheticSegment("synthetic-segment-1", b"a\\nbb\\nccc\\n")
if sys.argv[2] == "t0a": s.begin_activation("synthetic-manager-1",1,1,g)
else: s.complete_activation("synthetic-manager-1",1,g)
'''
        for stage in ("t0a", "t0b"):
            for moment in ("before", "after"):
                with self.subTest(stage=stage, moment=moment):
                    with tempfile.TemporaryDirectory() as temp:
                        self.directory = Path(temp) / "state"
                        with self.create() as store:
                            store.register_namespace(INSTANCE, PROFILE)
                            if stage == "t0b":
                                store.begin_activation(INSTANCE, 1, 1, SEGMENT)
                        child = self.child(code, stage, moment)
                        out, err = child.communicate(timeout=10)
                        self.assertEqual((child.returncode, out, err), (47, "", ""))
                        with self.store() as store:
                            state = store.activation_state(INSTANCE)
                            if stage == "t0a":
                                self.assertEqual(state is not None, moment == "after")
                            else:
                                self.assertEqual(state[3] is not None, moment == "after")
                                self.assertEqual(state[5], 2 if moment == "after" else None)


class T1Tests(unittest.TestCase):
    setUp = LocalStoreTests.setUp
    store = LocalStoreTests.store
    create = LocalStoreTests.create
    assert_code = LocalStoreTests.assert_code
    child = LocalStoreTests.child
    t1_store = LocalStoreTests.t1_store
    t1_record = LocalStoreTests.t1_record

    def tamper(self, table, verb, statement):
        trigger = f"immutable_{table}_{verb}"
        with closing(sqlite3.connect(self.directory / "local.sqlite3")) as conn, conn:
            conn.execute(f"DROP TRIGGER {trigger}")
            conn.execute(statement)
            conn.execute(next(s for s in local.SCHEMA if s.startswith(
                f"CREATE TRIGGER {trigger} ")))
    def test_acquire_reopen_and_replay(self):
        record = self.t1_record()
        with self.t1_store() as store:
            event_id = store.acquire(record)
            self.assertRegex(event_id, r"^se_[0-9a-f]{32}$")
            self.assertEqual(store.acquire(record), event_id)
            self.assertEqual(store.connection.execute("SELECT count(*) FROM pending_delivery").fetchone()[0], 1)
            self.assertEqual(store.connection.execute("SELECT coverage_sequence,next_byte FROM acquisition_coverage").fetchone(), (1, 2))
            self.assertEqual(store.activation_state(INSTANCE)[5:7], (2, 1))
        with self.store() as store:
            self.assertEqual(store.acquire(record), event_id)
            self.assertEqual(store.connection.execute("SELECT count(*) FROM record_assignment").fetchone()[0], 1)

    def test_equal_content_distinct_positions_and_conflicts(self):
        segment = local.SyntheticSegment("same", b"x\nx\n")
        with self.t1_store(segment) as store:
            same_payload = {"profile": local.SYNTHETIC_PROFILE,
                            "source_type": local.SOURCE_TYPE, "synthetic": True,
                            "value": "identical"}
            first = self.t1_record(0, segment, same_payload)
            second = self.t1_record(1, segment, same_payload)
            self.assertEqual((first.record_bytes, first.canonical_payload, first.semantic_fingerprint),
                             (second.record_bytes, second.canonical_payload, second.semantic_fingerprint))
            self.assertNotEqual(store.acquire(first), store.acquire(second))
            for changed in (replace(first, record_bytes=b"y\n", raw_sha256=hashlib.sha256(b"y\n").hexdigest()),
                            self.t1_record(0, segment, {"profile": local.SYNTHETIC_PROFILE,
                                    "source_type": local.SOURCE_TYPE, "synthetic": True, "value": "changed"}),
                            replace(first, semantic_fingerprint="e" * 64)):
                with self.assertRaises(local.StoreError):
                    store.acquire(changed)
            self.assertEqual(store.connection.execute("SELECT count(*) FROM pending_delivery").fetchone()[0], 2)

    def test_witness_bounds_and_existing_oversized_state(self):
        at_byte_limit = local.SyntheticSegment(
            "at-byte-limit", b"x\n" + b"x" * (local.MAX_SEGMENT_BYTES - 2))
        self.assertEqual(len(at_byte_limit.data), local.MAX_SEGMENT_BYTES)
        dense = local.SyntheticSegment("dense", b"x\n" * local.MAX_WITNESS_RANGES)
        with self.t1_store(dense):
            pass
        with self.store():
            pass
        self.assert_code("invalid_synthetic_witness", lambda: local.SyntheticSegment(
            "too-large", b"x" * (local.MAX_SEGMENT_BYTES + 1)))
        self.assert_code("invalid_synthetic_witness", lambda: local.SyntheticSegment(
            "too-many-ranges", b"x\n" * (local.MAX_WITNESS_RANGES + 1)))
        with closing(sqlite3.connect(self.directory / "local.sqlite3")) as conn, conn:
            statement = next(s for s in local.SCHEMA if s.startswith(
                "CREATE TRIGGER immutable_synthetic_witness_update "))
            conn.execute("DROP TRIGGER immutable_synthetic_witness_update")
            conn.execute("UPDATE synthetic_witness SET byte_count=?",
                         (local.MAX_SEGMENT_BYTES + 1,))
            conn.execute(statement)
        self.assert_code("inconsistent_activation", self.store)

        with tempfile.TemporaryDirectory() as temp:
            self.directory = Path(temp) / "state"
            with self.t1_store(local.SyntheticSegment("short", b"x\n")):
                pass
            with closing(sqlite3.connect(self.directory / "local.sqlite3")) as conn, conn:
                statement = next(s for s in local.SCHEMA if s.startswith(
                    "CREATE TRIGGER immutable_synthetic_witness_update "))
                conn.execute("DROP TRIGGER immutable_synthetic_witness_update")
                conn.execute("UPDATE synthetic_witness SET complete_ranges_json=?",
                             (" " * (local.MAX_RANGES_JSON_CHARS + 1),))
                conn.execute(statement)
            self.assert_code("inconsistent_activation", self.store)

    def test_dense_witness_is_parsed_once_and_t1_checks_are_bounded(self):
        dense = local.SyntheticSegment("dense", b"x\n" * local.MAX_WITNESS_RANGES)
        with self.t1_store(dense) as store:
            for ordinal in range(12):
                store.acquire(self.t1_record(ordinal, dense))
        with self.store() as store:
            statements = []
            store.connection.set_trace_callback(statements.append)
            with patch.object(local.json, "loads", wraps=local.json.loads) as loads:
                store._validate()
                self.assertEqual(loads.call_count, 13)  # One witness, 12 canonical payloads.
                loads.reset_mock()
                statements.clear()
                store.acquire(self.t1_record(12, dense))
                self.assertEqual(loads.call_count, 1)  # New canonical payload only.
            store.connection.set_trace_callback(None)
            self.assertFalse(any("w.complete_ranges_json" in sql and
                                 "record_assignment" in sql for sql in statements))
            self.assertFalse(any("ORDER BY a.source_type" in sql for sql in statements))
            self.assertEqual(store.connection.execute(
                "SELECT count(*) FROM acquisition_coverage").fetchone()[0], 13)

    def test_embedded_newline_in_archived_raw_record_refused_on_reopen(self):
        segment = local.SyntheticSegment("framing", b"ab\n")
        with self.t1_store(segment) as store:
            store.acquire(self.t1_record(0, segment))
        digest = hashlib.sha256(b"a\n\n").hexdigest()
        self.tamper("record_payload", "update",
                    "UPDATE record_payload SET raw_record=x'610a0a'")
        self.tamper("record_assignment", "update",
                    f"UPDATE record_assignment SET raw_sha256='{digest}'")
        self.assert_code("inconsistent_acquisition", self.store)

    def test_gap_overlap_invalid_and_oversized_refused(self):
        with self.t1_store() as store:
            first, second, third = (self.t1_record(i) for i in range(3))
            for bad in (second, third, replace(first, byte_end=3),
                        replace(first, record_bytes=b"a"),
                        replace(first, raw_sha256="0" * 64),
                        replace(first, canonical_sha256="0" * 64),
                        replace(first, canonical_payload=b'{"synthetic":true}'),
                        replace(first, canonical_payload=b'{"synthetic":true,"synthetic":true}'),
                        replace(first, profile_digest="0" * 64),
                        replace(first, segment=local.SyntheticSegment("synthetic-segment-1", b"a\nbb\npartial")),
                        replace(first, segment=local.SyntheticSegment(SEGMENT.segment_id, SEGMENT.data, "uncertain"))):
                with self.assertRaises(local.StoreError):
                    store.acquire(bad)
            self.assertEqual(store.connection.execute("SELECT count(*) FROM record_assignment").fetchone()[0], 0)
            self.assertEqual(store.acquire(first)[:3], "se_")
            with self.assertRaises(local.StoreError):
                store.acquire(third)
        large = local.SyntheticSegment("large", b"x" * (local.MAX_RECORD_BYTES + 1) + b"\n")
        with tempfile.TemporaryDirectory() as temp:
            self.directory = Path(temp) / "state"
            with self.t1_store(large) as store:
                self.assert_code("invalid_record", lambda: store.acquire(self.t1_record(0, large)))

    def test_namespace_epoch_capacity_and_restore(self):
        with self.t1_store() as store:
            first = self.t1_record()
            for bad in (replace(first, instance_id="other"), replace(first, epoch=2)):
                with self.assertRaises(local.StoreError):
                    store.acquire(bad)
            old_count = local.MAX_PENDING_RECORDS
            old_bytes = local.MAX_LOGICAL_BYTES
            try:
                local.MAX_PENDING_RECORDS = 0
                self.assert_code("capacity_exhausted", lambda: store.acquire(first))
                local.MAX_PENDING_RECORDS = old_count
                local.MAX_LOGICAL_BYTES = len(first.record_bytes) + len(first.canonical_payload) - 1
                self.assert_code("capacity_exhausted", lambda: store.acquire(first))
            finally:
                local.MAX_PENDING_RECORDS = old_count
                local.MAX_LOGICAL_BYTES = old_bytes
            self.assertEqual(store.connection.execute("SELECT count(*) FROM record_assignment").fetchone()[0], 0)
            store.declare_restore()
        self.assert_code("declared_restore_blocked", self.store)

    def test_missing_coverage_and_invalid_checkpoint_refused(self):
        with self.t1_store() as store:
            store.acquire(self.t1_record())
        self.tamper("acquisition_coverage", "delete", "DELETE FROM acquisition_coverage")
        self.assert_code("inconsistent_acquisition", self.store)

    def test_payload_pending_and_sequence_recovery_refusal(self):
        for table, verb, statement in (
            ("record_payload", "delete", "DELETE FROM record_payload"),
            ("pending_delivery", "delete", "DELETE FROM pending_delivery"),
            ("record_payload", "update", "UPDATE record_payload SET canonical_sha256='" + "0" * 64 + "'"),
            ("acquisition_coverage", "update", "UPDATE acquisition_coverage SET next_byte=99"),
            ("acquisition_coverage", "update", "UPDATE acquisition_coverage SET coverage_sequence=2"),
        ):
            with self.subTest(table=table, statement=statement):
                with tempfile.TemporaryDirectory() as temp:
                    self.directory = Path(temp) / "state"
                    with self.t1_store() as store:
                        store.acquire(self.t1_record())
                    self.tamper(table, verb, statement)
                    with self.assertRaises(local.StoreError):
                        self.store()

    def test_orphan_pending_refused(self):
        with self.t1_store():
            pass
        with closing(sqlite3.connect(self.directory / "local.sqlite3")) as conn, conn:
            conn.execute("INSERT INTO pending_delivery VALUES (?,?,?)",
                         (local.SOURCE_TYPE, INSTANCE, local.new_source_event_id()))
        self.assert_code("foreign_key_violation", self.store)

    def test_failure_after_each_required_write_rolls_back(self):
        with self.t1_store():
            pass
        for table in ("record_assignment", "record_payload", "pending_delivery", "acquisition_coverage"):
            with self.subTest(table=table):
                class Fail(local.LocalStore):
                    def _after_t1_write(self, written):
                        if written == table:
                            raise RuntimeError("injected")
                with Fail(self.directory) as store:
                    with self.assertRaises(RuntimeError):
                        store.acquire(self.t1_record())
                    for target in ("record_assignment", "record_payload", "pending_delivery", "acquisition_coverage"):
                        self.assertEqual(store.connection.execute(f"SELECT count(*) FROM {target}").fetchone()[0], 0)
                with self.store() as store:
                    self.assertEqual(store.activation_state(INSTANCE)[5:7], (0, 0))

    def test_transaction_failure_and_process_exit(self):
        record = self.t1_record()
        with self.t1_store() as store:
            class Fail(local.LocalStore):
                def _before_commit(self, stage):
                    if stage == "t1":
                        raise RuntimeError("injected")
            # The protected transaction rolls back every inserted row.
        with Fail(self.directory) as store:
            with self.assertRaises(RuntimeError):
                store.acquire(record)
            for table in ("record_assignment", "record_payload", "pending_delivery", "acquisition_coverage"):
                self.assertEqual(store.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
        code = '''import os,sys,hashlib,json,blueguard_local_store as m
class Crash(m.LocalStore):
 def _before_commit(self,stage):
  if stage=="t1" and sys.argv[2]=="before": os._exit(47)
 def _after_commit(self,stage):
  if stage=="t1" and sys.argv[2]=="after": os._exit(47)
s=Crash(sys.argv[1]); g=m.SyntheticSegment("synthetic-segment-1",b"a\\nbb\\nccc\\n"); p=json.dumps({"profile":m.SYNTHETIC_PROFILE,"source_type":m.SOURCE_TYPE,"synthetic":True,"value":0},sort_keys=True,separators=(",",":")).encode(); r=m.SyntheticRecord("synthetic-manager-1",1,g,0,2,0,b"a\\n",hashlib.sha256(b"a\\n").hexdigest(),p,hashlib.sha256(p).hexdigest(),"f"*64); s.acquire(r)
'''
        for moment in ("before", "after"):
            with self.subTest(moment=moment):
                with tempfile.TemporaryDirectory() as temp:
                    self.directory = Path(temp) / "state"
                    with self.t1_store():
                        pass
                    child = self.child(code, moment)
                    out, err = child.communicate(timeout=10)
                    self.assertEqual((child.returncode, out, err), (47, "", ""))
                    with self.store() as store:
                        count = store.connection.execute("SELECT count(*) FROM record_assignment").fetchone()[0]
                        self.assertEqual(count, int(moment == "after"))
                        persisted = store.connection.execute(
                            "SELECT source_event_id FROM record_assignment").fetchone()
                        event_id = store.acquire(record)
                        self.assertRegex(event_id, r"^se_[0-9a-f]{32}$")
                        if moment == "after":
                            self.assertEqual(event_id, persisted[0])


if __name__ == "__main__":
    unittest.main()
