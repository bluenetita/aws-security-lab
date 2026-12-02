"""WP-1A.1 synthetic local-store tests. SQLite files live on Linux /tmp in WSL."""

import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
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
            store.connection.execute("PRAGMA user_version=2")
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
        with sqlite3.connect(database) as conn:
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
        with sqlite3.connect(self.directory / "local.sqlite3") as conn:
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
        with sqlite3.connect(self.directory / "local.sqlite3") as connection:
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


if __name__ == "__main__":
    unittest.main()
