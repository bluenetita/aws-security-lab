"""Offline WP-1A.1 SQLite foundation. No Manager reader or T1 delivery exists."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path


APPLICATION_ID = 0x42475343  # BGSC
SCHEMA_VERSION = 1
CHECKPOINT_VERSION = 1
SOURCE_TYPE = "synthetic_fixture_stream"
_INSTANCE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$", re.ASCII)
_SEGMENT = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$", re.ASCII)


class StoreError(Exception):
    """A typed fail-closed local store refusal."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class SyntheticSegment:
    """Test-only bytes and continuity assertion, never source admission proof."""

    segment_id: str
    data: bytes
    continuity: str = "proven"

    def __post_init__(self):
        if (_SEGMENT.fullmatch(self.segment_id) is None or
                type(self.data) is not bytes or
                type(self.continuity) is not str or
                self.continuity not in ("proven", "uncertain")):
            raise StoreError("invalid_synthetic_witness")

    @property
    def complete_ranges(self) -> tuple[tuple[int, int], ...]:
        result = []
        start = 0
        for index, value in enumerate(self.data):
            if value == 10:
                result.append((start, index + 1))
                start = index + 1
        return tuple(result)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


SCHEMA = (
    """CREATE TABLE namespace (
        source_type TEXT NOT NULL CHECK (source_type = 'synthetic_fixture_stream'),
        source_instance_id TEXT NOT NULL,
        profile_digest TEXT NOT NULL CHECK (
            length(profile_digest) = 64 AND
            profile_digest NOT GLOB '*[^0-9a-f]*'),
        PRIMARY KEY (source_type, source_instance_id)
    ) WITHOUT ROWID""",
    """CREATE TABLE synthetic_witness (
        source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL,
        segment_id TEXT NOT NULL,
        evidence_kind TEXT NOT NULL CHECK (evidence_kind = 'synthetic'),
        content_sha256 TEXT NOT NULL CHECK (
            length(content_sha256) = 64 AND
            content_sha256 NOT GLOB '*[^0-9a-f]*'),
        byte_count INTEGER NOT NULL CHECK (byte_count >= 0),
        complete_ranges_json TEXT NOT NULL,
        continuity TEXT NOT NULL CHECK (continuity IN ('proven', 'uncertain')),
        PRIMARY KEY (source_type, source_instance_id, segment_id),
        FOREIGN KEY (source_type, source_instance_id)
            REFERENCES namespace (source_type, source_instance_id)
    ) WITHOUT ROWID""",
    """CREATE TABLE activation_intent (
        source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL,
        epoch INTEGER NOT NULL CHECK (epoch > 0),
        cut_b INTEGER NOT NULL CHECK (cut_b >= 0),
        segment_id TEXT NOT NULL,
        evidence_kind TEXT NOT NULL CHECK (evidence_kind = 'synthetic'),
        PRIMARY KEY (source_type, source_instance_id, epoch),
        UNIQUE (source_type, source_instance_id, epoch, segment_id),
        FOREIGN KEY (source_type, source_instance_id)
            REFERENCES namespace (source_type, source_instance_id),
        FOREIGN KEY (source_type, source_instance_id, segment_id)
            REFERENCES synthetic_witness (source_type, source_instance_id, segment_id)
    ) WITHOUT ROWID""",
    """CREATE TABLE activation_completion (
        source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        cut_c INTEGER NOT NULL CHECK (cut_c >= 0),
        segment_id TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state = 'active'),
        PRIMARY KEY (source_type, source_instance_id, epoch),
        UNIQUE (source_type, source_instance_id, epoch, segment_id),
        FOREIGN KEY (source_type, source_instance_id, epoch, segment_id)
            REFERENCES activation_intent (source_type, source_instance_id, epoch, segment_id),
        FOREIGN KEY (source_type, source_instance_id, segment_id)
            REFERENCES synthetic_witness (source_type, source_instance_id, segment_id)
    ) WITHOUT ROWID""",
    """CREATE TABLE stream_checkpoint (
        source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        checkpoint_version INTEGER NOT NULL CHECK (checkpoint_version = 1),
        segment_id TEXT NOT NULL,
        next_byte INTEGER NOT NULL CHECK (next_byte >= 0),
        coverage_sequence INTEGER NOT NULL CHECK (coverage_sequence >= 0),
        PRIMARY KEY (source_type, source_instance_id, epoch),
        FOREIGN KEY (source_type, source_instance_id, epoch, segment_id)
            REFERENCES activation_completion (source_type, source_instance_id, epoch, segment_id),
        FOREIGN KEY (source_type, source_instance_id, segment_id)
            REFERENCES synthetic_witness (source_type, source_instance_id, segment_id)
    ) WITHOUT ROWID""",
    """CREATE TABLE record_assignment (
        source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        segment_id TEXT NOT NULL,
        byte_start INTEGER NOT NULL CHECK (byte_start >= 0),
        byte_end INTEGER NOT NULL CHECK (byte_end > byte_start),
        record_ordinal INTEGER NOT NULL CHECK (record_ordinal >= 0),
        source_event_id TEXT NOT NULL
            CHECK (length(source_event_id) = 35 AND
                   substr(source_event_id, 1, 3) = 'se_' AND
                   substr(source_event_id, 4) NOT GLOB '*[^0-9a-f]*'),
        raw_sha256 TEXT NOT NULL CHECK (
            length(raw_sha256) = 64 AND
            raw_sha256 NOT GLOB '*[^0-9a-f]*'),
        PRIMARY KEY (source_type, source_instance_id, epoch,
                     segment_id, byte_start, byte_end, record_ordinal),
        UNIQUE (source_type, source_instance_id, source_event_id),
        UNIQUE (source_type, source_instance_id, segment_id, byte_start),
        FOREIGN KEY (source_type, source_instance_id, epoch, segment_id)
            REFERENCES activation_completion (source_type, source_instance_id, epoch, segment_id),
        FOREIGN KEY (source_type, source_instance_id, segment_id)
            REFERENCES synthetic_witness (source_type, source_instance_id, segment_id)
    ) WITHOUT ROWID""",
    """CREATE TABLE owner_state (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        database_incarnation TEXT NOT NULL,
        recovery_required INTEGER NOT NULL CHECK (recovery_required IN (0, 1)),
        recovery_reason TEXT,
        CHECK ((recovery_required = 0 AND recovery_reason IS NULL) OR
               (recovery_required = 1 AND recovery_reason IS NOT NULL))
    )""",
    """CREATE TRIGGER assignment_no_overlap BEFORE INSERT ON record_assignment
       WHEN EXISTS (
           SELECT 1 FROM record_assignment AS old
           WHERE old.source_type = NEW.source_type
             AND old.source_instance_id = NEW.source_instance_id
             AND old.segment_id = NEW.segment_id
             AND old.byte_start < NEW.byte_end AND NEW.byte_start < old.byte_end
       ) BEGIN SELECT RAISE(ABORT, 'overlapping_assignment'); END""",
)

for _table in ("namespace", "synthetic_witness", "activation_intent",
               "activation_completion", "record_assignment", "stream_checkpoint"):
    for _verb in ("UPDATE", "DELETE"):
        SCHEMA += (
            f"CREATE TRIGGER immutable_{_table}_{_verb.lower()} "
            f"BEFORE {_verb} ON {_table} "
            "BEGIN SELECT RAISE(ABORT, 'immutable_evidence'); END",
        )

_identity = {
    "namespace": ("source_type", "source_instance_id"),
    "synthetic_witness": ("source_type", "source_instance_id", "segment_id"),
    "activation_intent": ("source_type", "source_instance_id", "epoch"),
    "activation_completion": ("source_type", "source_instance_id", "epoch"),
    "stream_checkpoint": ("source_type", "source_instance_id", "epoch"),
    "record_assignment": ("source_type", "source_instance_id", "epoch",
                          "segment_id", "byte_start", "byte_end", "record_ordinal"),
}
for _table, _columns in _identity.items():
    _match = " AND ".join(f"old.{column} = NEW.{column}" for column in _columns)
    if _table == "record_assignment":
        _match = (f"({_match}) OR (old.source_type = NEW.source_type AND "
                  "old.source_instance_id = NEW.source_instance_id AND "
                  "old.source_event_id = NEW.source_event_id)")
    SCHEMA += (
        f"CREATE TRIGGER immutable_{_table}_insert BEFORE INSERT ON {_table} "
        f"WHEN EXISTS (SELECT 1 FROM {_table} AS old WHERE {_match}) "
        "BEGIN SELECT RAISE(ABORT, 'immutable_evidence'); END",
    )

SCHEMA += (
    """CREATE TRIGGER owner_state_no_replace BEFORE INSERT ON owner_state
       WHEN EXISTS (SELECT 1 FROM owner_state)
       BEGIN SELECT RAISE(ABORT, 'owner_state_immutable'); END""",
    """CREATE TRIGGER owner_state_no_clear BEFORE UPDATE ON owner_state
       WHEN OLD.recovery_required = 1 OR
            NEW.database_incarnation != OLD.database_incarnation
       BEGIN SELECT RAISE(ABORT, 'recovery_gate_immutable'); END""",
    """CREATE TRIGGER owner_state_no_delete BEFORE DELETE ON owner_state
       BEGIN SELECT RAISE(ABORT, 'owner_state_immutable'); END""",
)


def new_source_event_id() -> str:
    """Generate an opaque candidate; only a future atomic T1 may persist it."""

    return "se_" + secrets.token_hex(16)


class LocalStore:
    """One Linux owner, locked on the stable state-directory inode."""

    def __init__(self, directory: Path, *, _create: bool = False):
        self.directory = Path(directory)
        self._directory_fd = None
        self.connection = None
        try:
            self._open(create=_create)
        except BaseException:
            self.close()
            raise

    @classmethod
    def create(cls, directory: Path):
        """Explicit one-time initialization; any pre-existing path is refused."""

        return cls(directory, _create=True)

    def __enter__(self):
        return self

    def __exit__(self, _type, _value, _traceback):
        self.close()

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self._directory_fd is not None:
            fcntl.flock(self._directory_fd, fcntl.LOCK_UN)
            os.close(self._directory_fd)
            self._directory_fd = None

    def _check_directory(self):
        if self._directory_fd is None:
            raise StoreError("owner_closed")
        held = os.fstat(self._directory_fd)
        try:
            current = os.stat(self.directory, follow_symlinks=False)
        except FileNotFoundError:
            raise StoreError("owner_path_changed") from None
        if ((held.st_dev, held.st_ino) != (current.st_dev, current.st_ino) or
                not stat.S_ISDIR(current.st_mode)):
            raise StoreError("owner_path_changed")

    def _open(self, *, create: bool):
        if create:
            try:
                self.directory.mkdir(mode=0o700)
            except FileExistsError:
                raise StoreError("state_already_exists") from None
        elif not self.directory.exists() and not self.directory.is_symlink():
            raise StoreError("missing_state_directory")
        info = os.stat(self.directory, follow_symlinks=False)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or
                info.st_mode & 0o077):
            raise StoreError("unsafe_state_directory")
        self._directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.flock(self._directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StoreError("owner_busy") from None
        self._check_directory()
        database = self.directory / "local.sqlite3"
        exists = database.exists() or database.is_symlink()
        if create and exists:
            raise StoreError("state_already_exists")
        if not create and not exists:
            raise StoreError("missing_database")
        if exists:
            db_info = os.stat(database, follow_symlinks=False)
            if (not stat.S_ISREG(db_info.st_mode) or db_info.st_size == 0 or
                    db_info.st_uid != os.getuid() or db_info.st_mode & 0o077):
                raise StoreError("unsafe_database")
        if create:
            descriptor = os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            os.close(descriptor)
        try:
            self.connection = sqlite3.connect(
                database.absolute().as_uri() + "?mode=rw", uri=True, timeout=0,
                isolation_level=None)
        except sqlite3.OperationalError:
            raise StoreError("missing_database" if not create else "database_corrupt") from None
        try:
            if exists:
                if (self.connection.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID or
                        self.connection.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION):
                    raise StoreError("unsupported_schema")
                if self.connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise StoreError("database_corrupt")
                if self.connection.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
                    raise StoreError("sqlite_configuration")
            self.connection.execute("PRAGMA busy_timeout=0")
            self.connection.execute("PRAGMA foreign_keys=ON")
            self.connection.execute("PRAGMA recursive_triggers=ON")
            self.connection.execute("PRAGMA trusted_schema=OFF")
            journal = self.connection.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            self.connection.execute("PRAGMA synchronous=EXTRA")
            locking = self.connection.execute("PRAGMA locking_mode=EXCLUSIVE").fetchone()[0]
        except sqlite3.DatabaseError:
            raise StoreError("database_corrupt") from None
        if (journal.lower() != "delete" or locking.lower() != "exclusive" or
                self.connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1 or
                self.connection.execute("PRAGMA synchronous").fetchone()[0] != 3 or
                self.connection.execute("PRAGMA recursive_triggers").fetchone()[0] != 1 or
                self.connection.execute("PRAGMA trusted_schema").fetchone()[0] != 0):
            raise StoreError("sqlite_configuration")
        if create:
            self._create_schema()
            os.fsync(self._directory_fd)
        self._validate()

    def _create_schema(self):
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            for statement in SCHEMA:
                self.connection.execute(statement)
            self.connection.execute("INSERT INTO owner_state VALUES (1, ?, 0, NULL)",
                                    (uuid.uuid4().hex,))
            self.connection.execute(f"PRAGMA application_id={APPLICATION_ID}")
            self.connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            self._commit("schema")
        except BaseException:
            if self.connection.in_transaction:
                self.connection.rollback()
            raise

    def _validate(self):
        self._check_directory()
        conn = self.connection
        if (conn.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID or
                conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION):
            raise StoreError("unsupported_schema")
        try:
            actual = {row[0]: row[1] for row in conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_autoindex_%'")}
            expected = {statement.split()[2]: statement for statement in SCHEMA}
            if actual != expected:
                raise StoreError("inconsistent_schema")
            if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise StoreError("database_corrupt")
            if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise StoreError("foreign_key_violation")
            owner = conn.execute("SELECT database_incarnation, recovery_required FROM owner_state WHERE singleton=1").fetchall()
            if len(owner) != 1 or not owner[0][0]:
                raise StoreError("inconsistent_owner_state")
            if owner[0][1]:
                raise StoreError("declared_restore_blocked")
            if conn.execute("SELECT count(*) FROM namespace").fetchone()[0] > 1:
                raise StoreError("inconsistent_namespace")
            if conn.execute("""SELECT 1 FROM activation_intent
                    GROUP BY source_type, source_instance_id HAVING count(*) > 1
                    LIMIT 1""").fetchone():
                raise StoreError("inconsistent_activation")
            if conn.execute("""SELECT 1 FROM synthetic_witness AS w
                    LEFT JOIN activation_intent AS i
                      ON i.source_type=w.source_type AND
                         i.source_instance_id=w.source_instance_id AND
                         i.segment_id=w.segment_id
                    WHERE i.epoch IS NULL LIMIT 1""").fetchone():
                raise StoreError("inconsistent_activation")
            rows = conn.execute("""SELECT i.source_type, i.source_instance_id, i.epoch,
                   i.cut_b, i.segment_id, w.byte_count, w.complete_ranges_json,
                   w.continuity, c.cut_c, c.segment_id, c.state, p.checkpoint_version,
                   p.segment_id, p.next_byte, p.coverage_sequence
                   FROM activation_intent AS i
                   JOIN synthetic_witness AS w ON w.source_type=i.source_type
                     AND w.source_instance_id=i.source_instance_id AND w.segment_id=i.segment_id
                   LEFT JOIN activation_completion AS c ON c.source_type=i.source_type
                     AND c.source_instance_id=i.source_instance_id AND c.epoch=i.epoch
                   LEFT JOIN stream_checkpoint AS p ON p.source_type=i.source_type
                     AND p.source_instance_id=i.source_instance_id AND p.epoch=i.epoch""").fetchall()
            for row in rows:
                _, _, _, b, segment, length, ranges_json, continuity, c, completed_segment, state, version, checkpoint_segment, next_byte, sequence = row
                try:
                    ranges = json.loads(ranges_json)
                except (TypeError, ValueError):
                    raise StoreError("inconsistent_activation") from None
                if b > length or not isinstance(ranges, list):
                    raise StoreError("inconsistent_activation")
                prior_end = 0
                for pair in ranges:
                    if (not isinstance(pair, list) or len(pair) != 2 or
                            type(pair[0]) is not int or type(pair[1]) is not int or
                            pair[0] != prior_end or pair[1] <= pair[0] or
                            pair[1] > length):
                        raise StoreError("inconsistent_activation")
                    prior_end = pair[1]
                if c is None:
                    if version is not None:
                        raise StoreError("inconsistent_activation")
                elif (continuity != "proven" or completed_segment != segment or
                      state != "active" or
                      checkpoint_segment != segment or version != CHECKPOINT_VERSION or
                      next_byte != c or sequence != 0 or
                      c != next((start for start, _ in ranges if start >= b), None)):
                    raise StoreError("inconsistent_activation")
            if conn.execute("SELECT 1 FROM record_assignment LIMIT 1").fetchone():
                raise StoreError("t1_not_implemented")
            if conn.execute("SELECT 1 FROM activation_completion AS c LEFT JOIN activation_intent AS i USING (source_type, source_instance_id, epoch) WHERE i.epoch IS NULL LIMIT 1").fetchone():
                raise StoreError("inconsistent_activation")
        except sqlite3.DatabaseError:
            raise StoreError("database_corrupt") from None

    def _before_commit(self, _stage: str):
        pass

    def _after_commit(self, _stage: str):
        pass

    def _commit(self, stage: str):
        self._before_commit(stage)
        self.connection.commit()
        self._after_commit(stage)

    def _transaction(self, stage: str, action):
        self._check_directory()
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            result = action()
            self._commit(stage)
            return result
        except BaseException:
            if self.connection.in_transaction:
                self.connection.rollback()
            raise

    def register_namespace(self, instance_id: str, profile_digest: str):
        if (_INSTANCE.fullmatch(instance_id) is None or
                not re.fullmatch(r"[0-9a-f]{64}", profile_digest)):
            raise StoreError("invalid_namespace")
        def action():
            if self.connection.execute("SELECT 1 FROM namespace").fetchone():
                raise StoreError("namespace_already_defined")
            self.connection.execute("INSERT INTO namespace VALUES (?, ?, ?)",
                                    (SOURCE_TYPE, instance_id, profile_digest))
        self._transaction("namespace", action)

    def begin_activation(self, instance_id: str, epoch: int, cut_b: int,
                         segment: SyntheticSegment):
        if (type(epoch) is not int or epoch < 1 or type(cut_b) is not int or
                cut_b < 0 or cut_b > len(segment.data)):
            raise StoreError("invalid_activation_intent")
        def action():
            if not self.connection.execute("SELECT 1 FROM namespace WHERE source_type=? AND source_instance_id=?",
                                           (SOURCE_TYPE, instance_id)).fetchone():
                raise StoreError("unknown_namespace")
            if self.connection.execute("SELECT 1 FROM activation_intent WHERE source_type=? AND source_instance_id=?",
                                       (SOURCE_TYPE, instance_id)).fetchone():
                raise StoreError("activation_already_defined")
            self.connection.execute("INSERT INTO synthetic_witness VALUES (?, ?, ?, 'synthetic', ?, ?, ?, ?)",
                                    (SOURCE_TYPE, instance_id, segment.segment_id, segment.digest,
                                     len(segment.data), json.dumps(segment.complete_ranges), segment.continuity))
            self.connection.execute("INSERT INTO activation_intent VALUES (?, ?, ?, ?, ?, 'synthetic')",
                                    (SOURCE_TYPE, instance_id, epoch, cut_b, segment.segment_id))
        self._transaction("t0a", action)

    def complete_activation(self, instance_id: str, epoch: int,
                            segment: SyntheticSegment) -> int:
        def action():
            row = self.connection.execute("""SELECT i.cut_b, i.segment_id, w.content_sha256,
                w.byte_count, w.complete_ranges_json, w.continuity
                FROM activation_intent AS i JOIN synthetic_witness AS w
                ON w.source_type=i.source_type AND w.source_instance_id=i.source_instance_id
                AND w.segment_id=i.segment_id
                WHERE i.source_type=? AND i.source_instance_id=? AND i.epoch=?""",
                (SOURCE_TYPE, instance_id, epoch)).fetchone()
            if row is None:
                raise StoreError("missing_activation_intent")
            b, segment_id, digest, length, ranges_json, continuity = row
            if (segment_id != segment.segment_id or digest != segment.digest or
                    length != len(segment.data) or
                    ranges_json != json.dumps(segment.complete_ranges) or
                    continuity != "proven" or segment.continuity != "proven"):
                raise StoreError("uncertain_continuity")
            c = next((start for start, _ in segment.complete_ranges if start >= b), None)
            if c is None:
                raise StoreError("no_complete_boundary")
            if self.connection.execute("SELECT 1 FROM activation_completion WHERE source_type=? AND source_instance_id=? AND epoch=?",
                                       (SOURCE_TYPE, instance_id, epoch)).fetchone():
                raise StoreError("activation_already_complete")
            self.connection.execute("INSERT INTO activation_completion VALUES (?, ?, ?, ?, ?, 'active')",
                                    (SOURCE_TYPE, instance_id, epoch, c, segment_id))
            self.connection.execute("INSERT INTO stream_checkpoint VALUES (?, ?, ?, ?, ?, ?, 0)",
                                    (SOURCE_TYPE, instance_id, epoch, CHECKPOINT_VERSION, segment_id, c))
            return c
        return self._transaction("t0b", action)

    def activation_state(self, instance_id: str):
        self._check_directory()
        return self.connection.execute("""SELECT i.epoch, i.cut_b, i.segment_id,
            c.cut_c, p.checkpoint_version, p.next_byte, p.coverage_sequence,
            c.state
            FROM activation_intent AS i
            LEFT JOIN activation_completion AS c USING (source_type, source_instance_id, epoch)
            LEFT JOIN stream_checkpoint AS p USING (source_type, source_instance_id, epoch)
            WHERE i.source_type=? AND i.source_instance_id=?""",
            (SOURCE_TYPE, instance_id)).fetchone()

    def declare_restore(self):
        def action():
            self.connection.execute("UPDATE owner_state SET recovery_required=1, recovery_reason='declared_restore' WHERE singleton=1")
        self._transaction("restore_gate", action)
        self.close()
