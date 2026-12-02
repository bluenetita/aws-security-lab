"""Offline synthetic Source Connector T0/T1 store. No Manager reader exists."""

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
SCHEMA_VERSION = 2
CHECKPOINT_VERSION = 1
SOURCE_TYPE = "synthetic_fixture_stream"
SYNTHETIC_PROFILE = "synthetic-v1"
SYNTHETIC_PROFILE_DIGEST = hashlib.sha256(b"blueguard.synthetic.v1").hexdigest()
MAX_RECORD_BYTES = 65536
MAX_SEGMENT_BYTES = 1048576
MAX_PENDING_RECORDS = 10000
MAX_LOGICAL_BYTES = 10485760
MAX_WITNESS_RANGES = 10000
MAX_RANGES_JSON_CHARS = 200000  # 10,000 pairs within a 1 MiB segment fit below this bound.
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
        if (len(self.data) > MAX_SEGMENT_BYTES or
                self.data.count(b"\n") > MAX_WITNESS_RANGES):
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


@dataclass(frozen=True)
class SyntheticRecord:
    """Bounded test-only physical record and canonical synthetic payload evidence."""

    instance_id: str
    epoch: int
    segment: SyntheticSegment
    byte_start: int
    byte_end: int
    record_ordinal: int
    record_bytes: bytes
    raw_sha256: str
    canonical_payload: bytes
    canonical_sha256: str
    semantic_fingerprint: str
    profile_digest: str = SYNTHETIC_PROFILE_DIGEST


def _canonical_payload(payload: bytes) -> bool:
    def unique_pairs(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate key")
            value[key] = item
        return value

    try:
        decoded = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_pairs,
                             parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()))
        return (type(decoded) is dict and decoded.get("synthetic") is True and
                decoded.get("source_type") == SOURCE_TYPE and
                decoded.get("profile") == SYNTHETIC_PROFILE and
                json.dumps(decoded, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode("utf-8") == payload)
    except (UnicodeError, ValueError, TypeError, OverflowError, RecursionError):
        return False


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
    """CREATE TABLE record_payload (
        source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL,
        source_event_id TEXT NOT NULL,
        raw_record BLOB NOT NULL CHECK (length(raw_record) > 0),
        canonical_payload BLOB NOT NULL CHECK (length(canonical_payload) > 0),
        canonical_sha256 TEXT NOT NULL CHECK (
            length(canonical_sha256) = 64 AND canonical_sha256 NOT GLOB '*[^0-9a-f]*'),
        semantic_fingerprint TEXT NOT NULL CHECK (
            length(semantic_fingerprint) = 64 AND semantic_fingerprint NOT GLOB '*[^0-9a-f]*'),
        profile_digest TEXT NOT NULL CHECK (
            length(profile_digest) = 64 AND profile_digest NOT GLOB '*[^0-9a-f]*'),
        PRIMARY KEY (source_type, source_instance_id, source_event_id),
        FOREIGN KEY (source_type, source_instance_id, source_event_id)
            REFERENCES record_assignment (source_type, source_instance_id, source_event_id),
        FOREIGN KEY (source_type, source_instance_id)
            REFERENCES namespace (source_type, source_instance_id)
    ) WITHOUT ROWID""",
    """CREATE TABLE pending_delivery (
        source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL,
        source_event_id TEXT NOT NULL,
        PRIMARY KEY (source_type, source_instance_id, source_event_id),
        FOREIGN KEY (source_type, source_instance_id, source_event_id)
            REFERENCES record_payload (source_type, source_instance_id, source_event_id)
    ) WITHOUT ROWID""",
    """CREATE TABLE acquisition_coverage (
        source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        coverage_sequence INTEGER NOT NULL CHECK (coverage_sequence > 0),
        checkpoint_version INTEGER NOT NULL CHECK (checkpoint_version = 1),
        source_event_id TEXT NOT NULL,
        next_byte INTEGER NOT NULL CHECK (next_byte > 0),
        PRIMARY KEY (source_type, source_instance_id, epoch, coverage_sequence),
        UNIQUE (source_type, source_instance_id, source_event_id),
        FOREIGN KEY (source_type, source_instance_id, epoch)
            REFERENCES stream_checkpoint (source_type, source_instance_id, epoch),
        FOREIGN KEY (source_type, source_instance_id, source_event_id)
            REFERENCES pending_delivery (source_type, source_instance_id, source_event_id)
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
               "activation_completion", "record_assignment", "stream_checkpoint",
               "record_payload", "pending_delivery", "acquisition_coverage"):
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
    "record_payload": ("source_type", "source_instance_id", "source_event_id"),
    "pending_delivery": ("source_type", "source_instance_id", "source_event_id"),
    "acquisition_coverage": ("source_type", "source_instance_id", "epoch", "coverage_sequence"),
}
for _table, _columns in _identity.items():
    _match = " AND ".join(f"old.{column} = NEW.{column}" for column in _columns)
    if _table == "record_assignment":
        _match = (f"({_match}) OR (old.source_type = NEW.source_type AND "
                  "old.source_instance_id = NEW.source_instance_id AND "
                  "old.source_event_id = NEW.source_event_id)")
    if _table == "acquisition_coverage":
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
                     AND p.source_instance_id=i.source_instance_id AND p.epoch=i.epoch""")
            witnesses = {}
            for row in rows:
                source_type, instance, epoch, b, segment, length, ranges_json, continuity, c, completed_segment, state, version, checkpoint_segment, next_byte, sequence = row
                if (type(length) is not int or length > MAX_SEGMENT_BYTES or
                        type(ranges_json) is not str or
                        len(ranges_json) > MAX_RANGES_JSON_CHARS):
                    raise StoreError("inconsistent_activation")
                try:
                    ranges = json.loads(ranges_json)
                except (TypeError, ValueError):
                    raise StoreError("inconsistent_activation") from None
                if b > length or not isinstance(ranges, list) or len(ranges) > MAX_WITNESS_RANGES:
                    raise StoreError("inconsistent_activation")
                prior_end = 0
                for pair in ranges:
                    if (not isinstance(pair, list) or len(pair) != 2 or
                            type(pair[0]) is not int or type(pair[1]) is not int or
                            pair[0] != prior_end or pair[1] <= pair[0] or
                            pair[1] > length):
                        raise StoreError("inconsistent_activation")
                    prior_end = pair[1]
                witnesses[(source_type, instance, epoch, segment)] = (ranges, length, c)
                if c is None:
                    if version is not None:
                        raise StoreError("inconsistent_activation")
                elif (continuity != "proven" or completed_segment != segment or
                      state != "active" or
                      checkpoint_segment != segment or version != CHECKPOINT_VERSION or
                      next_byte != c or sequence != 0 or
                      c != next((start for start, _ in ranges if start >= b), None)):
                    raise StoreError("inconsistent_activation")
            self._validate_t1(witnesses)
            if conn.execute("SELECT 1 FROM activation_completion AS c LEFT JOIN activation_intent AS i USING (source_type, source_instance_id, epoch) WHERE i.epoch IS NULL LIMIT 1").fetchone():
                raise StoreError("inconsistent_activation")
        except sqlite3.DatabaseError:
            raise StoreError("database_corrupt") from None

    def _validate_t1(self, witnesses):
        conn = self.connection
        assignments = conn.execute("""SELECT a.source_type, a.source_instance_id,
            a.epoch, a.segment_id, a.byte_start, a.byte_end, a.record_ordinal,
            a.source_event_id, a.raw_sha256, p.raw_record, p.canonical_payload,
            p.canonical_sha256, p.semantic_fingerprint, p.profile_digest,
            n.profile_digest,
            q.source_event_id, v.coverage_sequence, v.checkpoint_version,
            v.next_byte
            FROM record_assignment AS a
            LEFT JOIN record_payload AS p USING (source_type, source_instance_id, source_event_id)
            LEFT JOIN namespace AS n USING (source_type, source_instance_id)
            LEFT JOIN pending_delivery AS q USING (source_type, source_instance_id, source_event_id)
            LEFT JOIN acquisition_coverage AS v USING (source_type, source_instance_id, source_event_id)
            ORDER BY a.source_type, a.source_instance_id, a.epoch, v.coverage_sequence""")
        expected = {}
        count = logical = 0
        for row in assignments:
            (source_type, instance, epoch, segment, start, end, ordinal, event_id,
             raw_digest, raw, payload, payload_digest, fingerprint, profile,
             namespace_profile, pending, sequence, version, next_byte) = row
            key = (source_type, instance, epoch)
            witness = witnesses.get((source_type, instance, epoch, segment))
            if witness is None:
                raise StoreError("inconsistent_acquisition")
            ranges, segment_length, cut_c = witness
            prior_sequence, prior_end = expected.get(key, (0, cut_c))
            if (source_type != SOURCE_TYPE or cut_c is None or
                    type(raw) is not bytes or type(payload) is not bytes or
                    len(raw) > MAX_RECORD_BYTES or len(payload) > MAX_RECORD_BYTES or
                    end > segment_length or ordinal >= len(ranges) or
                    ranges[ordinal] != [start, end] or
                    raw[-1:] != b"\n" or raw.count(b"\n") != 1 or
                    len(raw) != end - start or
                    hashlib.sha256(raw).hexdigest() != raw_digest or
                    hashlib.sha256(payload).hexdigest() != payload_digest or
                    not _canonical_payload(payload) or
                    not isinstance(fingerprint, str) or
                    not re.fullmatch(r"[0-9a-f]{64}", fingerprint) or
                    profile != namespace_profile or profile != SYNTHETIC_PROFILE_DIGEST or
                    pending != event_id or sequence != prior_sequence + 1 or
                    version != CHECKPOINT_VERSION or start != prior_end or
                    next_byte != end):
                raise StoreError("inconsistent_acquisition")
            expected[key] = (sequence, end)
            count += 1
            logical += len(raw) + len(payload)
        for table in ("record_payload", "pending_delivery", "acquisition_coverage"):
            if conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] != count:
                raise StoreError("inconsistent_acquisition")
        if count > MAX_PENDING_RECORDS or logical > MAX_LOGICAL_BYTES:
            raise StoreError("inconsistent_capacity")

    def _validate_t1_tail(self, instance: str, epoch: int, cut_c: int):
        """Check append state in the T1 transaction after the complete open audit."""
        conn = self.connection
        counts = tuple(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                       for table in ("record_assignment", "record_payload",
                                     "pending_delivery", "acquisition_coverage"))
        if len(set(counts)) != 1:
            raise StoreError("inconsistent_acquisition")
        count = counts[0]
        logical = conn.execute("""SELECT coalesce(sum(length(raw_record)+length(canonical_payload)),0)
                                  FROM record_payload""").fetchone()[0]
        if count > MAX_PENDING_RECORDS or logical > MAX_LOGICAL_BYTES:
            raise StoreError("inconsistent_capacity")
        tail = conn.execute("""SELECT v.coverage_sequence, v.next_byte,
                a.byte_end, p.source_event_id, q.source_event_id
            FROM acquisition_coverage AS v
            LEFT JOIN record_assignment AS a USING (source_type, source_instance_id, source_event_id)
            LEFT JOIN record_payload AS p USING (source_type, source_instance_id, source_event_id)
            LEFT JOIN pending_delivery AS q USING (source_type, source_instance_id, source_event_id)
            WHERE v.source_type=? AND v.source_instance_id=? AND v.epoch=?
            ORDER BY v.coverage_sequence DESC LIMIT 1""",
            (SOURCE_TYPE, instance, epoch)).fetchone()
        if tail is None:
            if count:
                raise StoreError("inconsistent_acquisition")
            return count, logical, 0, cut_c
        sequence, next_byte, assigned_end, payload_id, pending_id = tail
        if (sequence != count or next_byte != assigned_end or
                payload_id is None or pending_id != payload_id):
            raise StoreError("inconsistent_acquisition")
        return count, logical, sequence, next_byte

    def acquire(self, record: SyntheticRecord) -> str:
        """Commit one synthetic record, archive, pending entry and coverage together."""
        if type(record) is not SyntheticRecord or type(record.segment) is not SyntheticSegment:
            raise StoreError("invalid_record")
        segment = record.segment
        if (not _INSTANCE.fullmatch(record.instance_id) or
                type(record.epoch) is not int or record.epoch < 1 or
                any(type(value) is not int for value in
                    (record.byte_start, record.byte_end, record.record_ordinal)) or
                record.byte_start < 0 or record.byte_end <= record.byte_start or
                record.record_ordinal < 0 or type(record.record_bytes) is not bytes or
                type(record.canonical_payload) is not bytes or
                len(segment.data) > MAX_SEGMENT_BYTES or
                segment.data.count(b"\n") > MAX_WITNESS_RANGES or
                len(record.record_bytes) > MAX_RECORD_BYTES or
                len(record.canonical_payload) > MAX_RECORD_BYTES):
            raise StoreError("invalid_record")
        if (record.profile_digest != SYNTHETIC_PROFILE_DIGEST or
                not _canonical_payload(record.canonical_payload)):
            raise StoreError("unsupported_profile_or_payload")
        ranges = segment.complete_ranges
        submitted_ranges_json = json.dumps(ranges)
        if len(submitted_ranges_json) > MAX_RANGES_JSON_CHARS:
            raise StoreError("invalid_record")
        if (segment.continuity != "proven" or
                record.record_ordinal >= len(ranges) or
                ranges[record.record_ordinal] !=
                    (record.byte_start, record.byte_end) or
                record.byte_end > len(segment.data) or
                record.record_bytes != segment.data[record.byte_start:record.byte_end]):
            raise StoreError("invalid_record_boundary")
        if (record.raw_sha256 != hashlib.sha256(record.record_bytes).hexdigest() or
                record.canonical_sha256 != hashlib.sha256(record.canonical_payload).hexdigest() or
                type(record.semantic_fingerprint) is not str or
                not re.fullmatch(r"[0-9a-f]{64}", record.semantic_fingerprint)):
            raise StoreError("invalid_record_digest")

        def action():
            conn = self.connection
            if conn.execute("SELECT recovery_required FROM owner_state WHERE singleton=1").fetchone() != (0,):
                raise StoreError("declared_restore_blocked")
            namespace = conn.execute("SELECT profile_digest FROM namespace WHERE source_type=? AND source_instance_id=?",
                                     (SOURCE_TYPE, record.instance_id)).fetchone()
            if namespace is None or namespace[0] != record.profile_digest:
                raise StoreError("unsupported_profile_or_namespace")
            activation = conn.execute("""SELECT c.cut_c, w.content_sha256,
                w.byte_count, w.complete_ranges_json, w.continuity
                FROM activation_completion AS c JOIN synthetic_witness AS w
                USING (source_type, source_instance_id, segment_id)
                WHERE c.source_type=? AND c.source_instance_id=? AND c.epoch=?
                  AND c.segment_id=? AND c.state='active'""",
                (SOURCE_TYPE, record.instance_id, record.epoch, segment.segment_id)).fetchone()
            if activation is None:
                raise StoreError("inactive_epoch")
            cut_c, digest, length, ranges_json, continuity = activation
            if (digest != segment.digest or length != len(segment.data) or
                    ranges_json != submitted_ranges_json or
                    continuity != "proven"):
                raise StoreError("uncertain_continuity")
            count, logical, sequence, next_byte = self._validate_t1_tail(
                record.instance_id, record.epoch, cut_c)
            previous = conn.execute("""SELECT a.epoch, a.source_event_id, a.byte_end,
                a.record_ordinal, a.raw_sha256, p.raw_record, p.canonical_payload,
                p.canonical_sha256, p.semantic_fingerprint, p.profile_digest,
                q.source_event_id, v.coverage_sequence, v.next_byte
                FROM record_assignment AS a LEFT JOIN record_payload AS p
                USING (source_type, source_instance_id, source_event_id)
                LEFT JOIN pending_delivery AS q USING (source_type, source_instance_id, source_event_id)
                LEFT JOIN acquisition_coverage AS v USING (source_type, source_instance_id, source_event_id)
                WHERE a.source_type=? AND a.source_instance_id=?
                  AND a.segment_id=? AND a.byte_start=?""",
                (SOURCE_TYPE, record.instance_id, segment.segment_id, record.byte_start)).fetchone()
            if previous is not None:
                (saved_epoch, event_id, end, ordinal, raw_digest, raw, payload, payload_digest,
                 fingerprint, profile, pending, sequence, covered_end) = previous
                if (saved_epoch != record.epoch or
                    (end, ordinal, raw_digest, raw, payload, payload_digest,
                     fingerprint, profile, pending, covered_end) !=
                    (record.byte_end, record.record_ordinal, record.raw_sha256,
                     record.record_bytes, record.canonical_payload,
                     record.canonical_sha256, record.semantic_fingerprint,
                     record.profile_digest, event_id, record.byte_end) or
                    sequence is None):
                    raise StoreError("conflicting_replay")
                return event_id
            if record.byte_start != next_byte:
                raise StoreError("noncontiguous_acquisition")
            if (count >= MAX_PENDING_RECORDS or
                    logical + len(record.record_bytes) + len(record.canonical_payload) > MAX_LOGICAL_BYTES):
                raise StoreError("capacity_exhausted")
            event_id = new_source_event_id()
            conn.execute("INSERT INTO record_assignment VALUES (?,?,?,?,?,?,?,?,?)",
                         (SOURCE_TYPE, record.instance_id, record.epoch,
                          segment.segment_id, record.byte_start, record.byte_end,
                          record.record_ordinal, event_id, record.raw_sha256))
            self._after_t1_write("record_assignment")
            conn.execute("INSERT INTO record_payload VALUES (?,?,?,?,?,?,?,?)",
                         (SOURCE_TYPE, record.instance_id, event_id, record.record_bytes,
                          record.canonical_payload, record.canonical_sha256,
                          record.semantic_fingerprint, record.profile_digest))
            self._after_t1_write("record_payload")
            conn.execute("INSERT INTO pending_delivery VALUES (?,?,?)",
                         (SOURCE_TYPE, record.instance_id, event_id))
            self._after_t1_write("pending_delivery")
            conn.execute("INSERT INTO acquisition_coverage VALUES (?,?,?,?,?,?,?)",
                         (SOURCE_TYPE, record.instance_id, record.epoch, sequence + 1,
                          CHECKPOINT_VERSION, event_id, record.byte_end))
            self._after_t1_write("acquisition_coverage")
            return event_id
        return self._transaction("t1", action)

    def _before_commit(self, _stage: str):
        pass

    def _after_commit(self, _stage: str):
        pass

    def _after_t1_write(self, _table: str):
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
        if (type(segment) is not SyntheticSegment or
                len(segment.data) > MAX_SEGMENT_BYTES or
                segment.data.count(b"\n") > MAX_WITNESS_RANGES or
                type(epoch) is not int or epoch < 1 or type(cut_b) is not int or
                cut_b < 0 or cut_b > len(segment.data)):
            raise StoreError("invalid_activation_intent")
        ranges_json = json.dumps(segment.complete_ranges)
        if len(ranges_json) > MAX_RANGES_JSON_CHARS:
            raise StoreError("invalid_synthetic_witness")
        def action():
            if not self.connection.execute("SELECT 1 FROM namespace WHERE source_type=? AND source_instance_id=?",
                                           (SOURCE_TYPE, instance_id)).fetchone():
                raise StoreError("unknown_namespace")
            if self.connection.execute("SELECT 1 FROM activation_intent WHERE source_type=? AND source_instance_id=?",
                                       (SOURCE_TYPE, instance_id)).fetchone():
                raise StoreError("activation_already_defined")
            self.connection.execute("INSERT INTO synthetic_witness VALUES (?, ?, ?, 'synthetic', ?, ?, ?, ?)",
                                    (SOURCE_TYPE, instance_id, segment.segment_id, segment.digest,
                                     len(segment.data), ranges_json, segment.continuity))
            self.connection.execute("INSERT INTO activation_intent VALUES (?, ?, ?, ?, ?, 'synthetic')",
                                    (SOURCE_TYPE, instance_id, epoch, cut_b, segment.segment_id))
        self._transaction("t0a", action)

    def complete_activation(self, instance_id: str, epoch: int,
                            segment: SyntheticSegment) -> int:
        if (type(segment) is not SyntheticSegment or
                len(segment.data) > MAX_SEGMENT_BYTES or
                segment.data.count(b"\n") > MAX_WITNESS_RANGES):
            raise StoreError("invalid_synthetic_witness")
        ranges = segment.complete_ranges
        submitted_ranges_json = json.dumps(ranges)
        if len(submitted_ranges_json) > MAX_RANGES_JSON_CHARS:
            raise StoreError("invalid_synthetic_witness")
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
                    ranges_json != submitted_ranges_json or
                    continuity != "proven" or segment.continuity != "proven"):
                raise StoreError("uncertain_continuity")
            c = next((start for start, _ in ranges if start >= b), None)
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
            c.cut_c, p.checkpoint_version,
            coalesce((SELECT v.next_byte FROM acquisition_coverage AS v
                WHERE v.source_type=i.source_type AND
                  v.source_instance_id=i.source_instance_id AND v.epoch=i.epoch
                ORDER BY v.coverage_sequence DESC LIMIT 1), p.next_byte),
            coalesce((SELECT max(v.coverage_sequence) FROM acquisition_coverage AS v
                WHERE v.source_type=i.source_type AND
                  v.source_instance_id=i.source_instance_id AND v.epoch=i.epoch),
                p.coverage_sequence),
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
