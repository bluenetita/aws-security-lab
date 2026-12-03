"""WP-2A offline synthetic T2 receiver. No transport or real authentication."""

from __future__ import annotations

import base64
import bisect
import fcntl
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path


APPLICATION_ID = 0x42474349  # BGCI, distinct from the T1 database.
SCHEMA_VERSION = ENVELOPE_VERSION = RECEIPT_VERSION = 1
SOURCE_TYPE = "synthetic_fixture_stream"
PROFILE = "synthetic-v1"
PROFILE_DIGEST = hashlib.sha256(b"blueguard.synthetic.v1").hexdigest()
MAX_PAYLOAD = 65536
MAX_ENVELOPE = 131072
MAX_RECEIPT = 4096
MAX_RECORDS = 10000
MAX_LOGICAL_BYTES = 33554432
MAX_PRINCIPALS = 128
MAX_AUTH_HISTORY = 1024
MAX_CONTEXT = 4096
RECORD_METADATA_RESERVE = 768
EVIDENCE_METADATA_RESERVE = 512
CONTROL_METADATA_RESERVE = 256
_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z", re.ASCII)
_ID = re.compile(r"se_[0-9a-f]{32}\Z", re.ASCII)
_HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_UUID = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
_CONTEXT_KEYS = frozenset(("activation_b", "activation_c", "witness_sha256",
    "segment_sha256", "segment_byte_count", "range_count", "ranges_sha256",
    "continuity", "evidence_kind"))
_ENVELOPE_KEYS = frozenset(("version", "source_type", "source_instance_id",
    "source_event_id", "profile", "profile_digest", "epoch", "segment_id",
    "byte_start", "byte_end", "record_ordinal", "coverage_sequence",
    "checkpoint_version", "next_byte", "raw_sha256", "semantic_fingerprint",
    "canonical_payload_b64", "canonical_sha256", "context", "context_digest",
    "envelope_digest"))
_RECEIPT_KEYS = frozenset(("version", "source_type", "source_instance_id",
    "source_event_id", "epoch", "coverage_sequence", "canonical_sha256",
    "semantic_fingerprint", "context_digest", "envelope_digest",
    "database_incarnation", "commit_sequence", "commit_id", "principal",
    "authorization_generation"))


class StoreError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _json_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _strict_json(data: bytes, limit: int, code: str):
    if type(data) is not bytes or not 0 < len(data) <= limit:
        raise StoreError(code)
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()))
        if _json_bytes(value) != data:
            raise ValueError("noncanonical")
        return value
    except (UnicodeError, ValueError, TypeError, OverflowError, RecursionError):
        raise StoreError(code) from None


def _digest(domain: bytes, data: bytes) -> str:
    return hashlib.sha256(domain + b"\x00" + data).hexdigest()


def _natural(value, minimum=0, maximum=2**63 - 1):
    return type(value) is int and minimum <= value <= maximum


def _hex(value):
    return type(value) is str and _HEX.fullmatch(value) is not None


def _storage_io_error(error):
    code = getattr(error, "sqlite_errorcode", None)
    return (type(code) is int and (code & 0xff) in
            (sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN))


def _canonical_payload(payload: bytes):
    value = _strict_json(payload, MAX_PAYLOAD, "invalid_payload")
    if (type(value) is not dict or value.get("synthetic") is not True or
            value.get("source_type") != SOURCE_TYPE or value.get("profile") != PROFILE):
        raise StoreError("invalid_payload")


def encode_envelope(fields: dict) -> bytes:
    """Test-side deterministic encoder; receive() independently checks its output."""
    if type(fields) is not dict or set(fields) != _ENVELOPE_KEYS - {"context_digest", "envelope_digest"}:
        raise StoreError("invalid_envelope")
    value = dict(fields)
    value["context_digest"] = _digest(b"BG-T2-context-v1", _json_bytes(value["context"]))
    value["envelope_digest"] = _digest(b"BG-T2-envelope-v1", _json_bytes(value))
    data = _json_bytes(value)
    inspect_envelope(data)
    return data


def inspect_envelope(data: bytes):
    value = _strict_json(data, MAX_ENVELOPE, "invalid_envelope")
    if type(value) is not dict or set(value) != _ENVELOPE_KEYS:
        raise StoreError("invalid_envelope")
    c = value["context"]
    if type(c) is not dict or set(c) != _CONTEXT_KEYS or len(_json_bytes(c)) > MAX_CONTEXT:
        raise StoreError("invalid_context")
    if (value["version"] != ENVELOPE_VERSION or type(value["version"]) is not int or
            value["source_type"] != SOURCE_TYPE or value["profile"] != PROFILE or
            value["profile_digest"] != PROFILE_DIGEST or
            type(value["source_instance_id"]) is not str or
            _NAME.fullmatch(value["source_instance_id"]) is None or
            type(value["source_event_id"]) is not str or
            _ID.fullmatch(value["source_event_id"]) is None or
            type(value["segment_id"]) is not str or _NAME.fullmatch(value["segment_id"]) is None or
            not _natural(value["epoch"], 1) or not _natural(value["byte_start"]) or
            not _natural(value["byte_end"], 1) or value["byte_end"] <= value["byte_start"] or
            not _natural(value["record_ordinal"]) or
            not _natural(value["coverage_sequence"], 1) or
            value["checkpoint_version"] != 1 or type(value["checkpoint_version"]) is not int or
            value["next_byte"] != value["byte_end"] or type(value["next_byte"]) is not int or
            value["byte_end"] - value["byte_start"] > 65536 or
            not all(_hex(value[k]) for k in ("raw_sha256", "semantic_fingerprint",
                                             "canonical_sha256", "context_digest", "envelope_digest"))):
        raise StoreError("invalid_envelope")
    if (not all(_natural(c[k]) for k in ("activation_b", "activation_c",
                                             "segment_byte_count", "range_count")) or
            c["activation_c"] < c["activation_b"] or
            c["activation_b"] > c["segment_byte_count"] or
            value["byte_start"] < c["activation_c"] or
            value["byte_end"] > c["segment_byte_count"] or
            value["record_ordinal"] >= c["range_count"] or
            c["range_count"] < 1 or
            c["range_count"] > c["segment_byte_count"] or
            value["byte_start"] < value["record_ordinal"] or
            value["byte_start"] - c["activation_c"] < value["coverage_sequence"] - 1 or
            c["activation_c"] < value["record_ordinal"] - value["coverage_sequence"] + 1 or
            value["byte_end"] > c["segment_byte_count"] -
                (c["range_count"] - value["record_ordinal"] - 1) or
            value["coverage_sequence"] > c["range_count"] or
            value["record_ordinal"] < value["coverage_sequence"] - 1 or
            (value["coverage_sequence"] == 1 and value["byte_start"] != c["activation_c"]) or
            (value["record_ordinal"] == 0 and
             (c["activation_c"] != 0 or value["byte_start"] != 0)) or
            (c["activation_c"] == 0 and
             value["coverage_sequence"] != value["record_ordinal"] + 1) or
            c["segment_byte_count"] > 1048576 or c["range_count"] > 10000 or
            not all(_hex(c[k]) for k in ("witness_sha256", "segment_sha256", "ranges_sha256")) or
            c["continuity"] != "proven" or c["evidence_kind"] != "synthetic"):
        raise StoreError("invalid_context")
    witness_fields = {key: item for key, item in c.items() if key != "witness_sha256"}
    if _digest(b"BG-T2-witness-v1", _json_bytes(witness_fields)) != c["witness_sha256"]:
        raise StoreError("invalid_context")
    encoded = value["canonical_payload_b64"]
    if type(encoded) is not str or len(encoded) > 87384 or not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
        raise StoreError("invalid_payload")
    try:
        payload = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except (ValueError, base64.binascii.Error):
        raise StoreError("invalid_payload") from None
    if base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii") != encoded:
        raise StoreError("invalid_payload")
    _canonical_payload(payload)
    if hashlib.sha256(payload).hexdigest() != value["canonical_sha256"]:
        raise StoreError("payload_digest_mismatch")
    if _digest(b"BG-T2-context-v1", _json_bytes(c)) != value["context_digest"]:
        raise StoreError("context_digest_mismatch")
    unsigned = {k: v for k, v in value.items() if k != "envelope_digest"}
    if _digest(b"BG-T2-envelope-v1", _json_bytes(unsigned)) != value["envelope_digest"]:
        raise StoreError("envelope_digest_mismatch")
    return value, payload


@dataclass(frozen=True)
class PrincipalContext:
    principal: str
    generation: int


@dataclass(frozen=True)
class ReceiptResponse:
    status: str  # Mutable response annotation, never part of receipt bytes.
    receipt_bytes: bytes
    receipt_digest: str


SCHEMA = (
    """CREATE TABLE owner_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        incarnation TEXT NOT NULL, recovery_required INTEGER NOT NULL CHECK(recovery_required IN (0,1)))""",
    """CREATE TABLE namespace (source_type TEXT NOT NULL CHECK(source_type='synthetic_fixture_stream'),
        source_instance_id TEXT NOT NULL, next_commit_sequence INTEGER NOT NULL CHECK(next_commit_sequence>=1),
        PRIMARY KEY(source_type,source_instance_id)) WITHOUT ROWID""",
    """CREATE TABLE principal_binding (principal TEXT PRIMARY KEY, source_type TEXT NOT NULL,
        source_instance_id TEXT NOT NULL, operation TEXT NOT NULL CHECK(operation='ingest'),
        envelope_version INTEGER NOT NULL CHECK(envelope_version=1), generation INTEGER NOT NULL CHECK(generation>=1),
        enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
        FOREIGN KEY(source_type,source_instance_id) REFERENCES namespace(source_type,source_instance_id))""",
    """CREATE TABLE authorization_history (principal TEXT NOT NULL, generation INTEGER NOT NULL,
        source_type TEXT NOT NULL, source_instance_id TEXT NOT NULL, operation TEXT NOT NULL,
        envelope_version INTEGER NOT NULL, enabled INTEGER NOT NULL,
        PRIMARY KEY(principal,generation),
        FOREIGN KEY(source_type,source_instance_id) REFERENCES namespace(source_type,source_instance_id)) WITHOUT ROWID""",
    """CREATE TABLE segment_evidence (source_type TEXT NOT NULL, source_instance_id TEXT NOT NULL,
        epoch INTEGER NOT NULL, segment_id TEXT NOT NULL, context_digest TEXT NOT NULL,
        context_bytes BLOB NOT NULL, PRIMARY KEY(source_type,source_instance_id,epoch,segment_id),
        UNIQUE(source_type,source_instance_id,epoch),
        FOREIGN KEY(source_type,source_instance_id) REFERENCES namespace(source_type,source_instance_id)) WITHOUT ROWID""",
    """CREATE TABLE committed_envelope (source_type TEXT NOT NULL, source_instance_id TEXT NOT NULL,
        source_event_id TEXT NOT NULL, epoch INTEGER NOT NULL, segment_id TEXT NOT NULL,
        byte_start INTEGER NOT NULL, byte_end INTEGER NOT NULL, record_ordinal INTEGER NOT NULL,
        coverage_sequence INTEGER NOT NULL, context_digest TEXT NOT NULL, envelope_digest TEXT NOT NULL,
        envelope_bytes BLOB NOT NULL, commit_sequence INTEGER NOT NULL, commit_id TEXT NOT NULL,
        PRIMARY KEY(source_type,source_instance_id,source_event_id),
        UNIQUE(source_type,source_instance_id,epoch,coverage_sequence),
        UNIQUE(source_type,source_instance_id,segment_id,byte_start),
        UNIQUE(source_type,source_instance_id,segment_id,record_ordinal),
        UNIQUE(source_type,source_instance_id,commit_sequence), UNIQUE(commit_id),
        FOREIGN KEY(source_type,source_instance_id) REFERENCES namespace(source_type,source_instance_id),
        FOREIGN KEY(source_type,source_instance_id,epoch,segment_id)
            REFERENCES segment_evidence(source_type,source_instance_id,epoch,segment_id)) WITHOUT ROWID""",
    """CREATE TABLE canonical_payload (source_type TEXT NOT NULL, source_instance_id TEXT NOT NULL,
        source_event_id TEXT NOT NULL, payload_bytes BLOB NOT NULL,
        PRIMARY KEY(source_type,source_instance_id,source_event_id),
        FOREIGN KEY(source_type,source_instance_id,source_event_id)
            REFERENCES committed_envelope(source_type,source_instance_id,source_event_id)) WITHOUT ROWID""",
    """CREATE TABLE immutable_receipt (source_type TEXT NOT NULL, source_instance_id TEXT NOT NULL,
        source_event_id TEXT NOT NULL, receipt_bytes BLOB NOT NULL, receipt_digest TEXT NOT NULL,
        PRIMARY KEY(source_type,source_instance_id,source_event_id),
        FOREIGN KEY(source_type,source_instance_id,source_event_id)
            REFERENCES committed_envelope(source_type,source_instance_id,source_event_id)) WITHOUT ROWID""",
    """CREATE TRIGGER no_position_overlap BEFORE INSERT ON committed_envelope WHEN EXISTS (
        SELECT 1 FROM committed_envelope AS old WHERE old.source_type=NEW.source_type
        AND old.source_instance_id=NEW.source_instance_id AND old.segment_id=NEW.segment_id
        AND old.byte_start<NEW.byte_end AND NEW.byte_start<old.byte_end)
        BEGIN SELECT RAISE(ABORT,'overlapping_position'); END""",
)
for _table in ("authorization_history", "segment_evidence", "committed_envelope", "canonical_payload", "immutable_receipt"):
    for _verb in ("UPDATE", "DELETE"):
        SCHEMA += (f"CREATE TRIGGER immutable_{_table}_{_verb.lower()} BEFORE {_verb} ON {_table} "
                   "BEGIN SELECT RAISE(ABORT,'immutable_evidence'); END",)
    SCHEMA += (f"CREATE TRIGGER immutable_{_table}_replace BEFORE INSERT ON {_table} "
               f"WHEN EXISTS(SELECT 1 FROM {_table} AS old WHERE " +
               " AND ".join(f"old.{k}=NEW.{k}" for k in
                   (("source_type", "source_instance_id", "epoch", "segment_id") if _table == "segment_evidence"
                    else ("principal", "generation") if _table == "authorization_history"
                    else ("source_type", "source_instance_id", "source_event_id"))) +
               ") BEGIN SELECT RAISE(ABORT,'immutable_evidence'); END",)
SCHEMA += (
    """CREATE TRIGGER owner_no_replace BEFORE INSERT ON owner_state WHEN EXISTS(SELECT 1 FROM owner_state)
        BEGIN SELECT RAISE(ABORT,'owner_immutable'); END""",
    """CREATE TRIGGER owner_no_delete BEFORE DELETE ON owner_state
        BEGIN SELECT RAISE(ABORT,'owner_immutable'); END""",
    """CREATE TRIGGER owner_no_clear BEFORE UPDATE ON owner_state
        WHEN OLD.recovery_required=1 OR NEW.incarnation!=OLD.incarnation
        BEGIN SELECT RAISE(ABORT,'restore_gate_immutable'); END""",
)


class CentralStore:
    """Single Linux directory-inode owner and SQLite transaction domain."""

    def __init__(self, directory: Path, *, _create=False, max_records=MAX_RECORDS,
                 max_logical_bytes=MAX_LOGICAL_BYTES):
        if (not _natural(max_records, 1, MAX_RECORDS) or
                not _natural(max_logical_bytes, 1, MAX_LOGICAL_BYTES)):
            raise StoreError("invalid_limits")
        self.directory = Path(directory)
        self.max_records = max_records
        self.max_logical_bytes = max_logical_bytes
        self._directory_fd = None
        self._database_identity = None
        self.connection = None
        try:
            self._open(_create)
        except BaseException:
            try:
                self.close()
            except BaseException:
                pass  # Preserve the opening failure if cleanup also fails.
            raise

    @classmethod
    def create(cls, directory: Path, **limits):
        return cls(directory, _create=True, **limits)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self._directory_fd is not None:
            fcntl.flock(self._directory_fd, fcntl.LOCK_UN)
            os.close(self._directory_fd)
            self._directory_fd = None

    def _check_owner(self):
        if self._directory_fd is None:
            raise StoreError("owner_closed")
        held = os.fstat(self._directory_fd)
        try:
            current = os.stat(self.directory, follow_symlinks=False)
        except FileNotFoundError:
            raise StoreError("owner_path_changed") from None
        if (not stat.S_ISDIR(current.st_mode) or current.st_uid != os.getuid() or
                current.st_mode & 0o077 or
                (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino)):
            raise StoreError("owner_path_changed")
        if self._database_identity is not None:
            try:
                db = os.stat(self.directory / "central.sqlite3", follow_symlinks=False)
            except FileNotFoundError:
                raise StoreError("database_path_changed") from None
            if (not stat.S_ISREG(db.st_mode) or db.st_uid != os.getuid() or
                    db.st_mode & 0o077 or
                    (db.st_dev, db.st_ino) != self._database_identity):
                raise StoreError("database_path_changed")

    def _open(self, create):
        if create:
            try:
                self.directory.mkdir(mode=0o700)
            except FileExistsError:
                raise StoreError("state_already_exists") from None
        elif not self.directory.exists() and not self.directory.is_symlink():
            raise StoreError("missing_state_directory")
        info = os.stat(self.directory, follow_symlinks=False)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise StoreError("unsafe_state_directory")
        self._directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY |
                                     os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.flock(self._directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StoreError("owner_busy") from None
        self._check_owner()
        database = self.directory / "central.sqlite3"
        exists = database.exists() or database.is_symlink()
        if create and exists:
            raise StoreError("state_already_exists")
        if not create and not exists:
            raise StoreError("missing_database")
        if exists:
            db = os.stat(database, follow_symlinks=False)
            if (not stat.S_ISREG(db.st_mode) or db.st_size == 0 or
                    db.st_uid != os.getuid() or db.st_mode & 0o077):
                raise StoreError("unsafe_database")
        else:
            fd = os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            os.close(fd)
        try:
            self.connection = sqlite3.connect(database.absolute().as_uri() + "?mode=rw",
                                              uri=True, isolation_level=None, timeout=0)
            if exists:
                if (self.connection.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID or
                        self.connection.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION):
                    raise StoreError("unsupported_schema")
                if self.connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise StoreError("database_corrupt")
                if self.connection.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
                    raise StoreError("sqlite_configuration")
            for pragma in ("PRAGMA busy_timeout=0", "PRAGMA foreign_keys=ON",
                           "PRAGMA recursive_triggers=ON", "PRAGMA trusted_schema=OFF"):
                self.connection.execute(pragma)
            journal = self.connection.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            self.connection.execute("PRAGMA synchronous=EXTRA")
            locking = self.connection.execute("PRAGMA locking_mode=EXCLUSIVE").fetchone()[0]
            if (journal.lower() != "delete" or locking.lower() != "exclusive" or
                    self.connection.execute("PRAGMA synchronous").fetchone()[0] != 3 or
                    self.connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1 or
                    self.connection.execute("PRAGMA recursive_triggers").fetchone()[0] != 1 or
                    self.connection.execute("PRAGMA trusted_schema").fetchone()[0] != 0):
                raise StoreError("sqlite_configuration")
            if create:
                self.connection.execute("BEGIN IMMEDIATE")
                try:
                    for statement in SCHEMA:
                        self.connection.execute(statement)
                    self.connection.execute("INSERT INTO owner_state VALUES(1,?,0)", (secrets.token_hex(16),))
                    self.connection.execute(f"PRAGMA application_id={APPLICATION_ID}")
                    self.connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                    self.connection.commit()
                    os.fsync(self._directory_fd)
                except BaseException:
                    if self.connection.in_transaction:
                        try:
                            self.connection.rollback()
                        except BaseException:
                            pass  # Keep the original initialization failure.
                    raise
            db_info = os.stat(database, follow_symlinks=False)
            self._database_identity = (db_info.st_dev, db_info.st_ino)
            self._audit()
        except sqlite3.DatabaseError as error:
            if _storage_io_error(error):
                raise StoreError("storage_io_failure") from error
            raise StoreError("database_corrupt") from None

    def _audit(self):
        self._check_owner()
        db = self.connection
        expected = {s.split()[2]: s for s in SCHEMA}
        actual = {name: sql for name, sql in db.execute(
            "SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_autoindex_%'")}
        if actual != expected:
            raise StoreError("inconsistent_schema")
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise StoreError("database_corrupt")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise StoreError("foreign_key_violation")
        if db.execute("SELECT recovery_required FROM owner_state WHERE singleton=1").fetchone() == (1,):
            raise StoreError("declared_restore_blocked")
        self._capacity_preflight()
        owner = db.execute("SELECT incarnation,recovery_required FROM owner_state WHERE singleton=1").fetchall()
        if len(owner) != 1 or type(owner[0][0]) is not str or _UUID.fullmatch(owner[0][0]) is None:
            raise StoreError("inconsistent_owner")
        if owner[0][1]:
            raise StoreError("declared_restore_blocked")
        history = {}
        for row in db.execute("SELECT principal,generation,source_type,source_instance_id,operation,envelope_version,enabled FROM authorization_history"):
            principal, generation, source_type, instance, operation, version, enabled = row
            if (not isinstance(principal, str) or _NAME.fullmatch(principal) is None or
                    not _natural(generation, 1, MAX_AUTH_HISTORY) or source_type != SOURCE_TYPE or
                    not isinstance(instance, str) or _NAME.fullmatch(instance) is None or
                    operation != "ingest" or version != 1 or enabled not in (0, 1)):
                raise StoreError("inconsistent_authorization")
            history[(principal, generation)] = (source_type, instance, operation, version, enabled)
        principals = db.execute("SELECT principal,source_type,source_instance_id,operation,envelope_version,generation,enabled FROM principal_binding")
        count_principals = 0
        for principal, source_type, instance, operation, version, generation, enabled in principals:
            count_principals += 1
            if (not isinstance(principal, str) or _NAME.fullmatch(principal) is None or
                    source_type != SOURCE_TYPE or type(instance) is not str or
                    _NAME.fullmatch(instance) is None or operation != "ingest" or version != 1 or
                    not _natural(generation, 1, MAX_AUTH_HISTORY) or enabled not in (0, 1)):
                raise StoreError("inconsistent_authorization")
            if history.get((principal, generation)) != (source_type, instance, operation, version, enabled):
                raise StoreError("inconsistent_authorization")
            if any((principal, prior) not in history for prior in range(1, generation + 1)):
                raise StoreError("inconsistent_authorization")
            if any(name == principal and number > generation for name, number in history):
                raise StoreError("inconsistent_authorization")
        if any(db.execute("SELECT 1 FROM principal_binding WHERE principal=?",
                          (principal,)).fetchone() is None for principal, _generation in history):
            raise StoreError("inconsistent_authorization")
        evidence = {}
        segment_identity = {}
        for row in db.execute("SELECT source_type,source_instance_id,epoch,segment_id,context_digest,context_bytes FROM segment_evidence"):
            source_type, instance, epoch, segment, digest, data = row
            context = _strict_json(data, MAX_CONTEXT, "inconsistent_context")
            if (source_type != SOURCE_TYPE or type(instance) is not str or
                    _NAME.fullmatch(instance) is None or
                    not _natural(epoch, 1) or type(segment) is not str or
                    _NAME.fullmatch(segment) is None or
                    _digest(b"BG-T2-context-v1", data) != digest):
                raise StoreError("inconsistent_context")
            evidence[(source_type, instance, epoch, segment)] = (digest, context)
            segment_key = (source_type, instance, segment)
            physical = tuple(context[k] for k in ("segment_sha256", "segment_byte_count",
                                                  "range_count", "ranges_sha256", "continuity",
                                                  "evidence_kind"))
            if segment_key in segment_identity and segment_identity[segment_key] != physical:
                raise StoreError("inconsistent_evidence")
            segment_identity[segment_key] = physical
        count = 0
        progress = {}
        used_evidence = set()
        coordinates = {}
        records = db.execute("""SELECT e.source_type,e.source_instance_id,e.source_event_id,
            e.epoch,e.segment_id,e.byte_start,e.byte_end,e.record_ordinal,e.coverage_sequence,
            e.context_digest,e.envelope_digest,e.envelope_bytes,e.commit_sequence,e.commit_id,
            p.payload_bytes,r.receipt_bytes,r.receipt_digest FROM committed_envelope AS e
            LEFT JOIN canonical_payload AS p USING(source_type,source_instance_id,source_event_id)
            LEFT JOIN immutable_receipt AS r USING(source_type,source_instance_id,source_event_id)
            ORDER BY e.source_type,e.source_instance_id,e.commit_sequence""")
        for row in records:
            (source_type, instance, event_id, epoch, segment, start, end, ordinal, coverage,
             context_digest, envelope_digest, envelope_bytes, sequence, commit_id, payload,
             receipt_bytes, receipt_digest) = row
            try:
                envelope, decoded_payload = inspect_envelope(envelope_bytes)
                receipt = self._inspect_receipt(receipt_bytes, receipt_digest, envelope, sequence, commit_id)
            except StoreError:
                raise StoreError("inconsistent_commit") from None
            if (payload != decoded_payload or source_type != envelope["source_type"] or
                    instance != envelope["source_instance_id"] or event_id != envelope["source_event_id"] or
                    (epoch, segment, start, end, ordinal, coverage, context_digest, envelope_digest) !=
                    tuple(envelope[k] for k in ("epoch", "segment_id", "byte_start", "byte_end",
                                                "record_ordinal", "coverage_sequence", "context_digest", "envelope_digest")) or
                    evidence.get((source_type, instance, epoch, segment)) !=
                    (context_digest, envelope["context"]) or
                    history.get((receipt["principal"], receipt["authorization_generation"])) !=
                    (source_type, instance, "ingest", ENVELOPE_VERSION, 1) or
                    receipt["database_incarnation"] != owner[0][0]):
                raise StoreError("inconsistent_commit")
            key = (source_type, instance)
            coordinate_key = (source_type, instance, epoch, segment)
            self._check_coordinates(coordinates, coordinate_key, envelope, "inconsistent_position")
            prior = progress.get(key, 0)
            if sequence != prior + 1:
                raise StoreError("inconsistent_commit")
            progress[key] = sequence
            count += 1
            used_evidence.add((source_type, instance, epoch, segment))
        if (any(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] != count
                    for table in ("canonical_payload", "immutable_receipt"))):
            raise StoreError("inconsistent_capacity")
        for source_type, instance, next_sequence in db.execute("SELECT * FROM namespace"):
            if (source_type != SOURCE_TYPE or type(instance) is not str or
                    _NAME.fullmatch(instance) is None or
                    next_sequence != progress.get((source_type, instance), 0) + 1):
                raise StoreError("inconsistent_progress")
        if set(evidence) != used_evidence:
            raise StoreError("inconsistent_evidence")
        epochs = {}
        for source_type, instance, epoch, _segment in evidence:
            key = (source_type, instance)
            if key in epochs and epochs[key] != epoch:
                raise StoreError("inconsistent_evidence")
            epochs[key] = epoch
        previous = {}
        for source_type, instance, segment, start, end in db.execute(
                "SELECT source_type,source_instance_id,segment_id,byte_start,byte_end "
                "FROM committed_envelope ORDER BY source_type,source_instance_id,segment_id,byte_start"):
            key = (source_type, instance, segment)
            if not _natural(start) or not _natural(end, 1) or start >= end or start < previous.get(key, 0):
                raise StoreError("inconsistent_position")
            previous[key] = end

    def _logical_usage(self):
        """BLOB bytes plus fixed upper bounds for the supported logical row fields."""
        db = self.connection
        total = CONTROL_METADATA_RESERVE  # owner_state
        for table, blob, reserve in (("committed_envelope", "envelope_bytes", RECORD_METADATA_RESERVE),
                                     ("canonical_payload", "payload_bytes", RECORD_METADATA_RESERVE),
                                     ("immutable_receipt", "receipt_bytes", RECORD_METADATA_RESERVE),
                                     ("segment_evidence", "context_bytes", EVIDENCE_METADATA_RESERVE)):
            count, size = db.execute(
                f"SELECT count(*),coalesce(sum(length(CAST({blob} AS BLOB))),0) FROM {table}"
            ).fetchone()
            total += size + count * reserve
        for table in ("namespace", "principal_binding", "authorization_history"):
            total += db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] * CONTROL_METADATA_RESERVE
        return total

    def _enabled_count(self):
        return self.connection.execute(
            "SELECT count(*) FROM principal_binding WHERE enabled=1").fetchone()[0]

    def _capacity_preflight(self):
        """Reject oversized state using SQL aggregates before fetching evidence BLOBs."""
        db = self.connection
        counts = {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                  for table in ("namespace", "principal_binding", "authorization_history",
                                "segment_evidence", "committed_envelope", "canonical_payload",
                                "immutable_receipt")}
        enabled = self._enabled_count()
        if (counts["principal_binding"] > MAX_PRINCIPALS or
                counts["authorization_history"] + enabled > MAX_AUTH_HISTORY or
                counts["committed_envelope"] > self.max_records or
                counts["canonical_payload"] > self.max_records or
                counts["immutable_receipt"] > self.max_records or
                counts["segment_evidence"] > self.max_records or
                counts["namespace"] > MAX_PRINCIPALS or
                self._logical_usage() + enabled * CONTROL_METADATA_RESERVE > self.max_logical_bytes):
            raise StoreError("inconsistent_capacity")
        for table, blob, limit in (("committed_envelope", "envelope_bytes", MAX_ENVELOPE),
                                   ("canonical_payload", "payload_bytes", MAX_PAYLOAD),
                                   ("immutable_receipt", "receipt_bytes", MAX_RECEIPT),
                                   ("segment_evidence", "context_bytes", MAX_CONTEXT)):
            maximum = db.execute(
                f"SELECT coalesce(max(length(CAST({blob} AS BLOB))),0) FROM {table}"
            ).fetchone()[0]
            if not _natural(maximum, 0, limit):
                raise StoreError("inconsistent_capacity")
        # All other persisted text is bounded by the schema's supported names,
        # digests, IDs and literal source/operation values before Python fetches it.
        text_bounds = {
            "owner_state": (("incarnation", 32),),
            "namespace": (("source_type", 24), ("source_instance_id", 64)),
            "principal_binding": (("principal", 64), ("source_type", 24),
                                  ("source_instance_id", 64), ("operation", 6)),
            "authorization_history": (("principal", 64), ("source_type", 24),
                                      ("source_instance_id", 64), ("operation", 6)),
            "segment_evidence": (("source_type", 24), ("source_instance_id", 64),
                                 ("segment_id", 64), ("context_digest", 64)),
            "committed_envelope": (("source_type", 24), ("source_instance_id", 64),
                                   ("source_event_id", 35), ("segment_id", 64),
                                   ("context_digest", 64), ("envelope_digest", 64),
                                   ("commit_id", 32)),
            "canonical_payload": (("source_type", 24), ("source_instance_id", 64),
                                  ("source_event_id", 35)),
            "immutable_receipt": (("source_type", 24), ("source_instance_id", 64),
                                  ("source_event_id", 35), ("receipt_digest", 64)),
        }
        for table, columns in text_bounds.items():
            for column, limit in columns:
                maximum = db.execute(
                    f"SELECT coalesce(max(length(CAST({column} AS BLOB))),0) FROM {table}").fetchone()[0]
                if not _natural(maximum, 0, limit):
                    raise StoreError("inconsistent_capacity")

    @staticmethod
    def _check_coordinates(known, key, envelope, code):
        """Check only relationships established by compact synthetic coordinates."""
        current = (envelope["record_ordinal"], envelope["coverage_sequence"],
                   envelope["byte_start"], envelope["byte_end"])
        ordinals, positions, offset = known.setdefault(key, ([], {}, None))
        index = bisect.bisect_left(ordinals, current[0])
        if index < len(ordinals) and ordinals[index] == current[0]:
            raise StoreError(code)
        if offset is not None and current[0] - current[1] != offset:
            raise StoreError(code)
        adjacent = [positions[ordinals[i]] for i in (index - 1, index)
                    if 0 <= i < len(ordinals)]
        for ordinal, coverage, start, end in adjacent:
            if (current[0] - current[1] != ordinal - coverage or
                    (current[0] > ordinal and
                     current[2] - end < current[0] - ordinal - 1) or
                    (current[0] < ordinal and
                     start - current[3] < ordinal - current[0] - 1) or
                    (current[0] == ordinal + 1 and current[2] != end) or
                    (ordinal == current[0] + 1 and start != current[3])):
                raise StoreError(code)
        ordinals.insert(index, current[0])
        positions[current[0]] = current
        known[key] = (ordinals, positions, current[0] - current[1])

    @staticmethod
    def _inspect_receipt(data, digest, envelope, sequence, commit_id):
        value = _strict_json(data, MAX_RECEIPT, "inconsistent_receipt")
        if (type(value) is not dict or set(value) != _RECEIPT_KEYS or
                _digest(b"BG-T2-receipt-v1", data) != digest or
                value["version"] != RECEIPT_VERSION or type(value["version"]) is not int or
                not _natural(value["commit_sequence"], 1) or value["commit_sequence"] != sequence or
                not _natural(value["epoch"], 1) or
                not _natural(value["coverage_sequence"], 1, 10000) or
                value["commit_id"] != commit_id or type(commit_id) is not str or _UUID.fullmatch(commit_id) is None or
                type(value["database_incarnation"]) is not str or
                _UUID.fullmatch(value["database_incarnation"]) is None or
                type(value["principal"]) is not str or _NAME.fullmatch(value["principal"]) is None or
                not _natural(value["authorization_generation"], 1, MAX_AUTH_HISTORY) or
                any(value[k] != envelope[k] for k in ("source_type", "source_instance_id",
                    "source_event_id", "epoch", "coverage_sequence", "canonical_sha256",
                    "semantic_fingerprint", "context_digest", "envelope_digest"))):
            raise StoreError("inconsistent_receipt")
        return value

    def _before_commit(self, _stage):
        pass

    def _after_commit(self, _stage):
        pass

    def _after_envelope_write(self):
        pass

    def _transaction(self, stage, action):
        self._check_owner()
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            result = action()
            self._before_commit(stage)
            self.connection.commit()
            self._after_commit(stage)
            return result
        except BaseException as error:
            if self.connection.in_transaction:
                try:
                    self.connection.rollback()
                except BaseException:
                    pass  # Preserve the transaction failure, including SQLite I/O errors.
            if _storage_io_error(error):
                raise StoreError("storage_io_failure") from error
            raise

    def _gate(self):
        row = self.connection.execute("SELECT recovery_required FROM owner_state WHERE singleton=1").fetchone()
        if row != (0,):
            raise StoreError("declared_restore_blocked")

    def bind_principal(self, principal: str, instance: str):
        """Trusted offline control interface, not a remote credential endpoint."""
        if (type(principal) is not str or _NAME.fullmatch(principal) is None or
                type(instance) is not str or _NAME.fullmatch(instance) is None):
            raise StoreError("invalid_binding")
        def action():
            self._gate()
            db = self.connection
            row = db.execute("SELECT generation FROM principal_binding WHERE principal=?", (principal,)).fetchone()
            if (db.execute("SELECT 1 FROM namespace WHERE source_type=? AND source_instance_id=?",
                           (SOURCE_TYPE, instance)).fetchone() is None and
                    db.execute("SELECT count(*) FROM namespace").fetchone()[0] >= MAX_PRINCIPALS):
                raise StoreError("capacity_exhausted")
            if row:
                generation = row[0] + 1
                db.execute("INSERT OR IGNORE INTO namespace VALUES(?,?,1)", (SOURCE_TYPE, instance))
                db.execute("UPDATE principal_binding SET source_instance_id=?,generation=?,enabled=1 WHERE principal=?",
                           (instance, generation, principal))
            else:
                if db.execute("SELECT count(*) FROM principal_binding").fetchone()[0] >= MAX_PRINCIPALS:
                    raise StoreError("capacity_exhausted")
                generation = 1
                db.execute("INSERT OR IGNORE INTO namespace VALUES(?,?,1)", (SOURCE_TYPE, instance))
                db.execute("INSERT INTO principal_binding VALUES(?,?,?,?,?,?,1)",
                           (principal, SOURCE_TYPE, instance, "ingest", ENVELOPE_VERSION, generation))
            if db.execute("SELECT count(*) FROM authorization_history").fetchone()[0] >= MAX_AUTH_HISTORY:
                raise StoreError("capacity_exhausted")
            if generation >= MAX_AUTH_HISTORY:
                raise StoreError("capacity_exhausted")
            db.execute("INSERT INTO authorization_history VALUES(?,?,?,?,?,?,1)",
                       (principal, generation, SOURCE_TYPE, instance, "ingest", ENVELOPE_VERSION))
            enabled = self._enabled_count()
            history = db.execute("SELECT count(*) FROM authorization_history").fetchone()[0]
            if (history + enabled > MAX_AUTH_HISTORY or
                    self._logical_usage() + enabled * CONTROL_METADATA_RESERVE > self.max_logical_bytes):
                raise StoreError("capacity_exhausted")
            return PrincipalContext(principal, generation)
        return self._transaction("binding", action)

    def revoke_principal(self, principal: str):
        def action():
            self._gate()
            row = self.connection.execute("SELECT generation,source_type,source_instance_id,operation,envelope_version,enabled FROM principal_binding WHERE principal=?",
                                          (principal,)).fetchone()
            if row is None:
                raise StoreError("unknown_principal")
            if row[5] == 0:
                return
            self.connection.execute("UPDATE principal_binding SET generation=?,enabled=0 WHERE principal=?",
                                    (row[0] + 1, principal))
            if self.connection.execute("SELECT count(*) FROM authorization_history").fetchone()[0] >= MAX_AUTH_HISTORY:
                raise StoreError("capacity_exhausted")
            self.connection.execute("INSERT INTO authorization_history VALUES(?,?,?,?,?,?,0)",
                                    (principal, row[0] + 1, *row[1:5]))
            if self._logical_usage() > self.max_logical_bytes:
                raise StoreError("capacity_exhausted")
        self._transaction("revoke", action)

    def declare_restore(self):
        self._transaction("restore", lambda: self.connection.execute(
            "UPDATE owner_state SET recovery_required=1 WHERE singleton=1 AND recovery_required=0"))

    def receive(self, context: PrincipalContext, envelope_bytes: bytes) -> ReceiptResponse:
        if (type(context) is not PrincipalContext or type(context.principal) is not str or
                _NAME.fullmatch(context.principal) is None or not _natural(context.generation, 1)):
            raise StoreError("unauthorized")
        def action():
            self._gate()
            db = self.connection
            binding = db.execute("SELECT source_type,source_instance_id,operation,envelope_version,generation,enabled "
                                 "FROM principal_binding WHERE principal=?", (context.principal,)).fetchone()
            if binding is None or binding[5] != 1:
                raise StoreError("unauthorized")
            if binding[4] != context.generation:
                raise StoreError("stale_authorization")
            if binding[2:4] != ("ingest", ENVELOPE_VERSION):
                raise StoreError("unauthorized")
            envelope, payload = inspect_envelope(envelope_bytes)
            source_type, instance = binding[:2]
            if (envelope["source_type"], envelope["source_instance_id"]) != (source_type, instance):
                raise StoreError("unauthorized_namespace")
            event_id = envelope["source_event_id"]
            previous = db.execute("SELECT epoch,segment_id,byte_start,byte_end,record_ordinal,"
                                  "coverage_sequence,context_digest,envelope_digest,envelope_bytes,"
                                  "commit_sequence,commit_id FROM committed_envelope "
                                  "WHERE source_type=? AND source_instance_id=? AND source_event_id=?",
                                  (source_type, instance, event_id)).fetchone()
            if previous:
                if previous[8] != envelope_bytes:
                    raise StoreError("identity_conflict")
                if previous[:8] != tuple(envelope[k] for k in ("epoch", "segment_id", "byte_start",
                        "byte_end", "record_ordinal", "coverage_sequence", "context_digest",
                        "envelope_digest")):
                    raise StoreError("incomplete_commit")
                evidence = db.execute("SELECT context_digest,context_bytes FROM segment_evidence "
                                      "WHERE source_type=? AND source_instance_id=? AND epoch=? AND segment_id=?",
                                      (source_type, instance, envelope["epoch"], envelope["segment_id"])).fetchone()
                if evidence != (envelope["context_digest"], _json_bytes(envelope["context"])):
                    raise StoreError("incomplete_commit")
                stored = db.execute("SELECT payload_bytes FROM canonical_payload WHERE source_type=? "
                                    "AND source_instance_id=? AND source_event_id=?",
                                    (source_type, instance, event_id)).fetchone()
                receipt = db.execute("SELECT receipt_bytes,receipt_digest FROM immutable_receipt WHERE source_type=? "
                                     "AND source_instance_id=? AND source_event_id=?",
                                     (source_type, instance, event_id)).fetchone()
                if stored is None or stored[0] != payload or receipt is None:
                    raise StoreError("incomplete_commit")
                try:
                    value = self._inspect_receipt(receipt[0], receipt[1], envelope, previous[9], previous[10])
                except StoreError:
                    raise StoreError("incomplete_commit") from None
                owner = db.execute("SELECT incarnation FROM owner_state WHERE singleton=1").fetchone()[0]
                historic = db.execute("SELECT source_type,source_instance_id,operation,envelope_version,enabled "
                                      "FROM authorization_history WHERE principal=? AND generation=?",
                                      (value["principal"], value["authorization_generation"])).fetchone()
                if (value["database_incarnation"] != owner or
                        historic != (source_type, instance, "ingest", ENVELOPE_VERSION, 1)):
                    raise StoreError("incomplete_commit")
                return ReceiptResponse("replayed", receipt[0], receipt[1])
            position = db.execute("SELECT 1 FROM committed_envelope WHERE source_type=? AND source_instance_id=? "
                                  "AND segment_id=? AND byte_start<? AND byte_end>? LIMIT 1",
                                  (source_type, instance, envelope["segment_id"], envelope["byte_end"],
                                   envelope["byte_start"])).fetchone()
            if position:
                raise StoreError("position_conflict")
            if db.execute("SELECT 1 FROM committed_envelope WHERE source_type=? AND source_instance_id=? "
                          "AND segment_id=? AND record_ordinal=?",
                          (source_type, instance, envelope["segment_id"],
                           envelope["record_ordinal"])).fetchone():
                raise StoreError("position_conflict")
            if db.execute("SELECT 1 FROM committed_envelope WHERE source_type=? AND source_instance_id=? "
                          "AND epoch=? AND coverage_sequence=?", (source_type, instance,
                          envelope["epoch"], envelope["coverage_sequence"])).fetchone():
                raise StoreError("coverage_conflict")
            evidence_key = (source_type, instance, envelope["epoch"], envelope["segment_id"])
            context_bytes = _json_bytes(envelope["context"])
            epoch_segment = db.execute("SELECT segment_id FROM segment_evidence WHERE source_type=? "
                                       "AND source_instance_id=? AND epoch=?",
                                       (source_type, instance, envelope["epoch"])).fetchone()
            if epoch_segment and epoch_segment[0] != envelope["segment_id"]:
                raise StoreError("context_conflict")
            if db.execute("SELECT 1 FROM segment_evidence WHERE source_type=? AND source_instance_id=? "
                          "AND epoch<>? LIMIT 1", (source_type, instance, envelope["epoch"])).fetchone():
                raise StoreError("context_conflict")
            saved_evidence = db.execute("SELECT context_digest,context_bytes FROM segment_evidence "
                                        "WHERE source_type=? AND source_instance_id=? AND epoch=? AND segment_id=?",
                                        evidence_key).fetchone()
            if saved_evidence and saved_evidence != (envelope["context_digest"], context_bytes):
                raise StoreError("context_conflict")
            coordinate_key = (source_type, instance, envelope["epoch"], envelope["segment_id"])
            neighbors = db.execute("SELECT record_ordinal,coverage_sequence,byte_start,byte_end "
                "FROM committed_envelope WHERE source_type=? AND source_instance_id=? "
                "AND epoch=? AND segment_id=? AND record_ordinal<? ORDER BY record_ordinal DESC LIMIT 1",
                (*coordinate_key, envelope["record_ordinal"])).fetchall()
            neighbors += db.execute("SELECT record_ordinal,coverage_sequence,byte_start,byte_end "
                "FROM committed_envelope WHERE source_type=? AND source_instance_id=? "
                "AND epoch=? AND segment_id=? AND record_ordinal>? ORDER BY record_ordinal LIMIT 1",
                (*coordinate_key, envelope["record_ordinal"])).fetchall()
            known = {}
            for ordinal, coverage, start, end in neighbors:
                # The committed state is audited at open; here only its nearest
                # ordinal neighbors are needed for a new insertion.
                ordinals, positions, offset = known.setdefault(coordinate_key, ([], {}, None))
                bisect.insort(ordinals, ordinal)
                positions[ordinal] = (ordinal, coverage, start, end)
                known[coordinate_key] = (ordinals, positions, ordinal - coverage)
            self._check_coordinates(known, coordinate_key, envelope, "position_conflict")
            count = db.execute("SELECT count(*) FROM committed_envelope").fetchone()[0]
            logical = self._logical_usage()
            if count >= self.max_records:
                raise StoreError("capacity_exhausted")
            sequence = db.execute("SELECT next_commit_sequence FROM namespace WHERE source_type=? "
                                  "AND source_instance_id=?", (source_type, instance)).fetchone()[0]
            owner = db.execute("SELECT incarnation FROM owner_state WHERE singleton=1").fetchone()[0]
            commit_id = secrets.token_hex(16)
            receipt_value = {"version": RECEIPT_VERSION, "source_type": source_type,
                "source_instance_id": instance, "source_event_id": event_id,
                "epoch": envelope["epoch"], "coverage_sequence": envelope["coverage_sequence"],
                "canonical_sha256": envelope["canonical_sha256"],
                "semantic_fingerprint": envelope["semantic_fingerprint"],
                "context_digest": envelope["context_digest"],
                "envelope_digest": envelope["envelope_digest"],
                "database_incarnation": owner, "commit_sequence": sequence,
                "commit_id": commit_id, "principal": context.principal,
                "authorization_generation": context.generation}
            receipt_bytes = _json_bytes(receipt_value)
            if len(receipt_bytes) > MAX_RECEIPT:
                raise StoreError("invalid_receipt")
            receipt_digest = _digest(b"BG-T2-receipt-v1", receipt_bytes)
            added = len(envelope_bytes) + len(payload) + len(receipt_bytes) + 3 * RECORD_METADATA_RESERVE
            if not saved_evidence:
                added += len(context_bytes) + EVIDENCE_METADATA_RESERVE
            if logical + added + self._enabled_count() * CONTROL_METADATA_RESERVE > self.max_logical_bytes:
                raise StoreError("capacity_exhausted")
            if not saved_evidence:
                db.execute("INSERT INTO segment_evidence VALUES(?,?,?,?,?,?)",
                           (*evidence_key, envelope["context_digest"], context_bytes))
            db.execute("INSERT INTO committed_envelope VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (source_type, instance, event_id, envelope["epoch"], envelope["segment_id"],
                        envelope["byte_start"], envelope["byte_end"], envelope["record_ordinal"],
                        envelope["coverage_sequence"], envelope["context_digest"],
                        envelope["envelope_digest"], envelope_bytes, sequence, commit_id))
            self._after_envelope_write()
            db.execute("INSERT INTO canonical_payload VALUES(?,?,?,?)", (source_type, instance, event_id, payload))
            db.execute("INSERT INTO immutable_receipt VALUES(?,?,?,?,?)",
                       (source_type, instance, event_id, receipt_bytes, receipt_digest))
            db.execute("UPDATE namespace SET next_commit_sequence=? WHERE source_type=? AND source_instance_id=?",
                       (sequence + 1, source_type, instance))
            return ReceiptResponse("committed", receipt_bytes, receipt_digest)
        try:
            return self._transaction("t2", action)
        except sqlite3.IntegrityError:
            raise StoreError("conflict_or_corruption") from None
