# WP-2A offline synthetic central ingestion

The blueguard_central_store.py module implements only the owner-approved WP-2A
T2 slice. It is a host-side standard-library module with a separate SQLite
database. It does not read a Manager, send network traffic, authenticate real
callers, record a local acknowledgment, retire T1 pending entries, or publish
data. The only accepted source is synthetic_fixture_stream with synthetic-v1.
The T1 source code and schema are unchanged.

## Byte contracts

Envelope v1 is UTF-8 JSON with sorted object keys, compact comma/colon
separators, no whitespace, duplicate keys, unknown fields, NaN or Infinity,
and no alternative representation of the same value. Integers must be JSON
integers, not booleans. The entire envelope is at most 131,072 bytes.
canonical_payload_b64 is unpadded base64url of the exact original canonical
synthetic JSON payload bytes (at most 65,536 bytes); the receiver round-trips
the base64 and checks canonical JSON without re-normalizing it.

The envelope fields are: version, source_type, source_instance_id,
source_event_id, profile, profile_digest, epoch, segment_id, byte_start,
byte_end, record_ordinal, coverage_sequence, checkpoint_version, next_byte,
raw_sha256, semantic_fingerprint, canonical_payload_b64, canonical_sha256,
context, context_digest, and envelope_digest. Values retain their committed
T1 meanings. There is no invented acquisition timestamp or M4 canonical ID.

The compact context fields are activation_b, activation_c, witness_sha256,
segment_sha256, segment_byte_count, range_count, ranges_sha256, continuity,
and evidence_kind. Context is limited to 4,096 canonical JSON bytes. A
test-only T1 adapter derives ranges_sha256 from the UTF-8 bytes of T1's
persisted complete_ranges_json. It derives witness_sha256 by hashing the
canonical context without that field using the BG-T2-witness-v1 domain. The
full range list is never copied into each envelope. The receiver verifies
the compact reference's internal encoding and hash, but cannot independently
prove the omitted ranges, segment bytes, original raw record, synthetic
continuity assertion, or meaning of the supplied semantic fingerprint.

Schema v1 supports one initial activation epoch and segment per namespace,
matching committed T1. The initial epoch is any positive integer; T1 does not
require it to equal 1. Rotation and later epoch semantics require a reviewed
new contract. The receiver checks 1 <= range_count <= min(10,000,
segment_byte_count), B <= C, and a record wholly inside the segment after C.
Ordinal is below range_count; coverage sequence is between 1 and range_count
and at most ordinal+1. Earlier and later complete ranges need at least one
byte each. With C=0, ordinal zero starts at zero and coverage is ordinal+1.
A first covered record starts exactly at C. Across delivered records, ordinal
minus coverage is constant, byte order follows ordinal order, and adjacent
ordinals have adjacent ranges. For ordinals i < j, byte_start_j - byte_end_i
must be at least j - i - 1, reserving one byte for each omitted ordinal.
Admission and startup audit apply the same check. Delivery may arrive in any
order; missing earlier coverage is never inferred as centrally committed. A segment ID
cannot acquire incompatible physical digest, byte count, range count, range
digest, continuity or evidence kind. Activation B/C is epoch context, separate
from immutable segment identity. These necessary checks cannot prove the
omitted ranges or original segment bytes.

All digests are lowercase SHA-256 hexadecimal. canonical_sha256 hashes the
original payload bytes. context_digest hashes the ASCII domain
BG-T2-context-v1 followed by one zero byte and canonical context bytes.
envelope_digest hashes BG-T2-envelope-v1, a zero byte, and canonical envelope
bytes without envelope_digest. receipt_digest hashes BG-T2-receipt-v1, a zero
byte, and exact receipt bytes. These domain-separated digests are distinct
from raw_sha256 and the supplied semantic_fingerprint. The receiver recomputes
payload, compact witness-reference, context and envelope digests. Raw digest
and semantic fingerprint are syntax-checked and compared on replay, not
verified against source bytes or semantics.

Receipt v1 is canonical UTF-8 JSON (at most 4,096 bytes) containing version,
source_type, source_instance_id, source_event_id, epoch, coverage_sequence,
canonical_sha256, semantic_fingerprint, context_digest, envelope_digest,
database_incarnation, commit_sequence, commit_id, principal, and
authorization_generation. Exact receipt bytes and receipt digest are
persisted. Replay returns those exact bytes; mutable response status is
outside the receipt.

## Database and transaction

CentralStore.create(directory) alone initializes a new private directory.
CentralStore(directory) opens an existing database; it never creates missing
state. One Linux owner locks the directory inode with flock, checks stable
directory/database paths and private permissions, and uses SQLite DELETE
journal mode, synchronous=EXTRA, foreign keys, recursive triggers and
exclusive connection locking. Schema/application version 1 is exact;
unsupported or inconsistent stores refuse without migration or repair.
Triggers block replacement, update and deletion of committed evidence and
receipts, including INSERT OR REPLACE with recursive triggers disabled.
This protects ordinary accidental writes, not same-owner or privileged
database/schema tampering.

The receiver-owned synthetic principal_binding and append-only
authorization_history bind a trusted test principal to namespace, ingest
operation, envelope version and generation. PrincipalContext is a separate
argument, never envelope content. bind_principal, revoke_principal,
declare_restore and receive use the same owner and SQLite transaction domain.
Revocation committed before ingestion prevents it. A stale generation,
unknown principal, namespace override or declared restore blocks new
submission and replay. History records the binding at commit; a historical
receipt does not authorize a present caller. This is a test trust model, not
authentication against a caller with code execution.
Normal admission reserves one authorization-history slot and its charged
logical bytes for every enabled principal. Binding and rebinds preserve the
reserve atomically with T2. Repeated revocation of a disabled principal does
not advance generation or append history. A rebind invalidates the old
context; currently authorized replay still returns historical receipt bytes.
Arbitrary ENOSPC, I/O or host failure can prevent durable revocation.

Each T2 BEGIN IMMEDIATE transaction checks authorization and restore state,
validates the envelope, refuses identity/position/coverage/context conflicts,
then checks capacity before inserting segment evidence, complete envelope
bytes, exact payload bytes and immutable receipt. The namespace's central
commit sequence advances in the same transaction. The independently random
commit ID and immutable database incarnation are coordinates, not rollback
detectors. A response succeeds only after commit. Equivalent replay checks
current authorization and complete committed payload/evidence/receipt
coverage, returning the original receipt without new capacity admission or
commit coordinate. Central records may arrive out of source order; the
maximum source coverage sequence is never a contiguous delivered prefix.

Default synthetic limits are 10,000 central records and 33,554,432 logical
bytes. The logical budget sums independently persisted envelope, payload,
receipt and context BLOB bytes plus conservative metadata reserves for every
record, evidence and control row: 768 bytes per record row, 512 per evidence
row and 256 per control row. These fixed charges cover the supported bounded
logical fields; they do not model SQLite pages, indexes or journal allocation.
Principal, namespace and history counts are independently bounded, with one history slot
reserved per enabled principal. Tests may supply smaller limits. These are
admission limits, not disk quotas or guarantees about filesystem space,
journal headroom, peak memory, throughput, retention or host power loss.
Startup checks table counts, aggregate logical bytes and per-BLOB/text lengths
before fetching evidence BLOBs. It then streams a complete row audit, verifies schema and relational
integrity, hashes and exact encoding, authorization history, commit sequence,
receipt and payload coverage, and refuses inconsistent state. A declared
restore durably blocks reopening, ingestion and replay. There is no automatic
clearance, restore reconciliation, incarnation rollover or universal
rollback detection.
Logical exhaustion reports capacity_exhausted for admission; SQLite full,
I/O and open failures, including connection, transaction start and commit,
report storage_io_failure, while other filesystem
exceptions remain distinct. Startup over-limit state reports
inconsistent_capacity. Logical bounds do not establish peak RSS or protect
against an arbitrarily malformed database file.

Focused tests use Linux Python and native Linux temporary SQLite storage:

    python3 -B -m unittest discover -s tests/host_pipeline -p 'test_central_ingestion.py' -q

The tests terminate only their own child processes. They are process-level
synthetic evidence and do not satisfy N-08 host-crash validation or source
admission.
