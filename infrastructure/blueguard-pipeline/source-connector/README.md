# Source Connector offline synthetic T0/T1 store (WP-1A.2)

`blueguard_local_store.py` is an offline, standard-library host module. It is
separate from FastAPI, the Zeek collector and the Control Plane receiver. The
only source type it accepts is an internal `synthetic_fixture_stream`; this is
not a registered M4 or live Manager source type.

Call `LocalStore.create(directory)` only for first initialization; it refuses
every pre-existing directory, including empty or interrupted state. Ordinary
`LocalStore(directory)` opens an existing database and never creates a missing
directory or database. It locks
the directory inode with Linux `flock`, verifies `DELETE` journal mode,
`synchronous=EXTRA`, foreign keys and exclusive connection locking, and refuses
unsupported schema versions, corruption, unsafe file permissions and a
declared-restore gate. There is no automatic migration or repair. T0a records
an immutable synthetic witness, observed cut B and activation intent. T0b
commits the first proven complete-record start C and the initial versioned
checkpoint in one transaction. Startup recomputes the first eligible C from
the synthetic witness and B and requires the completion and initial checkpoint
to agree. Reopening retains the original B and epoch.

Schema version 2 refuses version 1 and other unsupported stores; there is no
automatic migration or reset. Composite keys, cross-epoch event-ID uniqueness,
position uniqueness, overlap rejection and immutable triggers remain. T1
accepts one bounded `SyntheticRecord` with the active namespace, epoch and
segment, a complete newline-terminated byte range and ordinal, matching raw
bytes, raw SHA-256, canonical JSON payload SHA-256, semantic fingerprint and
profile digest. Only `synthetic-v1` is supported for acquisition. Canonical
UTF-8 JSON uses sorted keys and compact separators, with no duplicate keys,
and includes `"synthetic":true`, the internal source type and profile. The
semantic fingerprint is supplied metadata, distinct from both integrity
digests and the generated opaque event ID.

One `BEGIN IMMEDIATE` transaction checks active state, synthetic witness,
contiguity, replay and capacity, then inserts assignment, raw/canonical
recovery archive, exactly one pending membership and versioned acquisition
coverage before commit. The initial checkpoint remains immutable; the
append-only coverage ledger advances it. `activation_state()` reports the
latest covered byte and sequence. Equivalent physical replay returns its
original ID without another queue entry or advance. Equal content at a new
valid position receives a new ID. Conflicts fail closed. Archive presence is
not delivery evidence; every acquired record remains pending. There is no
receipt, retirement, central delivery, publisher, API, Manager reader or
operational source admission.

Admission bounds are 1 MiB synthetic segment evidence, 64 KiB raw record,
64 KiB canonical payload, 10,000 pending records and 10 MiB summed raw plus
canonical archive bytes. The synthetic witness also permits at most 10,000
complete ranges and 200,000 characters of persisted range JSON. That metadata
bound covers the supported 10,000-record, 1 MiB synthetic case and limits
startup parsing; it is not a real Manager retention rule. Construction and
activation refuse oversized witnesses, while startup refuses previously stored
incompatible state without repair. Startup parses each witness once and streams
assignment checks without repeating witness JSON per row. T1 checks counts,
logical bytes and the latest coverage row inside its transaction; its aggregate
capacity calculation still scales with stored payload rows, bounded by the
10,000-record limit. These
limits do not reserve filesystem space, journal headroom or production
retention. There is no automatic deletion.

The separately authorized WP-2A offline synthetic central receiver has its
own database and test-only T1 row adapter. It does not change this store,
deliver pending entries in production, record local receipts or retire them.
See the central-ingestion README in the sibling directory.

Run the focused synthetic tests with Linux Python and native Linux temporary
storage:

```bash
python3 -B -m unittest discover -s tests/host_pipeline -p 'test_source_connector_local.py' -q
```

Tests create SQLite files under Python's temporary directory and terminate
only their own child processes. They exercise process termination before and
after T0a/T0b/T1 commit, not host power loss. The synthetic witness is a test
assertion, not Manager continuity proof. Startup checks stored raw records,
including exactly one terminal LF per complete record, payload digests,
membership and coverage; the segment witness archives its
digest and complete ranges, not all original segment bytes. Replay requires a
matching supplied segment. SQLite constraints and the directory lock do not
defend against same-owner or privileged tampering or an undetectable rollback
of all local evidence. The declared-restore gate has no automatic clearance;
independent security review and N-08 remain future gates.
