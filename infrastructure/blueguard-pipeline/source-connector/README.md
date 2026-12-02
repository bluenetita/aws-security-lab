# Source Connector local foundation (WP-1A.1)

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

The assignment schema reserves composite epoch/initial-segment membership and
cross-epoch uniqueness constraints. Managed SQLite connections enable
`recursive_triggers`, and insertion guards reject `INSERT OR REPLACE` of
existing evidence even on a separate connection with that setting disabled.
`new_source_event_id()` only generates an opaque candidate. No
assignment is persisted by WP-1A.1 because a future T1 must atomically bind
assignment, immutable payload, pending coverage and checkpoint. The current
checkpoint cannot advance. There is no delivery, receipt, publisher, API,
Manager reader or operational source admission.

Run the focused synthetic tests with Linux Python and native Linux temporary
storage:

```bash
python3 -B -m unittest discover -s tests/host_pipeline -p 'test_source_connector_local.py' -v
```

Tests create SQLite files under Python's temporary directory and terminate
only their own child processes. They exercise process termination before and
after T0a/T0b commit, not host power loss. SQLite constraints and the directory
lock do not defend against privileged tampering or an undetectable rollback of
the database and every independent anchor. The declared-restore gate has no
automatic clearance path; reconciliation and N-08 remain future work.
