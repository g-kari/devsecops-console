# Synthetic reserved manual refresh

`enrichmentrefresh.NewReservedManualController` is an internal, explicitly
injected path for one synthetic page at a time. Construction performs no I/O.
The caller owns one consistent repository, a fixture fetcher, a clock and a run
UUID factory. No startup, HTTP, configuration, UI or scheduler selects it. The
ordinary manual, preserving and [journal controllers](security-enrichment-journal-adapter.md)
keep their existing behavior.

## Admission and execution

1. Supply an operation UUID, a correlation intent UUID, an expected idle
   generation and the exact connector, after and limit. These identifiers have
   no authentication role. The controller checks the entire binding for local
   replay, reserves its busy slot and retains the sequence-one checkpoint,
   canonical digest and reservation request before calling Store.
2. Only the same call's successful, non-replayed
   [reservation](security-enrichment-operation-reservation.md) acknowledgement
   with the exact IDs, connector, next generation, sequence and digest permits
   scanning. While calling, a snapshot has no outcome or cursor advance.
3. For a page with targets the shared Service prepares one run UUID and exact
   start time. Its private repository is also its checkpoint sink. Each phase
   appends the prepared checkpoint with the original root and previous digest,
   then applies only that acknowledged head through the
   [fenced API](security-enrichment-fenced-write.md). Apply takes its business
   data from that checkpoint. Only a fresh matched running Begin permits one
   fetch. Generic journal and business writes are absent from the injected
   interface. The existing adopted-source guard continues through positive idle.
4. Complete or Fail must freshly prove the corresponding business result.
   Before appending the returned checkpoint, the controller requires the exact
   success receipt computed from its retained Completion with Store's canonical
   normalization. Even a well-formed but different receipt leaves the Complete
   head active and prevents release. Begin and Fail require an empty receipt.
   A nonpending returned checkpoint goes through pure terminal inspection and
   [atomic Store release](security-enrichment-atomic-release.md). The controller
   checks the returned certificate and digest against the retained root, head,
   run ID and receipt before publishing a terminal result. A legal no-run path
   uses sequence two and no business write. A pending outcome never releases.

The caller context covers normal work. A canceled fetch can report an exact
failed attempt using the existing single two-second cleanup budget shared by
failure preservation, Apply, terminal preservation and release. Each dependency
must honor its context. No new timeout is started for an individual write.
A panic or unreturned dependency can leave the calling slot occupied.

## Uncertainty, copies and limits

Any uncertain reservation, append, Apply or release stops further writes.
A stale generation, conflict, malformed acknowledgement, lost return or replay
cannot authorize more work. The controller conservatively retains a pending
record and blocks fresh calls for that source even if the database transaction
actually committed or rolled back. Other sources remain subject to Store
admission. The Service's ordinary readback hooks return unknown locally.
Neither read-only Store proof nor the separate journal recovery feature clears
this private gate. There is no retry, replacement clock, UUID or fetch.
Matching local calls return the same cached progress, including pending.

The public Go result and snapshot contain scalar progress only. Internal
evidence includes the owned request, fresh acknowledgement when received,
latest fenced request and exact prepared values. Each dependency receives
independent bounded arguments. The existing 200-target, 1 MiB checkpoint,
4 KiB certificate and 32 MiB synthetic input limits still apply.

Each controller retains at most **16 records** including terminals. No record
is evicted or archived. A full registry still serves existing snapshots and
matching replays. Store independently permits at most **four lifetime
generations per source** including the active generation. Creating another
controller never resets that history. A restart loses local state and cannot
resume an active operation, recreate the original caller or restore a lost
acknowledgement. Only a genuinely new request with its own fresh admission can
run against an eligible idle source. Restart recovery, terminal eviction,
backup/restore and mixed-version operations require separate designs.

The tests use temporary SQLite databases, scripted clocks, synthetic EPSS/KEV
bytes, independent connections and transaction-aborting triggers. A lost return
is simulated after a successful Store call. These tests do not inject driver
Commit ambiguity or assert progress under contention.
