# Preparing an offline Trivy CI import

`Prepare` connects the [CI artifact verification](../trivyartifact/README.md)
to the existing Trivy parser and offline store batch validator. The
[offline CLI](../../docs/trivy-ci-replay.md) uses the prepared batch directly.

- Pass a separately configured ingestion scope and independently verified CI
  expectation. The function uses the verified bytes and trusted observation time.
  A failed or incomplete source or report does not yield any importable batch.
- The run ID remains stable for the configured scope, lowercased repository,
  workflow, run, attempt and artifact IDs. The store persists this identity
  with the verified target, commit and scanner version in `ingest_runs.body_json`
  under `trivy_ci`. The `trivy-ci-v1` receipt binds them to the report digest,
  observation time and normalized batch. Changing any of those inputs under
  the same ID conflicts, even if both supplied JSON records agree.
- Legacy rows remain readable and local imports retain their v1 receipts.
  A CI replay cannot establish the original provenance of a legacy receipt
  missing it, so the store returns a conflict and leaves that row unchanged.
- A verified report, including an explicit empty report, is **partial coverage**:
  it cannot resolve previously seen findings by omission. The parser continues to
  preserve filesystem and image provenance, and fix availability is not resolution.
- The return value has not been written. Opening/selecting a database, retry,
  remote collection, authentication and triggering jobs remain separate.
