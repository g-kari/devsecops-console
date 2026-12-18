# Preparing an offline Trivy CI import

`Prepare` connects the [CI artifact verification](../trivyartifact/README.md)
to the existing Trivy parser and offline store batch validator. It is not a
CLI flag, upload route, downloader, scheduled collector, or production setting.

- Pass a separately configured ingestion scope and independently verified CI
  expectation. The function uses the verified bytes and trusted observation time.
  A failed or incomplete source or report does not yield any importable batch.
- The run ID is stable for the configured scope and the trusted repository,
  workflow, run, attempt and artifact IDs. The verified report digest remains
  separate. The existing store therefore treats the same batch as a replay and
  rejects changed report bytes under the same ID.
- A verified report, including an explicit empty report, is **partial coverage**:
  it cannot resolve previously seen findings by omission. The parser continues to
  preserve filesystem and image provenance, and fix availability is not resolution.
- The return value has not been written. Opening/selecting a database, retry,
  remote collection, authentication and triggering jobs remain separate.
