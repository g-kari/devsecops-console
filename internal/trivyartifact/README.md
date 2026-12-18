# Trivy CI handoff v1 (offline)

The [offline CI mode of `import-trivy`](../../docs/trivy-ci-replay.md) uses this package to check one
GitHub Actions export sidecar and the exact uncompressed report bytes, entirely
offline. It does not acquire artifacts, authenticate the producer, execute
Trivy, resolve findings, or write to the database.

## Trust boundary

1. The caller has to independently verify the intended repository,
   full commit, workflow/run/attempt/artifact IDs, configured scan target and
   scanner version. It must positively establish scan, report export and retrieval
   success. A job conclusion alone does not verify each of those steps.
2. The caller supplies the trusted SHA-256 of the **uncompressed report bytes**,
   run start and artifact creation times, the independently verified scan
   observation in UTC, its check time and maximum acceptable run age. Do not
   build `Expected` from the sidecar/report. GitHub's archive digest is not the
   report digest.
3. The sidecar is a separate **post-upload** record: a GitHub artifact ID is
   assigned on upload, so its final ID cannot be embedded in its own original
   upload. No producer, artifact download, archive extraction or authenticated
   receipt mechanism is implemented here. A later transport must bind trusted
   identity and exact bytes, and enforce compressed and expanded size limits.
4. Only a verified snapshot is passed to the existing importer for its remaining
   report validation, finding normalization and partial-coverage semantics. Use a
   separate trusted ingestion scope, not a report path, URL or `ArtifactName`.
   Replaying the same verification input is deterministic and has no side effects.

## v1 input

An 8 KiB JSON object with exactly these case-sensitive fields, no duplicate
keys and no trailing JSON:

```json
{
  "version": "trivy-ci-report-v1",
  "source": "github-actions-trivy",
  "repository": "fixture/console",
  "commit": "abababababababababababababababababababab",
  "workflow_id": 51,
  "run_id": 62,
  "run_attempt": 2,
  "artifact_id": 73,
  "target": "linux-amd64",
  "scanner_version": "v0.68.1",
  "report_schema": 2,
  "scan_status": "success",
  "export_status": "success",
  "report_sha256": "08f171474dff7af4d6f0b058ccf1dd6b1a7384d56d857d8d2f5ced4932322aa6",
  "observed_at": "2026-12-08T18:01:00Z",
  "exported_at": "2026-12-08T18:02:00Z"
}
```

- The timing order is trusted run start ≤ trusted observation ≤ claimed export ≤
  trusted artifact creation ≤ trusted check time. The age limit is anchored to
  trusted run start. Both sidecar timestamps must be RFC 3339 UTC with `Z`.
  The sidecar observation must match `Expected.ObservedAt` exactly (the same
  instant); only that caller-supplied UTC value is returned for import. Export
  time is checked against the trusted bounds, not independently verified.
- The example digest is for the synthetic report below, without a trailing
  newline. The 10 MiB report limit matches the importer; the envelope must have
  schema 2, supported `ArtifactType`, and an explicit `Results` array.
  An explicit empty array is not proof of clean or complete coverage. Empty,
  inaccessible, malformed, stale and unsuccessful inputs do not produce a
  verified snapshot.
- Upstream [Trivy report v0.68.1](https://github.com/aquasecurity/trivy/blob/v0.68.1/pkg/types/report.go)
  can omit `Results` from its native JSON. v1 deliberately rejects omission.
  A future exporter may make a **known** successful empty collection explicit
  before digesting; mere omission never demonstrates that success.

```json
{"SchemaVersion":2,"ArtifactType":"filesystem","ArtifactName":"synthetic","Results":[]}
```

Evidence references:
[existing safe replay guidance (PR #87)](https://github.com/g-kari/devsecops-console/pull/87)
and [GitHub Actions artifact metadata](https://docs.github.com/en/rest/actions/artifacts#get-an-artifact).
