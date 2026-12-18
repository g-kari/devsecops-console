# AWS Security Hub OCSF offline projection

This is the initial KAZAMI-281 OCSF adapter, separate from Security Hub CSPM
ASFF. It accepts the decoded HTTP JSON shape of one successful
[GetFindingsV2](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindingsV2.html)
page, using only synthetic test data. This is not an authorization check for an
AWS connection. The caller must establish a trusted account/partition/region
independently of the body. Transport/HTTP success must be checked by the future
caller before invoking the parser.

- The deliberately narrow subset is Amazon Inspector, OCSF 1.6.0 Vulnerability
  Finding (class 2002), named AWS source account/region and regional ARNs.
  Product UID and the native finding UID are used for identity, along with
  account, region and partition. CVE identifiers are optional metadata and
  never decide identity. Resources are keyed individually. This implementation
  does not infer scope for global or incomplete ARNs, normalize a legacy
  singular resource field, or accept unrecognized product/class/version.
- Resources require a matching ARN and CloudFormation type. Supported types
  cover EC2 instances, volumes, network interfaces and unqualified Lambda
  functions. An explicit `uid_alt` must be a scoped ARN, with `uid` equal to
  that ARN or its resource ID. Without `uid_alt`, `uid` must be a scoped ARN.
  Equivalent representations share one resource key.
- Page size is capped at 2 MiB; findings at 100; resources at 32 and
  vulnerability entries at 128 per finding. An invalid item or ambiguous JSON
  member fails the entire page. Output has only derived identity keys, scoped
  metadata, an optional list of validated CVE IDs, enumerated source state,
  time and a has-more flag, never raw source records or the pagination token.
  Hashed identifiers are not a guarantee of anonymity; do not publish payloads
  or this projection without a separate data review.
- Updates are ordered by the finding's modified timestamp, not arrival or the
  envelope clock; the comparable wire precision is milliseconds. AWS allows
  source status/severity changes without changing that timestamp. If two known
  or unknown variants disagree at the same source timestamp, the affected
  field stays ambiguous. Conflicting CVE/resource observations at the same
  timestamp fail rather than overwriting older data. No source status,
  including Resolved, makes a local triage decision. No page, including an
  empty last page, proves complete inventory or authorizes removal.
- No AWS integration/region availability verification, credentials, workflow
  activation, SQL writes, multi-page reconciliation, persistence, UI, cross-
  source grouping or real response validation is included. Additional
  sources (including direct GuardDuty), unverified AWS payload variants, and
  provider contract tests remain separate.

References: [AWS's OCSF version](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-ocsf.html),
[AWS finding identifier](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_OcsfFindingIdentifier.html),
[AWS update clock contract](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchUpdateFindingsV2.html),
[AWS resource shape](https://docs.aws.amazon.com/securityhub/latest/userguide/aws-extension-basic-attributes.html),
[OCSF 1.6.0 Vulnerability Finding](https://github.com/ocsf/ocsf-schema/blob/v1.6.0/events/findings/vulnerability_finding.json).
