# Web identity and local authorization contract

## Deployment status

`internal/webauth` defines a pure local role/scope policy for a future **0g0-id**
Web session. A [synthetic HTTP integration](#synthetic-http-integration) exercises
that policy with the existing router. The application still uses the original
`Server.Handler` without Web authentication. Setup still selects loopback.
An existing empty Web host still binds all interfaces. The separate
[offline ID-token verifier](web-oidc-verifier.md) also remains unwired and returns
identity only, never a session. Do not expose the console on a non-loopback address
based on either code slice.

The provider choice is fixed to 0g0-id. The offline verifier separately records
the reviewed source-level token profile; live deployment, trusted key acquisition,
client registration and current revocation remain unverified. This policy itself
does not infer protocol, fetch discovery, or trust token/role claims. Its issuer
is an exact opaque trusted identifier, not a URL the policy will fetch.

## Two independent trust boundaries

1. **Web identity:** a future server-side authenticator verifies the 0g0-id
   protocol, issuer, audience, stable subject, session lifetime and current
   revocation. Only then may it construct `SessionSnapshot`. Request headers,
   unverified tokens, client JSON and GitHub account names cannot populate that
   trusted snapshot directly. This package checks structural/session time
   invariants but does not prove authentication.
2. **Data connectors:** GitHub and later data sources independently manage their
   connection choice, credential, access scope, availability and revocation.
   Existing [GitHub credential contexts](github-auth-context.md) remain unchanged.
   A Web login does not create, supply, inherit or refresh a connector credential.
   A missing or revoked connector is not proof that a Web session is invalid.

There is no credential or connector-state field in `SessionSnapshot`, `Grant` or
`Policy`. This slice performs no I/O, reads no environment variables and neither
creates nor revokes credentials. Its synthetic tests do not contact 0g0-id or GitHub.

## Local policy and exact scope

`NewPolicy` receives a trusted issuer and at most 1024 explicit local bindings.
Each binding associates one exact subject with one exact server-owned scope and
one of `viewer`, `analyst` or `admin`. Duplicates are errors, including duplicate
bindings that name the same role. Empty bindings deny all access. The policy
copies bindings and is immutable, so concurrent checks do not observe caller edits.

The scope key is opaque, bounded and case-sensitive. No parent inheritance,
wildcards or default scope exist. A handler must resolve its object into the
server-owned scope rather than trust a scope submitted by a client. A role on one
asset grants nothing on another. Subjects and issuers are never normalized or
matched by email, display name or GitHub login.

| Local capability | Viewer | Analyst | Admin |
| --- | --- | --- | --- |
| Scoped read | Yes | Yes | Yes |
| Local triage / investigation | No | Yes | Yes |
| Prepare remediation proposal / request exception | No | Yes | Yes |
| [Review or revoke a local exception in the synthetic ledger](exception-reviews.md) | No | No | Yes |
| Manage local connection / operation configuration | No | No | Yes |
| Approve or execute external changes, merge, issue credentials, deploy | No | No | No |

The last row is deliberately not a capability this policy can grant. Unknown
operations deny for every role. A local allow result is necessary but insufficient
for a command: object scope, CSRF, input/revision validation, action-specific
approval and audit remain required. In particular, requesting an exception does
not approve risk acceptance, and proposing remediation does not execute it.

`Allows` uses an explicit clock. Missing time, future authentication, missing or
invalid lifetime, expiry equality, revoked sessions, foreign provider/issuer,
unknown subject/scope and nil/zero policies deny. Roles are looked up on every
call in the current policy, not cached inside the session. A caller must safely
replace its policy snapshot on local role changes and recheck at execution time.

## Synthetic HTTP integration

Only tests compose the private `internal/web` protected handler with an
in-memory authority. They use `httptest`, a fixed clock and temporary data.
No CLI, listener, callback, configuration switch or request parameter can
activate this path. Run
`go test ./internal/web ./internal/store ./internal/findingtriage -run '^(TestWebAccess|TestAuditedFindingContext|TestFindingTriage|TestPlan|TestRiskAcceptance|TestCloseAndReopen)' -count=1`.

1. The synthetic ingress supplies private request-context evidence bound to the
   expected client, issuer, subject, session digest and validity interval. The
   gate requires TLS, the configured host and exactly one opaque
   `__Host-console-session` cookie (Secure, HttpOnly, SameSite=Strict, path
   `/`, no Domain). A cookie alone, loopback peer, forwarded identity, access
   header or bearer token cannot establish that evidence.
2. The fixture resolves the digest to a current session and policy. The gate
   checks the evidence against the snapshot and rechecks the session generation
   and grant after body parsing and audit, before handing off to the router.
   Removing the session simulates logout. Replacing the policy changes grants
   for the next decision. The fixture assumes trusted inputs and proves no
   provider freshness, login or persistent revocation guarantees.
3. The gate checks exact registered method and pattern before any outer
   dispatcher. HEAD follows GET. Redirect aliases, unknown paths and the
   dashboard's catch-all children have no grant. Only the literal root gets
   dashboard access. Query, form and header values cannot select a grant.

| Scope | Capability | Permitted HTTP operations in the fixture |
| --- | --- | --- |
| `console` | Read | Dashboard, alerts, vulnerability report, native overview, Assets, Findings including related data, saved views, priority previews, list APIs and OpenAPI |
| `console` | Investigate | Create, replace and delete the caller's own [private searches](saved-findings.md) only when a temporary catalog is supplied to the fixture |
| `asset:<uuid>` | Read | Individual Finding JSON for the persisted Asset |
| `asset:<uuid>` | Investigate | GET and POST of the Finding deployment context editor, including the Asset return path |
| `asset:<uuid>` | Triage | Private GET of decision history and POST of a local decision in the synthetic router only |
| `console` | ManageConnections | Integration and coverage pages and connector status APIs |
| `console` | ManageOperations | Appearance and revision-bound repository include/exclude forms |

The synthetic `console` grant deliberately covers the entire aggregate data
set. Never use it for a principal restricted to one Asset. Individual object
checks resolve the Finding to its stored Asset before dispatch. There is no
grant inheritance. All roles are denied approval, rejection, merge, TUI,
manual refresh, external actions, credential-bearing settings, logs and SSE.
This conservative subset leaves some UI links unavailable in the fixture.

Each permitted POST requires one exact HTTPS Origin, same-origin fetch metadata
when present, and a single session-bound token in a URL-encoded body limited to
16 KiB. Consuming the token under a lock prevents parallel reuse. Reload the
form for a fresh token after a submission. The original local cookie checks
remain in effect for the ordinary handler.

The mandatory audit sink receives a decision ID, time, hashed issuer/subject
when authenticated, registered route or fixed fallback, scope, operation and
result. A failed append prevents dispatch. A lost grant during audit records
`access_changed` under the same ID. An `allow` entry alone proves only the
initial decision. A redirect can also occur without a write.

### Evidence for completed changes

The synthetic paths recheck the current session and grants at the mutation
boundary. The authority and audit sink must be independent of the store and
configuration locks. They run synchronously and must never re-enter either.

- The optional in-memory search catalog binds the verified issuer, client
  and subject to a single owner. Each conditional mutation and its decision
  receipt commit together. An absent, foreign or stale mutation target
  returns the same conflict. Neither names nor conditions enter the receipt.
  Catalog reads and reruns require current console Read, including a final
  session and grant recheck. No catalog or write route exists on the local
  handler.
  Successful protected catalog and search result reads carry an opaque
  `X-Finding-Context` response marker bound to the owner and a random
  per-session nonce. It stays stable when a CSRF token is consumed. The
  page uses it only in memory to decide whether to restore temporary entries.
  The server never accepts the marker as authorization or as a CSRF token.
  A refused change can prompt one fresh catalog read, never a replay.
- The protected deployment editor resolves the Asset again inside the write
  transaction. A save or deletion and its append-only `events` row commit
  together. The event links the decision ID, hashed actor, Finding ID, time,
  operation and previous/new revision. Revision zero denotes absence. No
  environment, version, form body, token or cookie value is copied into the
  receipt. Losing access or failing to append rolls back the data change.
- Repository settings use a synchronous `settings_committed` record with a
  hashed target and both revisions under the configuration lock. Only a
  successful append permits publishing the in-memory snapshot. The synthetic
  handler refuses file-backed changes. This provides no crash durability.
- Appearance records `cookie_prepared` before setting the response header.
  The server cannot attest that a browser retained the preference.
- A [local Finding decision](#local-finding-decisions) uses one transaction
  for the Finding projection, private history and receipt, and a corresponding
  `finding.triage_status_changed` event. The event ID is the authorization
  decision ID. The event records the actor digest, UTC time, and both revision
  numbers. The shared Finding response never includes the private free text.

The fixture does not serialize provider revocation with SQLite commit.
Production session durability, cross-system ordering, recovery from unknown
commit outcomes, and [current-status evidence](web-current-status-design.md)
remain open. The ordinary local handlers keep their existing behavior.

### Local Finding decisions

Only the offline fixture registers `/api/v1/findings/{id}/triage`. Both
methods require Analyst or Admin on the stored Asset. Viewer access to
ordinary Finding JSON is unchanged. No client field supplies identity,
scope, permission, approval, source status or AI evaluation.

- GET returns local status, owner, revision, a single-use CSRF token and
  up to 20 private entries in descending revision order. Use `?before=N`
  for older entries. Revision zero requires a new Finding with no local
  history. Inconsistent projection and history block the operation.
- POST uses the protected form contract above. Send one each of
  `csrf_token`, `command_id`, `revision` (the observed revision), `status`,
  `owner` and `reason`. Owner and reason are required on every change and
  limited to 512 and 1024 UTF-8 bytes respectively. Use local references
  and omit credentials and source payloads. Query strings, duplicate fields
  and unrecognized fields are rejected.

| Current local status | Allowed next status |
| --- | --- |
| `new`, `closed`, `risk_accepted` | `triaged` |
| `triaged` | `in_progress`, `closed`, `risk_accepted` |
| `in_progress` | `triaged`, `closed`, `risk_accepted` |

Closure requires an operator-supplied `evidence_ref` such as `CHECK-21`.
It does not establish source resolution. Risk acceptance requires a separate
`exception_id`. The independent synthetic authority must confirm the same
ID, Finding, Asset and active interval (start inclusive, end exclusive) before
writing and again before commit. Missing, changed or revoked evidence blocks
the write. The revision retains the ID and interval. A [case note](cases.md),
legacy approval or AI recommendation never supplies this authority. Neither
expiry nor a later observation automatically changes a recorded decision.
Reopen explicitly through `triaged` for reassessment.

The workspace-wide command ID binds the entire command to the verified
issuer, subject and resolved scope. A retry with a fresh CSRF token and
the same command returns the original revision, status and application
time after checking current access. This remains a historical receipt after
later changes or exception expiry. It never extends an approval. A stale
revision, a disallowed transition or different content under an existing
key returns 409. An unavailable receipt lookup or failed commit returns
503 without claiming success. No connector, notification, legacy approval,
source state or investigation is changed by this operation.

## Verification and remaining integration

Synthetic tests cover the role/operation matrix, exact issuer/subject/scope,
empty/invalid/duplicate/bounded policy input, time boundaries, revocation,
immutable bindings, role removal, concurrent readers and unknown-operation fuzz
seeds. They do not establish the truth of an input identity or exercise a live IdP.

Before enabling Web authentication, implement and verify separately:

- Live 0g0-id protocol verification, trusted key acquisition and the independent
  current-status/session boundary, plus the server-side session store,
  login/callback/state validation, secure cookies, expiry, logout and revocation.
- Review production scope boundaries and each route before any live wiring,
  including legacy POST, SSE, TUI controls, settings, approval and manual refresh.
  Never treat a generic read grant as permission for every GET endpoint.
- CSRF and origin checks, safe errors and audit, object non-disclosure, repeated
  and interrupted login flows, and explicit request/response bounds.
- Separate connector connection/status/disconnection UI and tests proving that
  connector loss does not invalidate the Web session or elevate Web privileges.
- Production issuer/client configuration, TLS and public exposure as a separately
  authorized deployment step. No live credentials or persistent access are
  provisioned by this code slice.

K275 remains open until the actual authentication and route integration are
implemented and verified. This authorization primitive is not a completed login,
RBAC rollout, connector setup or production acceptance.
