package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/linear"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

var (
	// ErrRemediationDenied means that the current authority did not permit this step.
	ErrRemediationDenied = errors.New("remediation access denied")
	// ErrRemediationConflict covers stale plans, ambiguous evidence and invalid transitions.
	ErrRemediationConflict = errors.New("remediation target or revision conflict")
)

// RemediationDraft selects one candidate. The caller generates a stable UUID
// before submitting. TeamID optionally selects a confirmed local Linear link.
type RemediationDraft struct {
	ID, CaseID, FindingID, TeamID string
	Replacement, Impact           string
}

// RemediationTarget is the complete scope of the simulated package update.
type RemediationTarget struct {
	Operation, Repository, Commit, CITarget                string
	FindingID, AssetID, Environment, Resource, Replacement string
	Source, Scope, SourceFindingID, VulnerabilityID        string
	Path, Ecosystem, Package, Installed, Fixed, Diff       string
}

// RemediationPreview freezes the assignment, source observation and proposal.
// No source payload, authorization credential or case notes are included.
type RemediationPreview struct {
	Draft                                 RemediationDraft
	Target                                RemediationTarget
	Proposer, Owner, ObservationID, RunID string
	ObservedAt                            time.Time
	Triage                                model.TriageStatus
	TriageDecisionID                      string
	CaseRevision                          int
	Issue                                 linear.Issue
	IssueRevision                         int
}

// RemediationKey binds the reviewed preview to exactly one action.
type RemediationKey struct {
	ID, Digest string
}

// RemediationRecord is one immutable decision. Verification is independent
// of both the provider's result and the source finding's status.
type RemediationRecord struct {
	Key                         RemediationKey
	Preview                     RemediationPreview
	Revision                    int
	EventID, Actor, Step, State string
	At                          time.Time
	Approver                    string
	ExpiresAt                   time.Time
	Receipt                     RemediationReceipt
	SucceededAt, VerifiedAt     time.Time
	Verification                string
	Check                       RemediationCheck
}

// RemediationAccess is trusted synthetic authority, never request data.
// Recheck validates the same live session and supplies current grants and time.
// Permit is an independent, revocable, action-specific grant for the hashed
// actor. Neither callback may re-enter the store.
type RemediationAccess struct {
	Principal webauth.SessionSnapshot
	Recheck   func(webauth.SessionSnapshot) (*webauth.Policy, time.Time, error)
	Permit    func(actor, step string, key RemediationKey) bool
}

func (a RemediationAccess) actor() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(a.Principal.Issuer+"\x00"+a.Principal.Subject)))
}

func (a RemediationAccess) authorize(assets []string, step string, r RemediationRecord) (time.Time, error) {
	actor := a.actor()
	if a.Recheck == nil || len(assets) == 0 {
		return time.Time{}, ErrRemediationDenied
	}
	switch step {
	case "approve", "execute", "reconcile", "inspect":
		if a.Permit == nil || !a.Permit(actor, step, r.Key) ||
			(step == "execute" && (!securityDigest(r.Approver) || !a.Permit(r.Approver, "approve", r.Key))) {
			return time.Time{}, ErrRemediationDenied
		}
	case "plan", "history", "cancel", "receipt":
	default:
		return time.Time{}, ErrRemediationDenied
	}
	policy, at, err := a.Recheck(a.Principal)
	if err != nil || !securityTime(at) || at.Before(r.At) {
		return time.Time{}, ErrRemediationDenied
	}
	for _, asset := range assets {
		if asset == "" || !policy.Allows(a.Principal, "asset:"+asset, webauth.ProposeRemediation, at) {
			return time.Time{}, ErrRemediationDenied
		}
	}
	if (step == "approve" || step == "execute") && !at.Before(r.ExpiresAt) {
		return time.Time{}, ErrRemediationDenied
	}
	return at.UTC(), nil
}

// Check every initial member before exposing a case owner, including members
// removed in later revisions. Bind the selected finding to its original asset.
func remediationAssets(ctx context.Context, tx *sql.Tx, d RemediationDraft) ([]string, string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT original.value,m.asset_id,f.asset_id
		FROM investigation_revisions first JOIN json_each(first.body_json,'$.findings') original
		LEFT JOIN investigation_members m ON m.case_id=first.case_id AND m.finding_id=original.value
		LEFT JOIN findings f ON f.id=m.finding_id AND json_extract(f.body_json,'$.id')=f.id
			AND json_extract(f.body_json,'$.asset_id')=m.asset_id
		WHERE first.case_id=? AND first.revision=1`, d.CaseID)
	if err != nil {
		return nil, "", fmt.Errorf("read remediation scope: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var assets []string
	var target string
	for rows.Next() {
		var id, asset, current string
		if err := rows.Scan(&id, &asset, &current); err != nil {
			return nil, "", fmt.Errorf("read remediation member: %w", err)
		}
		if asset != current {
			return nil, "", ErrRemediationDenied
		}
		if id == d.FindingID {
			target = asset
		}
		assets = append(assets, asset)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("iterate remediation members: %w", err)
	}
	if target == "" {
		return nil, "", ErrRemediationDenied
	}
	return assets, target, nil
}

func remediationPreview(ctx context.Context, tx *sql.Tx, d RemediationDraft, asset, actor string, at time.Time) (RemediationPreview, error) {
	var p RemediationPreview
	if !actionDigest.MatchString(d.Replacement) || !securityField(d.Impact, true, 512) {
		return p, ErrRemediationConflict
	}
	cases, err := readSecurityPageItems[Investigation](ctx, tx, `SELECT body_json FROM investigation_revisions
		WHERE case_id=? AND revision=(SELECT max(revision) FROM investigation_revisions WHERE case_id=?)
		AND revision=json_extract(body_json,'$.revision')`, d.CaseID, d.CaseID)
	if err != nil {
		return p, fmt.Errorf("read remediation case: %w", err)
	}
	if len(cases) != 1 {
		return p, ErrRemediationConflict
	}
	c := cases[0]
	if c.ID != d.CaseID || c.Revision < 1 || !slices.Contains(c.Findings, d.FindingID) || at.Before(c.At) ||
		!securityField(c.Owner, true, 512) || (c.Status != "new" && c.Status != "triaged" && c.Status != "in_progress") {
		return p, ErrRemediationConflict
	}
	scope, err := readFindingScope(ctx, tx)
	if err != nil {
		return p, fmt.Errorf("read remediation monitoring scope: %w", err)
	}
	selection := " FROM " + scope.table + ` f JOIN assets a ON a.id=f.asset_id WHERE f.id=? AND a.id=?
		AND f.source_status=json_extract(f.body_json,'$.source_status')
		AND f.triage_status=json_extract(f.body_json,'$.triage_status')
		AND a.id=json_extract(a.body_json,'$.id') AND a.native_id=json_extract(a.body_json,'$.native_id')
		AND a.environment=json_extract(a.body_json,'$.environment')`
	rows, err := actionEvidenceRows(ctx, tx, selection, "", append(scope.args, d.FindingID, asset)...)
	if err != nil {
		return p, fmt.Errorf("read remediation candidate: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return p, fmt.Errorf("iterate remediation candidate: %w", err)
		}
		return p, ErrRemediationConflict
	}
	e, err := scanActionEvidence(rows)
	if err != nil {
		return p, fmt.Errorf("scan remediation candidate: %w", err)
	}
	if err := rows.Close(); err != nil {
		return p, fmt.Errorf("close remediation candidate: %w", err)
	}
	if _, ok := e.Target(at); !ok || e.ImageDigest == "" || e.CICommit == "" || e.asset.Account != e.Scope || d.Replacement == e.ImageDigest ||
		path.IsAbs(e.FilePath) || path.Clean(e.FilePath) != e.FilePath || e.FilePath == ".." || e.FilePath == "." ||
		strings.HasPrefix(e.FilePath, "../") || strings.ContainsAny(e.FilePath, `\:`) {
		return p, ErrRemediationConflict
	}
	for _, value := range []string{e.SourceFindingID, e.VulnerabilityID, e.FilePath, e.PackageName, e.PackageEcosystem,
		e.InstalledVersion, e.FixedVersion, e.AssetEnvironment, e.Scope} {
		if !securityField(value, true, 1024) {
			return p, ErrRemediationConflict
		}
	}
	p = RemediationPreview{Draft: d, Proposer: actor, CaseRevision: c.Revision, Owner: c.Owner, Triage: e.TriageStatus,
		ObservationID: e.ObservationID, RunID: e.RunID, ObservedAt: e.ObservedAt.UTC(),
		Target: RemediationTarget{
			Operation: "update_package", Repository: e.CIRepository, Commit: e.CICommit, CITarget: e.CITarget,
			FindingID: d.FindingID, AssetID: asset, Environment: e.AssetEnvironment, Resource: e.ImageDigest, Replacement: d.Replacement,
			Source: e.Source, Scope: e.Scope, SourceFindingID: e.SourceFindingID, VulnerabilityID: e.VulnerabilityID,
			Path: e.FilePath, Ecosystem: e.PackageEcosystem, Package: e.PackageName, Installed: e.InstalledVersion, Fixed: e.FixedVersion,
			Diff: fmt.Sprintf("--- %s\n+++ %s\n-%s@%s\n+%s@%s", e.FilePath, e.FilePath, e.PackageName, e.InstalledVersion, e.PackageName, e.FixedVersion),
		}}
	// Bind even a return to the same triage state to the latest local
	// decision, without requiring the private triage revisions schema.
	if err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT id FROM events WHERE entity_id=?
		AND event_type='finding.triage_status_changed' ORDER BY rowid DESC LIMIT 1),'')`, d.FindingID).
		Scan(&p.TriageDecisionID); err != nil {
		return RemediationPreview{}, fmt.Errorf("read remediation triage decision: %w", err)
	}
	if d.TeamID != "" {
		i := &p.Issue
		err = tx.QueryRowContext(ctx, `SELECT team_id,team_key,issue_id,identifier,issue_url,state_name,revision
			FROM linear_links WHERE finding_id=? AND team_id=?`, d.FindingID, d.TeamID).
			Scan(&i.Team.ID, &i.Team.Key, &i.ID, &i.Identifier, &i.URL, &i.State.Name, &p.IssueRevision)
		if err != nil {
			return RemediationPreview{}, fmt.Errorf("read remediation issue: %w", err)
		}
		if !i.Matches(d.TeamID, i.ID) || p.IssueRevision < 1 {
			return RemediationPreview{}, ErrRemediationConflict
		}
		i.URL = i.Link()
	}
	return p, nil
}

func (p RemediationPreview) key() (RemediationKey, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return RemediationKey{}, fmt.Errorf("encode remediation preview: %w", err)
	}
	return RemediationKey{ID: p.Draft.ID, Digest: journalDigest(body)}, nil
}
