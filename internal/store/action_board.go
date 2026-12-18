package store

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// ActionBoard counts the entire filtered snapshot. Limit and offset are in
// cards, including individual records that are not update candidates.
type ActionBoard struct {
	Items                      []ActionEvidence
	First                      *ActionEvidence
	Records, Cards, Candidates int
}

// ActionTarget is comparable only when all source evidence is present.
// Never fill in a missing component from operator input or a correlation key.
type ActionTarget struct {
	asset, target, environment, path string
	ecosystem, name, version, fixed  string
	source, run, scope               string
	observed                         time.Time
}

var actionDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

const actionObservationWindow = 7 * 24 * time.Hour

func missingActionField(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || strings.EqualFold(value, "unknown")
}

// Candidate reports a suggested version, independent of deployment or feasibility.
func (e ActionEvidence) Candidate() bool {
	return e.SourceStatus == model.SourceStatusActive && e.Category == "vulnerability" &&
		(e.TriageStatus == model.TriageStatusNew || e.TriageStatus == model.TriageStatusTriaged || e.TriageStatus == model.TriageStatusInProgress) &&
		!missingActionField(e.PackageName) && !missingActionField(e.FixedVersion) && strings.TrimSpace(e.FixedVersion) != strings.TrimSpace(e.InstalledVersion)
}

// ActionGaps is the shared eligibility check for grouping, totals and UI notes.
type ActionGaps struct {
	MissingObservation, InvalidTime, Stale, Partial, Incomplete, Unbound bool
	UnknownTarget, UnknownEnvironment, MissingPackage, MissingFix        bool
}

// Gaps applies the board's seven-day display window at one request instant.
func (e ActionEvidence) Gaps(at time.Time) ActionGaps {
	missing := e.ObservedAt.IsZero()
	partial := e.Result == model.IngestResultPartial || e.Coverage == model.IngestCoveragePartial
	return ActionGaps{
		MissingObservation: missing,
		InvalidTime: !missing && (e.ObservedAt.After(at) || e.StartedAt.IsZero() || e.FinishedAt.IsZero() ||
			e.ObservedAt.Before(e.StartedAt) || e.ObservedAt.After(e.FinishedAt) || e.FinishedAt.After(at)),
		Stale:      !missing && at.Sub(e.ObservedAt) > actionObservationWindow,
		Partial:    partial,
		Incomplete: !partial && (e.Result != model.IngestResultSuccess || e.Coverage != model.IngestCoverageFull),
		Unbound: !e.Bound || e.Ambiguous || missingActionField(e.Source) || missingActionField(e.SourceFindingID) ||
			missingActionField(e.RunID) || missingActionField(e.Scope),
		UnknownTarget:      missingActionField(e.AssetID) || !actionDigest.MatchString(e.AssetNativeID),
		UnknownEnvironment: missingActionField(e.AssetEnvironment),
		MissingPackage: e.Category == "vulnerability" && (missingActionField(e.PackageName) || missingActionField(e.PackageEcosystem) ||
			missingActionField(e.InstalledVersion) || missingActionField(e.FilePath)),
		MissingFix: e.Category == "vulnerability" && missingActionField(e.FixedVersion),
	}
}

// Target identifies records that can share a single update card.
func (e ActionEvidence) Target(at time.Time) (ActionTarget, bool) {
	if !e.Candidate() || e.Gaps(at) != (ActionGaps{}) {
		return ActionTarget{}, false
	}
	return ActionTarget{
		e.AssetID, e.AssetNativeID, e.AssetEnvironment, e.FilePath,
		e.PackageEcosystem, e.PackageName, e.InstalledVersion, e.FixedVersion,
		e.Source, e.RunID, e.Scope, e.ObservedAt.UTC(),
	}, true
}

// QueryActionBoard streams the ordered selection once. Only group positions
// and records on the requested page survive the scan. The first occurrence
// fixes a card's position even when its other findings are not adjacent.
func (s *Store) QueryActionBoard(ctx context.Context, query FindingQuery, at time.Time) (ActionBoard, error) {
	var board ActionBoard
	groups := make(map[ActionTarget]int)
	include := func(e ActionEvidence) bool {
		if query.CVEID != "" && board.First == nil {
			first := e
			board.First = &first
		}
		pos := board.Cards
		if key, ok := e.Target(at); ok {
			if prior, found := groups[key]; found {
				pos = prior
			} else {
				groups[key] = pos
			}
		}
		if pos == board.Cards {
			board.Cards++
			if e.Candidate() {
				board.Candidates++
			}
		}
		return pos >= query.Offset && pos < query.Offset+query.Limit
	}
	var err error
	board.Items, board.Records, err = s.queryActionEvidence(ctx, query, include)
	if err != nil {
		return ActionBoard{}, err
	}
	return board, nil
}
