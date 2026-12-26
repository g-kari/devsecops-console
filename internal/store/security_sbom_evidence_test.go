package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
)

func readEvidence(t *testing.T, s *Store, target adapter.SBOMTarget) SBOMCurrentEvidence {
	t.Helper()
	result, err := s.QuerySBOMCurrentEvidence(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSBOMCurrentEvidenceReceiptsAndExplicitZero(t *testing.T) {
	s := journalOwnedStore(t)
	req := sbomRequest("sbom", 1)
	empty := readEvidence(t, s, req.Target)
	for _, track := range []SBOMEvidenceTrack{empty.Inventory, empty.Feed} {
		if track.CurrentStatus != "unknown" || track.Current != nil || track.LatestEligibleAttempt != nil || track.LatestArrival != nil || track.EntryCount != nil {
			t.Fatalf("empty: %+v", track)
		}
	}
	raw := sbomDocument(t, 1, "", false)
	inventory := applySBOM(t, s, req, raw)
	feedReq := sbomRequest("feed", 2)
	feed := applySBOM(t, s, feedReq, sbomFeed(1, ""))
	before := journalSnapshot(t, s, false)
	evidence := readEvidence(t, s, req.Target)
	for _, tc := range []struct {
		track SBOMEvidenceTrack
		id    string
	}{{evidence.Inventory, inventory.RunID}, {evidence.Feed, feed.RunID}} {
		track := tc.track
		if track.CurrentStatus != "complete" || track.Current == nil || track.Current.RunID != tc.id || track.LatestEligibleAttempt == nil || track.LatestEligibleAttempt.RunID != tc.id || track.LatestArrival == nil || track.LatestArrival.RunID != tc.id || track.LatestArrival.Stale || track.EntryCount == nil || *track.EntryCount != 0 {
			t.Fatalf("track: %+v", track)
		}
	}
	receipt := evidence.Inventory.Current
	digest := sha256.Sum256(raw)
	if !receipt.ObservedAt.Equal(req.ObservedAt) || receipt.GeneratedAt == nil || !receipt.GeneratedAt.Equal(sbomRequest("sbom", 0).ObservedAt) || receipt.SourceVersion != 1 || receipt.DocumentSHA256 != "sha256:"+hex.EncodeToString(digest[:]) || receipt.DocumentSHA256 == req.Target.Artifact || receipt.Source == "" || receipt.Generator != "fixture@7.1" || receipt.SpecVersion != "1.6" {
		t.Fatalf("inventory receipt: %+v", receipt)
	}
	if !evidence.Feed.Current.ObservedAt.Equal(feedReq.ObservedAt) || evidence.Feed.Current.Source != "fixture-db" || evidence.Feed.Current.Generator != "" {
		t.Fatalf("feed receipt: %+v", evidence.Feed.Current)
	}
	if after := journalSnapshot(t, s, false); before != after {
		t.Fatal("read mutated storage")
	}
}

func TestSBOMCurrentEvidenceGapsDoNotClaimZero(t *testing.T) {
	s := journalOwnedStore(t)
	req := sbomRequest("sbom", 1)
	applySBOM(t, s, req, sbomDocument(t, 1, "1.0.0", true))
	for i, status := range []string{"failed", "missing", "partial"} {
		attempt := sbomRequest("sbom", 2+i)
		attempt.Status = status
		var raw []byte
		if status == "partial" {
			raw = sbomDocument(t, 2, "", false)
		}
		saved := applySBOM(t, s, attempt, raw)
		track := readEvidence(t, s, req.Target).Inventory
		if track.CurrentStatus != status || track.EntryCount != nil || track.Current == nil || track.Current.RunID != saved.RunID || !track.Current.ObservedAt.Equal(attempt.ObservedAt) || track.LatestEligibleAttempt == nil || track.LatestEligibleAttempt.RunID != saved.RunID {
			t.Fatalf("%s: %+v", status, track)
		}
		if status != "partial" && (track.Current.GeneratedAt != nil || track.Current.DocumentSHA256 != "" || track.Current.SourceVersion != 0) {
			t.Fatalf("invented %s document: %+v", status, track.Current)
		}
	}
}

func TestSBOMCurrentEvidenceLatestArrivalIsNotCurrent(t *testing.T) {
	s := journalOwnedStore(t)
	req := sbomRequest("sbom", 5)
	eligible := applySBOM(t, s, req, sbomDocument(t, 2, "1.0.0", false))
	old := applySBOM(t, s, sbomRequest("sbom", 6), sbomDocument(t, 1, "1.0.0", false))
	if !old.Stale {
		t.Fatal("fixture lower version not stale")
	}
	track := readEvidence(t, s, req.Target).Inventory
	if track.CurrentStatus != "complete" || track.Current == nil || track.Current.RunID != eligible.RunID || track.LatestArrival == nil || track.LatestArrival.RunID != old.RunID || !track.LatestArrival.Stale || track.EntryCount == nil || *track.EntryCount != 1 {
		t.Fatalf("lower arrival confused: %+v", track)
	}
	lateReq := sbomRequest("sbom", 4)
	higher := applySBOM(t, s, lateReq, sbomDocument(t, 3, "", false))
	if !higher.Stale {
		t.Fatal("fixture late higher version not stale")
	}
	track = readEvidence(t, s, req.Target).Inventory
	if track.CurrentStatus != "unknown" || track.Current != nil || track.EntryCount != nil || track.LatestEligibleAttempt == nil || track.LatestEligibleAttempt.RunID != eligible.RunID || !track.LatestEligibleAttempt.ObservedAt.Equal(req.ObservedAt) || track.LatestArrival == nil || !track.LatestArrival.Stale || track.LatestArrival.RunID != higher.RunID || !track.LatestArrival.ObservedAt.Equal(lateReq.ObservedAt) {
		t.Fatalf("superseded data treated as current: %+v", track)
	}
}

func TestSBOMCurrentEvidenceExactDistributionOnly(t *testing.T) {
	s := journalOwnedStore(t)
	req := sbomRequest("sbom", 1)
	applySBOM(t, s, req, sbomDocument(t, 1, "1.0.0", true))
	for _, other := range []adapter.SBOMTarget{
		{Asset: "other", Build: req.Target.Build, Artifact: req.Target.Artifact},
		{Asset: req.Target.Asset, Build: "008", Artifact: req.Target.Artifact},
		{Asset: req.Target.Asset, Build: req.Target.Build, Artifact: "sha256:" + strings.Repeat("b", 64)},
	} {
		v := readEvidence(t, s, other)
		if v.Inventory.CurrentStatus != "unknown" || v.Inventory.Current != nil || v.Inventory.LatestArrival != nil || v.Inventory.LatestEligibleAttempt != nil || v.Inventory.EntryCount != nil || v.Feed.Current != nil {
			t.Fatalf("cross distribution: %+v", v)
		}
	}
	if _, err := s.QuerySBOMCurrentEvidence(t.Context(), adapter.SBOMTarget{}); err == nil {
		t.Fatal("invalid target accepted")
	}
}

func TestSBOMReceiptEvidenceRejectsCorruptMetadata(t *testing.T) {
	req := sbomRequest("sbom", 1)
	scope, err := req.Target.Scope()
	if err != nil {
		t.Fatal(err)
	}
	base := adapter.SBOMUpdate{SBOMRequest: req, RunID: "fixture-record", Scope: scope, Digest: strings.Repeat("a", 64), Version: 1, GeneratedAt: req.ObservedAt}
	for _, tc := range []struct {
		name   string
		change func(*adapter.SBOMUpdate)
	}{
		{"invalid digest", func(u *adapter.SBOMUpdate) { u.Digest = "invalid" }},
		{"noncanonical digest", func(u *adapter.SBOMUpdate) { u.Digest = strings.Repeat("A", 64) }},
		{"future generation", func(u *adapter.SBOMUpdate) { u.GeneratedAt = u.ObservedAt.Add(time.Second) }},
		{"wrong scope", func(u *adapter.SBOMUpdate) { u.Scope = "wrong" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := base
			tc.change(&u)
			if receipt, err := sbomEvidenceReceipt(u, req.Target, scope, req.Kind, false); err == nil || receipt != nil {
				t.Fatalf("invalid metadata accepted: %s", tc.name)
			}
		})
	}
}
