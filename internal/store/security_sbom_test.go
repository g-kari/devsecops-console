package store

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func sbomRequest(kind string, hour int) adapter.SBOMRequest {
	return adapter.SBOMRequest{Target: adapter.SBOMTarget{Asset: "payments", Build: "007", Artifact: "sha256:" + strings.Repeat("a", 64)},
		Kind: kind, Status: "complete", ObservedAt: time.Date(2026, 12, 1, hour, 0, 0, 0, time.UTC)}
}

func sbomDocument(t *testing.T, version int, pkg string, advisory bool) []byte {
	t.Helper()
	raw, err := os.ReadFile("../adapter/testdata/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	b := strings.Replace(string(raw), `"version": 1`, fmt.Sprintf(`"version": %d`, version), 1)
	if !advisory {
		b, _, _ = strings.Cut(b, `"vulnerabilities":`)
		b = strings.TrimSuffix(strings.TrimSpace(b), ",") + "}"
	}
	if pkg == "" {
		b, _, _ = strings.Cut(b, `"components": [`)
		return []byte(b + `"components":[]}`)
	}
	return []byte(strings.ReplaceAll(b, "1.0.0", pkg))
}

func sbomFeed(version int, pkg string) []byte {
	entry := ""
	if pkg != "" {
		entry = fmt.Sprintf(`{"purl":"pkg:npm/example@%s","cve":"CVE-2026-1234"}`, pkg)
	}
	return fmt.Appendf(nil, `{"source":"fixture-db","version":%d,"timestamp":"2026-12-01T00:00:00Z","entries":[%s]}`, version, entry)
}

func applySBOM(t *testing.T, s *Store, req adapter.SBOMRequest, raw []byte) SBOMResult {
	t.Helper()
	out, err := s.ImportSBOM(t.Context(), req, raw)
	if err != nil {
		t.Fatalf("apply %+v: %v", req, err)
	}
	return out
}

func TestSBOMReevaluatesBothInputsAndPreservesSameCVEOrigins(t *testing.T) {
	ctx := t.Context()
	s := journalOwnedStore(t)
	run, item := importFixture()
	if _, err := s.ImportSecurityFindings(ctx, run, []model.SecurityFinding{item}); err != nil {
		t.Fatal(err)
	}
	req := sbomRequest("sbom", 1)
	first := applySBOM(t, s, req, sbomDocument(t, 1, "1.0.0", true))
	feed := applySBOM(t, s, sbomRequest("feed", 2), sbomFeed(1, "1.0.0"))
	if first.Observations != 1 || feed.Observations != 1 || feed.PeerRunID != first.RunID {
		t.Fatalf("unexpected linkage %+v %+v", first, feed)
	}
	page, err := s.QueryRelatedFindings(ctx, item.Finding.ID, FindingQuery{Limit: 10})
	if err != nil || page.Total != 2 || page.Items[0].ID == page.Items[1].ID || page.Items[0].Source == page.Items[1].Source {
		t.Fatalf("expected distinct embedded and feed candidates for same Trivy CVE: %+v %v", page, err)
	}
	id := page.Items[0].ID
	if page.Items[0].Source != "sbom_feed" || page.Items[0].InstalledVersion != "1.0.0" {
		t.Fatalf("wrong candidate %+v", page.Items[0])
	}
	changed := applySBOM(t, s, sbomRequest("sbom", 3), sbomDocument(t, 2, "2.0.0", false))
	if changed.Observations != 0 || changed.PeerRunID != feed.RunID {
		t.Fatalf("matched by name only: %+v", changed)
	}
	if r := applySBOM(t, s, sbomRequest("feed", 4), sbomFeed(2, "2.0.0")); r.Observations != 1 {
		t.Fatalf("feed delta not applied: %+v", r)
	}
	if r := applySBOM(t, s, sbomRequest("sbom", 5), sbomDocument(t, 3, "", false)); r.Observations != 0 {
		t.Fatal("removed component still matched")
	}
	applySBOM(t, s, sbomRequest("feed", 6), sbomFeed(3, ""))
	applySBOM(t, s, sbomRequest("feed", 7), sbomFeed(4, "1.0.0"))
	recurrence := applySBOM(t, s, sbomRequest("sbom", 8), sbomDocument(t, 4, "1.0.0", false))
	obs, err := s.QueryObservations(ctx, id)
	if err != nil || len(obs) != 2 || obs[0].IngestRunID != feed.RunID || obs[1].IngestRunID != recurrence.RunID ||
		obs[0].Fingerprint == obs[1].Fingerprint {
		t.Fatalf("lost original feed observation: %+v %v", obs, err)
	}
	history, err := s.QuerySBOMHistory(ctx, req.Target, 10, 0)
	if err != nil || len(history) != 8 || history[0].Update.Version != 4 || history[3].Update.Components == nil ||
		len(history[3].Update.Components) != 0 || history[5].Update.Components[0].Version != "2.0.0" ||
		history[7].Update.Components[0].Version != "1.0.0" || history[7].Update.Digest == "" {
		t.Fatalf("component history %+v %v", history, err)
	}
	other, err := s.GetFindingDetail(ctx, item.Finding.ID)
	if err != nil || other.Finding.Finding != item.Finding || len(other.Observations) != 1 || other.Observations[0] != item.Observation {
		t.Fatalf("other source changed: %+v %v", other, err)
	}
}

func TestSBOMReplayConflictLateDataAndTargetIsolation(t *testing.T) {
	s := journalOwnedStore(t)
	ctx := t.Context()
	req := sbomRequest("sbom", 4)
	body := sbomDocument(t, 2, "2.0.0", true)
	first := applySBOM(t, s, req, body)
	if again := applySBOM(t, s, req, body); !again.Replay || again.RunID != first.RunID {
		t.Fatalf("replay %+v", again)
	}
	before := journalSnapshot(t, s, false)
	for _, tc := range []struct {
		hour, version int
		pkg           string
	}{
		{4, 3, "3.0.0"}, {5, 2, "3.0.0"}, {1, 2, "1.0.0"},
	} {
		if _, err := s.ImportSBOM(ctx, sbomRequest("sbom", tc.hour), sbomDocument(t, tc.version, tc.pkg, true)); !errors.Is(err, ErrIngestConflict) {
			t.Fatalf("conflict %+v err=%v", tc, err)
		}
	}
	other := req
	other.Target.Build = "008"
	if _, err := s.ImportSBOM(ctx, other, body); !errors.Is(err, adapter.ErrSBOMTarget) {
		t.Fatalf("wrong build: %v", err)
	}
	if before != journalSnapshot(t, s, false) {
		t.Fatal("conflict or mismatch changed storage")
	}
	old, err := s.QuerySBOMCurrent(ctx, other.Target)
	if err != nil || old.Components != nil || old.InventoryStatus != "unknown" {
		t.Fatalf("old release leaked: %+v %v", old, err)
	}
	for _, hour := range []int{2, 5} {
		if stale := applySBOM(t, s, sbomRequest("sbom", hour), sbomDocument(t, 1, "1.0.0", true)); !stale.Stale || stale.Observations != 0 {
			t.Fatalf("late old revision projected %+v", stale)
		}
	}
	current, err := s.QuerySBOMCurrent(ctx, req.Target)
	if err != nil || len(current.Components) != 1 || current.Components[0].Version != "2.0.0" {
		t.Fatalf("current %+v %v", current, err)
	}
	applySBOM(t, s, other, []byte(strings.Replace(string(body), `"007"`, `"008"`, 1)))
	findings, err := s.QueryFindings(ctx)
	if err != nil || len(findings) != 2 || findings[0].AssetID == findings[1].AssetID {
		t.Fatalf("distribution identities merged: %+v %v", findings, err)
	}
}

func TestSBOMGapsAndPartialReportsNeverResolveOrReusePreviousEvidence(t *testing.T) {
	s := journalOwnedStore(t)
	ctx := t.Context()
	req := sbomRequest("sbom", 1)
	applySBOM(t, s, req, sbomDocument(t, 1, "1.0.0", false))
	applySBOM(t, s, sbomRequest("feed", 2), sbomFeed(1, "1.0.0"))
	for i, status := range []string{"failed", "missing", "partial"} {
		gap := sbomRequest("sbom", 3+i)
		gap.Status = status
		var raw []byte
		if status == "partial" {
			raw = sbomDocument(t, 2, "", false)
		}
		applySBOM(t, s, gap, raw)
		state, err := s.QuerySBOMCurrent(ctx, req.Target)
		if err != nil || state.InventoryStatus != status || state.Components != nil {
			t.Fatalf("%s misreported: %+v %v", status, state, err)
		}
	}
	if r := applySBOM(t, s, sbomRequest("feed", 6), sbomFeed(2, "1.0.0")); r.Observations != 0 {
		t.Fatal("matched partial inventory")
	}
	failed := sbomRequest("feed", 7)
	failed.Status = "failed"
	applySBOM(t, s, failed, nil)
	if r := applySBOM(t, s, sbomRequest("sbom", 8), sbomDocument(t, 3, "1.0.0", false)); r.Observations != 0 {
		t.Fatal("reused failed feed")
	}
	applySBOM(t, s, sbomRequest("sbom", 9), sbomDocument(t, 4, "", false))
	state, err := s.QuerySBOMCurrent(ctx, req.Target)
	if err != nil || state.Components == nil || len(state.Components) != 0 || state.FeedStatus != "failed" {
		t.Fatalf("empty inventory %+v %v", state, err)
	}
	f, err := s.QueryFindings(ctx)
	if err != nil || len(f) != 1 || f[0].SourceStatus != model.SourceStatusActive || !f[0].LastSeen.Equal(sbomRequest("feed", 2).ObservedAt) {
		t.Fatalf("omission resolved or refreshed previous candidate: %+v %v", f, err)
	}
}

func TestSBOMExplicitZeroFeedFirstAndLateFeed(t *testing.T) {
	s := journalOwnedStore(t)
	ctx := t.Context()
	req := sbomRequest("sbom", 1)
	doc := sbomDocument(t, 1, "1.0.0", false)
	doc = append(doc[:len(doc)-1], `,"vulnerabilities":[]}`...)
	applySBOM(t, s, req, doc)
	state, err := s.QuerySBOMCurrent(ctx, req.Target)
	if err != nil || state.EmbeddedMatches == nil || *state.EmbeddedMatches != 0 || state.FeedMatches != nil {
		t.Fatalf("empty and unknown confused: %+v %v", state, err)
	}
	assets, err := s.QueryAssets(ctx)
	if err != nil || len(assets) != 1 || assets[0].Provider != "cyclonedx" {
		t.Fatalf("missing distribution: %+v %v", assets, err)
	}
	applySBOM(t, s, sbomRequest("feed", 4), sbomFeed(2, "2.0.0"))
	if r := applySBOM(t, s, sbomRequest("feed", 3), sbomFeed(1, "1.0.0")); !r.Stale || r.Observations != 0 {
		t.Fatalf("late feed projected %+v", r)
	}
	state, err = s.QuerySBOMCurrent(ctx, req.Target)
	if err != nil || state.FeedMatches == nil || *state.FeedMatches != 0 {
		t.Fatalf("unmatched feed: %+v %v", state, err)
	}
	// The inventory was observed earlier than the current feed but is its
	// distribution's newest BOM. Match at the later of the two evidence clocks.
	r := applySBOM(t, s, sbomRequest("sbom", 2), sbomDocument(t, 2, "2.0.0", false))
	f, err := s.QueryFindings(ctx)
	if err != nil || r.Observations != 1 || len(f) != 1 || !f[0].LastSeen.Equal(sbomRequest("feed", 4).ObservedAt) {
		t.Fatalf("did not re-evaluate feed: %+v %+v %v", r, f, err)
	}
}

func TestSBOMAtomicRollbackAndConcurrentRedelivery(t *testing.T) {
	s := journalOwnedStore(t)
	ctx := t.Context()
	req := sbomRequest("sbom", 1)
	raw := sbomDocument(t, 1, "1.0.0", true)
	if _, err := s.db.Exec(`CREATE TRIGGER fail_observation BEFORE INSERT ON observations BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	before := journalSnapshot(t, s, false)
	if _, err := s.ImportSBOM(ctx, req, raw); err == nil || before != journalSnapshot(t, s, false) {
		t.Fatal("partial write after observation failure")
	}
	if _, err := s.db.Exec("DROP TRIGGER fail_observation"); err != nil {
		t.Fatal(err)
	}
	type response struct {
		r   SBOMResult
		err error
	}
	ch := make(chan response, 2)
	for range 2 {
		go func() { r, err := s.ImportSBOM(ctx, req, raw); ch <- response{r, err} }()
	}
	a, b := <-ch, <-ch
	if a.err != nil || b.err != nil || a.r.Replay == b.r.Replay || a.r.RunID != b.r.RunID {
		t.Fatalf("concurrent results %+v %+v", a, b)
	}
	history, err := s.QuerySBOMHistory(ctx, req.Target, 2, 0)
	if err != nil || len(history) != 1 {
		t.Fatalf("duplicated history %+v %v", history, err)
	}
}
