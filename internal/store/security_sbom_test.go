package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

func revisionAt(t *testing.T, kind string, version, generated int) []byte {
	t.Helper()
	raw := sbomFeed(version, "1.0.0")
	if kind == "sbom" {
		raw = sbomDocument(t, version, "1.0.0", true)
	}
	return bytes.Replace(raw, []byte("T00:00:00Z"), fmt.Appendf(nil, "T%02d:00:00Z", generated), 1)
}

// Restart a real file store to force all comparisons to use committed history.
func sbomTestDatabase(t *testing.T) func() *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sbom.sqlite")
	var s *Store
	t.Cleanup(func() {
		if s != nil {
			if err := s.Close(); err != nil {
				t.Errorf("close SBOM store: %v", err)
			}
		}
	})
	return func() *Store {
		t.Helper()
		if s != nil {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		s, err = NewWithPath(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

func checkSBOMCurrentRun(t *testing.T, s *Store, kind string, want string) {
	t.Helper()
	state, err := s.QuerySBOMCurrent(t.Context(), sbomRequest(kind, 1).Target)
	if err != nil {
		t.Fatal(err)
	}
	got := state.InventoryRunID
	if kind == "feed" {
		got = state.FeedRunID
	}
	if got != want {
		t.Fatalf("%s current run = %s, want %s: %+v", kind, got, want, state)
	}
}

func TestSBOMRevisionHistoryAfterRestart(t *testing.T) {
	for _, kind := range []string{"sbom", "feed"} {
		t.Run(kind+"/late_newer_revision", func(t *testing.T) {
			open := sbomTestDatabase(t)
			s := open()
			applySBOM(t, s, sbomRequest(kind, 1), revisionAt(t, kind, 1, 1))
			gap := sbomRequest(kind, 5)
			gap.Status = "missing"
			missing := applySBOM(t, s, gap, nil)
			v3 := revisionAt(t, kind, 3, 3)
			late := applySBOM(t, s, sbomRequest(kind, 4), v3)
			if !late.Stale || late.Observations != 0 {
				t.Fatalf("late revision projected: %+v", late)
			}
			s = open()
			v2 := applySBOM(t, s, sbomRequest(kind, 6), revisionAt(t, kind, 2, 2))
			if !v2.Stale || v2.Observations != 0 {
				t.Fatalf("v2 replaced known v3: %+v", v2)
			}
			checkSBOMCurrentRun(t, s, kind, missing.RunID)
			recovery := applySBOM(t, s, sbomRequest(kind, 7), v3)
			if recovery.Stale || recovery.Replay {
				t.Fatalf("new observation of v3 did not recover: %+v", recovery)
			}
			s = open()
			replay := applySBOM(t, s, sbomRequest(kind, 4), v3)
			if !replay.Replay || !replay.Stale || replay.RunID != late.RunID {
				t.Fatalf("changed late receipt: %+v", replay)
			}
			checkSBOMCurrentRun(t, s, kind, recovery.RunID)
			history, err := s.QuerySBOMHistory(t.Context(), gap.Target, 10, 0)
			if err != nil || len(history) != 5 || !history[1].Stale || !history[2].Stale {
				t.Fatalf("lost revision history: %+v %v", history, err)
			}
		})
		t.Run(kind+"/late_first_source", func(t *testing.T) {
			open := sbomTestDatabase(t)
			s := open()
			gap := sbomRequest(kind, 5)
			gap.Status = "missing"
			missing := applySBOM(t, s, gap, nil)
			applySBOM(t, s, sbomRequest(kind, 4), revisionAt(t, kind, 1, 1))
			s = open()
			v2 := revisionAt(t, kind, 2, 2)
			other := bytes.Replace(v2, []byte("fixture-db"), []byte("other-db"), 1)
			if kind == "sbom" {
				other = bytes.Replace(v2, []byte("urn:uuid:3"), []byte("urn:uuid:4"), 1)
			}
			before := journalSnapshot(t, s, false)
			req := sbomRequest(kind, 6)
			if _, err := s.ImportSBOM(t.Context(), req, other); !errors.Is(err, ErrIngestConflict) || journalSnapshot(t, s, false) != before {
				t.Fatalf("changed pinned source or wrote conflict: %v", err)
			}
			checkSBOMCurrentRun(t, s, kind, missing.RunID)
			recovered := applySBOM(t, s, req, v2)
			checkSBOMCurrentRun(t, s, kind, recovered.RunID)
		})
		t.Run(kind+"/generation_time", func(t *testing.T) {
			open := sbomTestDatabase(t)
			s := open()
			applySBOM(t, s, sbomRequest(kind, 3), revisionAt(t, kind, 1, 3))
			partial := sbomRequest(kind, 5)
			partial.Status = "partial"
			p := applySBOM(t, s, partial, revisionAt(t, kind, 2, 4))
			s = open()
			req := sbomRequest(kind, 6)
			before := journalSnapshot(t, s, false)
			for _, generated := range []int{1, 3} {
				if _, err := s.ImportSBOM(t.Context(), req, revisionAt(t, kind, 2, generated)); !errors.Is(err, ErrIngestConflict) || journalSnapshot(t, s, false) != before {
					t.Fatalf("accepted v2 generated at %02d before partial at 04: %v", generated, err)
				}
			}
			checkSBOMCurrentRun(t, s, kind, p.RunID)
			raw := revisionAt(t, kind, 2, 4)
			recovery := applySBOM(t, s, req, raw)
			checkSBOMCurrentRun(t, s, kind, recovery.RunID)
			if r := applySBOM(t, s, req, raw); !r.Replay || r.RunID != recovery.RunID {
				t.Fatalf("replayed recovery: %+v", r)
			}
		})
	}
}

func sbomMatchInput(t *testing.T, kind string, version int, pkg string) []byte {
	t.Helper()
	if kind == "feed" {
		return sbomFeed(version, pkg)
	}
	return sbomDocument(t, version, pkg, false)
}

func TestSBOMSupersededRevisionNeverMatchesPeer(t *testing.T) {
	for _, kind := range []string{"sbom", "feed"} {
		peer := "feed"
		if kind == "feed" {
			peer = "sbom"
		}
		for _, order := range [][3]int{{1, 3, 2}, {3, 1, 2}, {1, 2, 3}, {2, 1, 3}, {2, 3, 1}, {3, 2, 1}} {
			t.Run(fmt.Sprintf("%s/%d%d%d", kind, order[0], order[1], order[2]), func(t *testing.T) {
				open := sbomTestDatabase(t)
				s := open()
				hours := [...]int{0, 5, 6, 4}
				packages := [...]string{"", "1.0.0", "", ""}
				var v3 SBOMResult
				for _, v := range order {
					r := applySBOM(t, s, sbomRequest(kind, hours[v]), sbomMatchInput(t, kind, v, packages[v]))
					if v == 3 {
						v3 = r
					}
				}
				s = open()
				wantRun := v3.RunID
				if order[0] != 3 {
					wantRun = "" // No current observation of the highest version.
				}
				other := applySBOM(t, s, sbomRequest(peer, 7), sbomMatchInput(t, peer, 1, "1.0.0"))
				if other.Observations != 0 || other.PeerRunID != wantRun {
					t.Errorf("peer reused superseded version: %+v, want zero observations and peer %q", other, wantRun)
				}
				state, err := s.QuerySBOMCurrent(t.Context(), sbomRequest(kind, 7).Target)
				if err != nil {
					t.Fatal(err)
				}
				if wantRun == "" {
					status := state.FeedStatus
					if kind == "sbom" {
						status = state.InventoryStatus
						if state.Components != nil || state.EmbeddedMatches != nil {
							t.Errorf("obsolete inventory exposed: %+v", state)
						}
					}
					if status != "unknown" || state.FeedMatches != nil {
						t.Errorf("expected unknown until recovery: %+v", state)
					}
				} else if state.FeedMatches == nil || *state.FeedMatches != 0 {
					t.Errorf("complete empty v3 must have zero matches: %+v", state)
				}
				checkSBOMCurrentRun(t, s, kind, wantRun)
				if r := applySBOM(t, s, sbomRequest(kind, 4), sbomMatchInput(t, kind, 3, "")); !r.Replay || r.RunID != v3.RunID || r.Stale != v3.Stale {
					t.Fatalf("changed v3 receipt: %+v", r)
				}
				checkSBOMCurrentRun(t, s, kind, wantRun)
				if r := applySBOM(t, s, sbomRequest(kind, 3), sbomMatchInput(t, kind, 3, "")); !r.Stale {
					t.Fatalf("lost observation clock: %+v", r)
				}
				current := applySBOM(t, s, sbomRequest(kind, 8), sbomMatchInput(t, kind, 3, ""))
				if current.Stale || current.PeerRunID != other.RunID || current.Observations != 0 {
					t.Fatalf("new v3 observation did not recover: %+v", current)
				}
				checkSBOMCurrentRun(t, s, kind, current.RunID)
				if r := applySBOM(t, s, sbomRequest(kind, 9), sbomMatchInput(t, kind, 4, "1.0.0")); r.Stale || r.Observations != 1 {
					t.Fatalf("v4 did not match: %+v", r)
				}
			})
		}
	}
}

// Save an attempt as accepted by the original importer, bypassing today's
// admission checks. Old receipts are immutable, including their stale flags.
func saveLegacySBOM(t *testing.T, s *Store, req adapter.SBOMRequest, raw []byte) {
	t.Helper()
	u, err := adapter.ParseSBOMUpdate(req, raw)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := saveSBOM(t.Context(), tx, SBOMRecord{SBOMResult{RunID: u.RunID}, u}, nil); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestSBOMLegacyRevisionHistory(t *testing.T) {
	for _, kind := range []string{"sbom", "feed"} {
		t.Run(kind+"/accepted_older_version", func(t *testing.T) {
			open := sbomTestDatabase(t)
			s := open()
			applySBOM(t, s, sbomRequest(kind, 5), revisionAt(t, kind, 1, 1))
			applySBOM(t, s, sbomRequest(kind, 4), revisionAt(t, kind, 3, 3))
			req, raw := sbomRequest(kind, 6), revisionAt(t, kind, 2, 2)
			saveLegacySBOM(t, s, req, raw)
			s = open()
			checkSBOMCurrentRun(t, s, kind, "")
			if r := applySBOM(t, s, req, raw); !r.Replay || r.Stale {
				t.Fatalf("rewrote legacy receipt: %+v", r)
			}
			r := applySBOM(t, s, sbomRequest(kind, 7), revisionAt(t, kind, 3, 3))
			checkSBOMCurrentRun(t, s, kind, r.RunID)
		})
		t.Run(kind+"/multiple_highest_rows", func(t *testing.T) {
			open := sbomTestDatabase(t)
			s := open()
			applySBOM(t, s, sbomRequest(kind, 3), revisionAt(t, kind, 1, 3))
			partial := sbomRequest(kind, 5)
			partial.Status = "partial"
			applySBOM(t, s, partial, revisionAt(t, kind, 2, 4))
			saveLegacySBOM(t, s, sbomRequest(kind, 6), revisionAt(t, kind, 2, 1))
			s = open()
			checkSBOMCurrentRun(t, s, kind, "")
			req := sbomRequest(kind, 7)
			before := journalSnapshot(t, s, false)
			for _, v := range []int{2, 3} {
				if _, err := s.ImportSBOM(t.Context(), req, revisionAt(t, kind, v, 2)); !errors.Is(err, ErrIngestConflict) || journalSnapshot(t, s, false) != before {
					t.Fatalf("v%d ignored 04:00 generation bound: %v", v, err)
				}
			}
			r := applySBOM(t, s, req, revisionAt(t, kind, 3, 4))
			checkSBOMCurrentRun(t, s, kind, r.RunID)
		})
		t.Run(kind+"/changed_source", func(t *testing.T) {
			open := sbomTestDatabase(t)
			s := open()
			gap := sbomRequest(kind, 5)
			gap.Status = "missing"
			applySBOM(t, s, gap, nil)
			applySBOM(t, s, sbomRequest(kind, 4), revisionAt(t, kind, 1, 1))
			other := func(v int) []byte {
				raw := revisionAt(t, kind, v, v)
				if kind == "sbom" {
					return bytes.Replace(raw, []byte("urn:uuid:3"), []byte("urn:uuid:4"), 1)
				}
				return bytes.Replace(raw, []byte("fixture-db"), []byte("other-db"), 1)
			}
			saveLegacySBOM(t, s, sbomRequest(kind, 6), other(2))
			s = open()
			checkSBOMCurrentRun(t, s, kind, "")
			req := sbomRequest(kind, 7)
			if _, err := s.ImportSBOM(t.Context(), req, other(3)); !errors.Is(err, ErrIngestConflict) {
				t.Fatalf("legacy row replaced original source: %v", err)
			}
			r := applySBOM(t, s, req, revisionAt(t, kind, 3, 3))
			checkSBOMCurrentRun(t, s, kind, r.RunID)
		})
	}
}

func TestSBOMAuditFailureDoesNotAdvanceRevision(t *testing.T) {
	for _, kind := range []string{"sbom", "feed"} {
		t.Run(kind, func(t *testing.T) {
			open := sbomTestDatabase(t)
			s := open()
			if kind == "feed" {
				applySBOM(t, s, sbomRequest("sbom", 1), sbomDocument(t, 1, "1.0.0", false))
			}
			applySBOM(t, s, sbomRequest(kind, 2), revisionAt(t, kind, 1, 1))
			partial := sbomRequest(kind, 1)
			partial.Status = "partial"
			late := applySBOM(t, s, partial, revisionAt(t, kind, 2, 1))
			if !late.Stale {
				t.Fatalf("projected late partial v2: %+v", late)
			}
			checkSBOMCurrentRun(t, s, kind, "")
			if _, err := s.db.Exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'audit failure'); END`); err != nil {
				t.Fatal(err)
			}
			before := journalSnapshot(t, s, false)
			_, err := s.ImportSBOM(t.Context(), sbomRequest(kind, 5), revisionAt(t, kind, 3, 5))
			if err == nil || !strings.Contains(err.Error(), "audit failure") || journalSnapshot(t, s, false) != before {
				t.Fatalf("audit failure did not roll back: %v", err)
			}
			if _, err := s.db.Exec("DROP TRIGGER reject_audit"); err != nil {
				t.Fatal(err)
			}
			s = open()
			checkSBOMCurrentRun(t, s, kind, "")
			r := applySBOM(t, s, sbomRequest(kind, 4), revisionAt(t, kind, 2, 4))
			if r.Stale || r.Observations != 1 {
				t.Fatalf("rolled-back v3 blocked v2: %+v", r)
			}
			checkSBOMCurrentRun(t, s, kind, r.RunID)
		})
	}
}

// Append a synthetic pre-existing legacy record. This fixture never rewrites
// historical rows or disables the append-only safeguards.
func appendLegacySBOMMissingMembership(t *testing.T, s *Store, req adapter.SBOMRequest, raw []byte, mode string) {
	t.Helper()
	ctx := t.Context()
	u, err := adapter.ParseSBOMUpdate(req, raw)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(SBOMRecord{SBOMResult{RunID: u.RunID}, u})
	if err != nil {
		t.Fatal(err)
	}
	connector, path := "cyclonedx", "$.update.components"
	if req.Kind == "feed" {
		connector, path = "sbom_feed", "$.update.advisories"
	}
	run := model.IngestRun{ID: u.RunID, Connector: connector, Scope: u.Scope, StartedAt: u.ObservedAt, FinishedAt: &u.ObservedAt,
		Result: model.IngestResultSuccess, Coverage: model.IngestCoveragePartial, Cursor: "sha256:" + u.Digest}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertIngestRun(ctx, tx, run); err != nil {
		t.Fatal(err)
	}
	statement := `INSERT INTO sbom_updates(run_id,scope,kind,version,stale,body_json) VALUES(?,?,?,?,0,json_remove(?,?))`
	switch mode {
	case "null":
		statement = `INSERT INTO sbom_updates(run_id,scope,kind,version,stale,body_json) VALUES(?,?,?,?,0,json_set(?,?,json('null')))`
	case "missing":
	default:
		t.Fatalf("unsupported synthetic membership fixture %q", mode)
	}
	if _, err := tx.ExecContext(ctx, statement, u.RunID, u.Scope, u.Kind, u.Version, string(body), path); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestSBOMCurrentUnknownMembershipDoesNotReportZero(t *testing.T) {
	for _, tc := range []struct {
		name           string
		inventoryPkg   string
		feedPkg        string
		badInventory   string
		badFeed        string
		wantInventory  string
		wantFeed       string
		wantComponents int
		wantEmbedded   int
		wantMatches    int
	}{
		{"valid positive", "1.0.0", "1.0.0", "", "", "complete", "complete", 1, 1, 1},
		{"explicit empty inventory", "", "1.0.0", "", "", "complete", "complete", 0, 0, 0},
		{"explicit empty feed", "1.0.0", "", "", "", "complete", "complete", 1, 1, 0},
		{"null inventory", "1.0.0", "1.0.0", "null", "", "unknown", "complete", -1, -1, -1},
		{"missing inventory", "1.0.0", "1.0.0", "missing", "", "unknown", "complete", -1, -1, -1},
		{"null feed", "1.0.0", "1.0.0", "", "null", "complete", "unknown", 1, 1, -1},
		{"missing feed", "1.0.0", "1.0.0", "", "missing", "complete", "unknown", 1, 1, -1},
		{"both missing", "1.0.0", "1.0.0", "null", "missing", "unknown", "unknown", -1, -1, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := journalOwnedStore(t)
			ctx := t.Context()
			req := sbomRequest("sbom", 1)
			document := sbomDocument(t, 1, tc.inventoryPkg, true)
			if tc.inventoryPkg == "" {
				document = append(document[:len(document)-1], `,"vulnerabilities":[]}`...)
			}
			inventory := applySBOM(t, s, req, document)
			feed := applySBOM(t, s, sbomRequest("feed", 2), sbomFeed(1, tc.feedPkg))

			if tc.badInventory != "" {
				appendLegacySBOMMissingMembership(t, s, sbomRequest("sbom", 3), sbomDocument(t, 2, "1.0.0", true), tc.badInventory)
			}
			if tc.badFeed != "" {
				appendLegacySBOMMissingMembership(t, s, sbomRequest("feed", 4), sbomFeed(2, "1.0.0"), tc.badFeed)
			}

			before := journalSnapshot(t, s, false)
			state, err := s.QuerySBOMCurrent(ctx, req.Target)
			if err != nil {
				t.Fatal(err)
			}
			if after := journalSnapshot(t, s, false); after != before {
				t.Fatal("SBOM current query changed storage")
			}
			if state.InventoryStatus != tc.wantInventory || state.FeedStatus != tc.wantFeed {
				t.Errorf("statuses inventory=%q, feed=%q; want %q, %q", state.InventoryStatus, state.FeedStatus, tc.wantInventory, tc.wantFeed)
			}
			wantInventoryRunID, wantFeedRunID := inventory.RunID, feed.RunID
			if tc.badInventory != "" {
				wantInventoryRunID = ""
			}
			if tc.badFeed != "" {
				wantFeedRunID = ""
			}
			if state.InventoryRunID != wantInventoryRunID || state.FeedRunID != wantFeedRunID {
				t.Error("current receipt IDs do not distinguish unknown membership from the valid counterpart")
			}
			if tc.wantComponents < 0 {
				if state.Components != nil {
					t.Error("unknown component membership was reported as known")
				}
			} else if state.Components == nil || len(state.Components) != tc.wantComponents {
				t.Errorf("components %v; want explicit list with %d entries", state.Components, tc.wantComponents)
			}
			checkCount := func(name string, got *int, want int) {
				t.Helper()
				if got == nil {
					if want >= 0 {
						t.Errorf("%s unknown; want %d", name, want)
					}
				} else if want < 0 || *got != want {
					t.Errorf("%s=%d; want %d (-1 means unknown)", name, *got, want)
				}
			}
			checkCount("embedded matches", state.EmbeddedMatches, tc.wantEmbedded)
			checkCount("feed matches", state.FeedMatches, tc.wantMatches)
		})
	}
}

func TestSBOMInvalidCompleteMembershipIsNotMatchingPeer(t *testing.T) {
	for _, kind := range []string{"sbom", "feed"} {
		t.Run(kind, func(t *testing.T) {
			s := journalOwnedStore(t)
			req := sbomRequest("sbom", 1)
			applySBOM(t, s, req, sbomDocument(t, 1, "1.0.0", true))
			applySBOM(t, s, sbomRequest("feed", 2), sbomFeed(1, "1.0.0"))
			before, err := s.QueryFindings(t.Context())
			if err != nil || len(before) != 2 {
				t.Fatalf("expected two original positive candidates: %+v %v", before, err)
			}

			var result SBOMResult
			wantObservations := 0
			if kind == "sbom" {
				appendLegacySBOMMissingMembership(t, s, sbomRequest("sbom", 3), sbomDocument(t, 2, "1.0.0", true), "null")
				result = applySBOM(t, s, sbomRequest("feed", 4), sbomFeed(2, "1.0.0"))
			} else {
				appendLegacySBOMMissingMembership(t, s, sbomRequest("feed", 3), sbomFeed(2, "1.0.0"), "missing")
				result = applySBOM(t, s, sbomRequest("sbom", 4), sbomDocument(t, 2, "1.0.0", true))
				wantObservations = 1 // the document's own embedded advisory stays valid
			}
			if result.PeerRunID != "" || result.Observations != wantObservations {
				t.Errorf("invalid complete record used as peer or independent evidence lost: %+v; want %d observations and no peer", result, wantObservations)
			}
			after, err := s.QueryFindings(t.Context())
			if err != nil || len(after) != len(before) {
				t.Fatalf("prior findings lost or spurious findings added: %+v %v", after, err)
			}
			feedCount, embeddedCount := 0, 0
			for _, f := range after {
				if f.SourceStatus != model.SourceStatusActive {
					t.Errorf("unexpected finding status %q", f.SourceStatus)
				}
				observations, err := s.QueryObservations(t.Context(), f.ID)
				if err != nil || len(observations) == 0 {
					t.Fatalf("finding has no source observations: %+v %v", observations, err)
				}
				switch observations[0].Source {
				case "sbom_feed":
					feedCount++
					if len(observations) != 1 || !f.LastSeen.Equal(sbomRequest("feed", 2).ObservedAt) {
						t.Error("previous feed candidate was incorrectly refreshed")
					}
				case "cyclonedx":
					embeddedCount++
					if len(observations) != 1+wantObservations {
						t.Error("independent embedded candidate was not preserved")
					}
				default:
					t.Errorf("unexpected source %q", observations[0].Source)
				}
			}
			if feedCount != 1 || embeddedCount != 1 {
				t.Errorf("original source distinctions lost: feed=%d embedded=%d", feedCount, embeddedCount)
			}
		})
	}
}
