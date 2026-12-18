package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/evaluator"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func seedSavedReview(t *testing.T, db *store.Store, repo string) (string, *model.AlertRecord) {
	t.Helper()
	at := time.Date(2026, 11, 9, 10, 0, 0, 0, time.UTC)
	alert := model.Alert{
		Owner: "Example", Repo: repo, Number: 42, State: "open", CreatedAt: at, UpdatedAt: at,
		PackageName: "quartz", PackageEcosystem: "npm", FixedIn: "3.2.4",
		CVEID: "CVE-2099-0042", Severity: model.SeverityHigh, Summary: "Synthetic advisory for quartz",
	}
	p := new(evaluator.DirectEvaluator).Identity(alert)
	p.Model = "demo-model"
	p.CacheKey = p.Key()
	p.EvaluatedAt = at.Add(time.Hour)
	record := &model.AlertRecord{
		Alert: alert, EvalStatus: model.EvalStatusDone, State: model.AlertStatePending,
		Evaluation: &model.Evaluation{
			Provenance: p, Recommendation: "manual-review",
			Impact:    "対象版を使用している場合、表示に影響する可能性があります。",
			Reasoning: "対象機能の利用を " + repo + " で確認してください。",
		},
	}
	if _, err := db.SaveObservedWithError(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	projection, err := adapter.NormalizeDependabot(*record, "synthetic", at)
	if err != nil {
		t.Fatal(err)
	}
	return projection.Finding.ID, record
}

func TestFindingReviewIsReadOnlyAndBoundToCurrentObservation(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id, record := seedSavedReview(t, db, "Portal")
	other, _ := seedSavedReview(t, db, "Other")
	before := nativeSnapshot(t, db)
	for _, suffix := range []string{"", "?list=view%3Dasset"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+id+suffix, 200)
		for _, want := range []string{
			"AI の一次整理", "AI 生成", "demo-model", "manual-review", "担当者が確認すること",
			record.Evaluation.Impact, record.Evaluation.Reasoning, fmt.Sprintf(`href="/alerts/%d"`, record.Alert.ID),
			`href="/settings#ai-setup"`, `href="/settings#linear-setup"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("missing %q in review %s", want, suffix)
			}
		}
		if strings.Contains(body, "利用を Other") || strings.Contains(body, record.Evaluation.Provenance.InputHash) {
			t.Fatal("unrelated or private evaluation data included")
		}
	}
	api := findingsAPIRequest(t, srv, http.MethodGet, "/api/v1/findings/"+id, 200)
	if strings.Contains(api.Body.String(), "manual-review") || nativeSnapshot(t, db) != before {
		t.Fatal("viewing a review changed the API or stored data")
	}
	srv.cfg.Targets[0].Excludes = []string{"other"}
	if strings.Contains(nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+other, 200), "manual-review") {
		t.Fatal("history offered an AI decision")
	}
	record.Alert.FixedIn = "3.2.5"
	if _, err := db.SaveObservedWithError(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+id, 200)
	if strings.Contains(body, "manual-review") || !strings.Contains(body, "現在の入力との一致を確認できない") {
		t.Fatal("stale recommendation shown for changed alert")
	}
}

func TestFindingReviewRejectsInconsistentAssetOrObservationEvenWithSameCVE(t *testing.T) {
	_, db := newFindingsAPITestServer(t)
	id, _ := seedSavedReview(t, db, "Portal")
	other, _ := seedSavedReview(t, db, "Worker")
	detail, err := db.GetFindingDetail(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := db.GetFindingDetail(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*store.FindingDetail){
		"finding asset": func(d *store.FindingDetail) { d.Finding.AssetID = foreign.Asset.ID },
		"asset":         func(d *store.FindingDetail) { d.Asset = foreign.Asset },
		"advisory":      func(d *store.FindingDetail) { d.Finding.VulnerabilityID = "CVE-2099-0002" },
		"observation":   func(d *store.FindingDetail) { d.Observations[0].FindingID = other },
		"source id":     func(d *store.FindingDetail) { d.Observations[0].SourceFindingID = foreign.Finding.SourceFindingID },
	} {
		changed := detail
		changed.Observations = append([]model.Observation(nil), detail.Observations...)
		change(&changed)
		if review, err := db.FindingReview(t.Context(), changed); err != nil || review != nil {
			t.Errorf("inconsistent %s got a review or unexpected error: %v", name, err)
		}
	}
}

func TestOverviewAndDetailDisplayTheSamePackageVersionAndIdentifier(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	for _, path := range []string{"/security", "/findings"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, path, 200)
		if !strings.Contains(body, "/settings#monitor-targets") || !strings.Contains(body, "/settings#github-app") {
			t.Fatalf("empty %s did not offer setup", path)
		}
	}
	id, _ := seedConsoleTrivy(t, db)
	for _, path := range []string{"/security", "/findings", "/findings/" + id, "/findings/" + id + "?list=view%3Dasset"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, path, 200)
		for _, want := range []string{"<strong>synthetic-package</strong>", "検出時の版 1.0.0", "修正版 1.0.1", "CVE-2099-0001"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
	}
}
