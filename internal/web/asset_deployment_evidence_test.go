package web

import (
	"bytes"
	"html/template"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func renderAssetDeploymentEvidenceFixture(t *testing.T, data any) string {
	t.Helper()
	tmpl, err := template.New("").ParseFS(templateFS, "templates/asset_deployment_evidence.html")
	if err != nil {
		t.Fatalf("配備版の証拠テンプレートを読み込めません: %v", err)
	}
	var out bytes.Buffer
	if err := tmpl.ExecuteTemplate(&out, "assetDeploymentEvidence", data); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestAssetDeploymentEvidenceTemplateDoesNotTreatNormalAllocationAsMeasuredTraffic(t *testing.T) {
	// Explicitly model a 100% normal allocation with a second version at 0%.
	// Both rows must survive rendering; no measured traffic/current-request
	// assertion is justified.
	v := map[string]any{
		"StateLabel": "観測あり（最新）", "StateClass": "badge-info",
		"StateExplanation": "保存された最新の配備構成です。", "HasBinding": true,
		"Repository": "owner/repo", "Environment": "prod",
		"Provider": "cloudflare", "Account": "account-a", "Target": "worker-a",
		"LatestFetchAt": "2026-12-25T09:05:00Z",
		"Snapshot": map[string]any{
			"Label": "最新の配備観測", "DeploymentID": "deployment-new",
			"ObservedAt": "2026-12-25T09:05:00Z", "DeployedAt": "2026-12-25T09:00:00Z",
			"EvidenceID": "deployment-evidence",
			"Versions": []map[string]any{
				{"VersionID": "version-new", "Allocation": "100%", "SHA": strings.Repeat("a", 40), "EvidenceID": "build-a", "EvidenceAt": "2026-12-25T09:06:00Z"},
				{"VersionID": "version-old", "Allocation": "0%", "ZeroAllocation": true, "SHA": "未確認"},
			},
			"Comparison": map[string]any{"Label": "すべて一致", "Matching": "100%", "Other": "0%", "Unknown": "0%"},
		},
		"Release": map[string]any{
			"Tag": "v1", "SHA": strings.Repeat("a", 40), "PublishedAt": "2026-12-25T08:00:00Z",
			"ObservedAt": "2026-12-25T09:05:00Z", "EvidenceID": "release-a",
		},
	}
	html := renderAssetDeploymentEvidenceFixture(t, v)
	for _, want := range []string{"通常配分（設定値）", "実際のリクエスト数", "0%でも明示的なバージョン指定で実行される場合があります", "version-new", "version-old", "通常配分とリリースの比較", "すべて一致", "2026-12-25T09:06:00Z"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, rejected := range []string{"全リクエスト修正済み", "脆弱性解消済み", "<form", "<script"} {
		if strings.Contains(html, rejected) {
			t.Errorf("unexpected %q", rejected)
		}
	}
}

var evidenceFixtureNow = time.Date(2026, 12, 25, 9, 10, 0, 0, time.UTC)

func deploymentEvidenceFixture() (model.DeploymentIdentity, model.DeploymentSnapshot, model.DeploymentFetch, model.DeploymentRelease) {
	id := model.DeploymentIdentity{
		AssetID: "asset-a", Repository: "owner/repo", Environment: "production",
		Provider: "cloudflare", Account: "account-a", Target: "worker-a",
	}
	points := 10000
	snapshot := model.DeploymentSnapshot{
		Identity: id, DeploymentID: "deployment-a", EvidenceID: "evidence-a",
		ObservedAt: evidenceFixtureNow.Add(-2 * time.Minute), DeployedAt: evidenceFixtureNow.Add(-5 * time.Minute),
		Versions: []model.DeployedVersion{{
			VersionID: "version-a", TrafficBasisPoints: &points,
			CommitEvidence: &model.DeploymentCommitEvidence{
				Identity: id, VersionID: "version-a", SHA: strings.Repeat("a", 40),
				EvidenceID: "build-a", ObservedAt: evidenceFixtureNow.Add(-time.Minute),
			},
		}},
	}
	fetch := model.DeploymentFetch{Identity: id, FinishedAt: snapshot.ObservedAt, Result: model.DeploymentFetchSuccess}
	release := model.DeploymentRelease{
		Repository: id.Repository, Tag: "v1", SHA: strings.Repeat("a", 40), EvidenceID: "release-a",
		PublishedAt: evidenceFixtureNow.Add(-time.Hour), ObservedAt: evidenceFixtureNow.Add(-time.Minute),
	}
	return id, snapshot, fetch, release
}

func mustAssetDeploymentProjection(t *testing.T, id model.DeploymentIdentity, configured bool, snapshot *model.DeploymentSnapshot, fetch *model.DeploymentFetch, release *model.DeploymentRelease, window time.Duration) model.DeploymentProjection {
	t.Helper()
	p, err := model.ProjectDeployment(id, configured, snapshot, fetch, release, evidenceFixtureNow, window)
	if err != nil {
		t.Fatalf("invalid test fixture: %v", err)
	}
	return p
}

func TestAssetDeploymentEvidenceViewNoBindingMissingEmptyFailureAndStale(t *testing.T) {
	id, snapshot, fetch, _ := deploymentEvidenceFixture()
	failed := model.DeploymentFetch{Identity: id, FinishedAt: evidenceFixtureNow.Add(-time.Minute), Result: model.DeploymentFetchFailed, FailureKind: model.DeploymentFailureTimeout}
	empty := model.DeploymentFetch{Identity: id, FinishedAt: evidenceFixtureNow.Add(-time.Minute), Result: model.DeploymentFetchEmpty}

	cases := []struct {
		name       string
		configured bool
		snapshot   *model.DeploymentSnapshot
		fetch      *model.DeploymentFetch
		maxAge     time.Duration
		want, not  []string
	}{
		{"no binding", false, nil, nil, time.Hour, []string{"配備先未設定", "設定されていません"}, []string{"deployment-a", "配備先</dt>"}},
		{"configured but never collected", true, nil, nil, time.Hour, []string{"未取得", "worker-a"}, []string{"deployment-a", "取得成功（空）"}},
		{"empty without history", true, nil, &empty, time.Hour, []string{"取得成功（空）", "配備版は確認できません"}, []string{"deployment-a", "過去の成功観測"}},
		{"failed with history", true, &snapshot, &failed, time.Hour, []string{"取得失敗", "タイムアウト", "過去の成功観測", "現在の配備構成は未確認", "deployment-a", "2026-12-25T09:09:00Z", "2026-12-25T09:08:00Z"}, []string{"最新の配備観測", "観測の鮮度期限切れ"}},
		{"empty with history", true, &snapshot, &empty, time.Hour, []string{"取得成功（空）", "過去の成功観測", "現在の配備構成は未確認", "deployment-a"}, []string{"最新の配備観測"}},
		{"latest success stale", true, &snapshot, &fetch, time.Second, []string{"観測期限切れ", "過去の成功観測", "観測の鮮度期限切れ", "取得結果の鮮度期限切れ"}, []string{"最新の配備観測"}},
		{"failed and independently stale", true, &snapshot, &failed, time.Second, []string{"取得失敗", "過去の成功観測", "観測の鮮度期限切れ", "取得結果の鮮度期限切れ"}, []string{"最新の配備観測"}},
		{"fresh attempt but stale history", true, &snapshot, &failed, 90 * time.Second, []string{"取得失敗", "過去の成功観測", "観測の鮮度期限切れ"}, []string{"取得結果の鮮度期限切れ", "最新の配備観測"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := mustAssetDeploymentProjection(t, id, tc.configured, tc.snapshot, tc.fetch, nil, tc.maxAge)
			view, err := buildNativeAssetDeploymentEvidenceView(id.AssetID, id, tc.configured, &p, evidenceFixtureNow, tc.maxAge)
			if err != nil {
				t.Fatal(err)
			}
			html := renderAssetDeploymentEvidenceFixture(t, view)
			for _, want := range tc.want {
				if !strings.Contains(html, want) {
					t.Errorf("missing %q", want)
				}
			}
			for _, not := range tc.not {
				if strings.Contains(html, not) {
					t.Errorf("unexpected %q", not)
				}
			}
		})
	}
}

func TestAssetDeploymentEvidenceViewReleaseOnlyNeverAssertsDeployment(t *testing.T) {
	id, _, _, release := deploymentEvidenceFixture()
	for _, configured := range []bool{false, true} {
		p := mustAssetDeploymentProjection(t, id, configured, nil, nil, &release, time.Hour)
		view, err := buildNativeAssetDeploymentEvidenceView(id.AssetID, id, configured, &p, evidenceFixtureNow, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		html := renderAssetDeploymentEvidenceFixture(t, view)
		if !strings.Contains(html, "リリースの公開だけでは、対象環境への配備は確認できません") || !strings.Contains(html, release.SHA) || strings.Contains(html, "通常配分とリリースの比較") || strings.Contains(html, "最新の配備観測") {
			t.Fatalf("release evidence implied deployment: %s", html)
		}
	}
}

func TestAssetDeploymentEvidenceViewExactNormalAllocationAndReleaseComparison(t *testing.T) {
	id, snapshot, fetch, release := deploymentEvidenceFixture()
	high, low := 9999, 1
	fallback := 0
	snapshot.Versions[0].TrafficBasisPoints = &high
	snapshot.Versions = append(snapshot.Versions,
		model.DeployedVersion{VersionID: "version-unknown", TrafficBasisPoints: &low},
		model.DeployedVersion{VersionID: "version-zero", TrafficBasisPoints: &fallback},
	)
	p := mustAssetDeploymentProjection(t, id, true, &snapshot, &fetch, &release, time.Hour)
	view, err := buildNativeAssetDeploymentEvidenceView(id.AssetID, id, true, &p, evidenceFixtureNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	html := renderAssetDeploymentEvidenceFixture(t, view)
	for _, want := range []string{"99.99%", "0.01%", "0%（通常配分なし）", "version-zero", "一部の SHA が未確認", "build-a", "証拠 ID: build-a", "2026-12-25T09:09:00Z"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}

	// 0% contributes no uncertainty to the normal allocation comparator, but is
	// still listed and must not be treated as an impossible request path.
	full := 10000
	snapshot.Versions[0].TrafficBasisPoints = &full
	snapshot.Versions[1].TrafficBasisPoints = &fallback
	p = mustAssetDeploymentProjection(t, id, true, &snapshot, &fetch, &release, time.Hour)
	view, err = buildNativeAssetDeploymentEvidenceView(id.AssetID, id, true, &p, evidenceFixtureNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	html = renderAssetDeploymentEvidenceFixture(t, view)
	if !strings.Contains(html, "すべて一致") || !strings.Contains(html, "version-unknown") ||
		!strings.Contains(html, "0%でも明示的なバージョン指定") || strings.Contains(html, "すべてのリクエスト") {
		t.Fatalf("the normal allocation comparator was overstated: %s", html)
	}
}

func TestAssetDeploymentEvidenceViewRejectsUntrustedOrMismatchedProjection(t *testing.T) {
	id, snapshot, fetch, release := deploymentEvidenceFixture()
	p := mustAssetDeploymentProjection(t, id, true, &snapshot, &fetch, &release, time.Hour)
	other := id
	other.Account = "account-b"
	fakeState := p
	fakeState.State = model.DeploymentStateMissing
	for _, tc := range []struct {
		name, asset string
		binding     model.DeploymentIdentity
		configured  bool
		projection  *model.DeploymentProjection
	}{
		{"other asset", "asset-other", id, true, &p},
		{"other account", id.AssetID, other, true, &p},
		{"configured but read unavailable", id.AssetID, id, true, nil},
		{"misleading projection state", id.AssetID, id, true, &fakeState},
		{"observations without binding", id.AssetID, id, false, &p},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := buildNativeAssetDeploymentEvidenceView(tc.asset, tc.binding, tc.configured, tc.projection, evidenceFixtureNow, time.Hour)
			if err == nil {
				t.Fatal("invalid input accepted")
			}
			if v.Snapshot != nil || v.Release != nil || v.HasBinding || v.StateLabel != "観測を表示できません" {
				t.Fatalf("invalid input leaked data or claimed a state: %#v", v)
			}
			html := renderAssetDeploymentEvidenceFixture(t, v)
			if strings.Contains(html, "deployment-a") || strings.Contains(html, release.SHA) || strings.Contains(html, "worker-a") {
				t.Fatalf("invalid input rendered data: %s", html)
			}
		})
	}
}

func TestAssetDeploymentEvidenceViewEscapesDisplayLabels(t *testing.T) {
	id, snapshot, fetch, release := deploymentEvidenceFixture()
	id.Target = "<img src=x onerror=alert(1)>"
	snapshot.Identity = id
	snapshot.Versions[0].CommitEvidence.Identity = id
	fetch.Identity = id
	release.Tag = "<script>alert(1)</script>"
	p := mustAssetDeploymentProjection(t, id, true, &snapshot, &fetch, &release, time.Hour)
	view, err := buildNativeAssetDeploymentEvidenceView(id.AssetID, id, true, &p, evidenceFixtureNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	html := renderAssetDeploymentEvidenceFixture(t, view)
	if strings.Contains(html, "<img") || strings.Contains(html, "<script") || !strings.Contains(html, "&lt;img") || !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("provider label was not plain escaped text: %s", html)
	}
}

func TestAssetDeploymentEvidenceViewExplicitlyAbsentBindingWithoutRepository(t *testing.T) {
	id := model.DeploymentIdentity{AssetID: "asset-a"}
	view, err := buildNativeAssetDeploymentEvidenceView(id.AssetID, id, false, nil, evidenceFixtureNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	html := renderAssetDeploymentEvidenceFixture(t, view)
	if !strings.Contains(html, "配備先未設定") || strings.Contains(html, "取得失敗") || strings.Contains(html, "通常配分とリリースの比較") {
		t.Fatalf("no-binding view was not distinct: %s", html)
	}
}

func TestAssetDeploymentEvidenceViewNormalComparisonNotLatestUpload(t *testing.T) {
	id, snapshot, fetch, release := deploymentEvidenceFixture()
	oldSHA := strings.Repeat("b", 40)
	snapshot.Versions[0].CommitEvidence.SHA = oldSHA
	zero, ninety, ten, full := 0, 9000, 1000, 10000
	candidate := model.DeployedVersion{
		VersionID: "version-candidate", TrafficBasisPoints: &zero,
		CommitEvidence: &model.DeploymentCommitEvidence{Identity: id, VersionID: "version-candidate", SHA: release.SHA, EvidenceID: "build-candidate", ObservedAt: evidenceFixtureNow.Add(-time.Minute)},
	}
	snapshot.Versions = append(snapshot.Versions, candidate)

	for _, tc := range []struct {
		name           string
		old, candidate *int
		omitReleaseSHA bool
		want           string
	}{
		{"candidate at zero", &full, &zero, false, "一致なし"},
		{"partial candidate", &ninety, &ten, false, "一部一致"},
		{"unresolved release tag", &full, &zero, true, "未確認（リリースの Git SHA または比較に必要な証拠が不足）"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := release
			if tc.omitReleaseSHA {
				r.SHA = ""
			}
			snapshot.Versions[0].TrafficBasisPoints = tc.old
			snapshot.Versions[1].TrafficBasisPoints = tc.candidate
			p := mustAssetDeploymentProjection(t, id, true, &snapshot, &fetch, &r, time.Hour)
			view, err := buildNativeAssetDeploymentEvidenceView(id.AssetID, id, true, &p, evidenceFixtureNow, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			html := renderAssetDeploymentEvidenceFixture(t, view)
			if !strings.Contains(html, tc.want) || !strings.Contains(html, "version-candidate") {
				t.Errorf("expected %q and retained candidate row: %s", tc.want, html)
			}
		})
	}
}
