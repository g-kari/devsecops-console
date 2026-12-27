package web

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestAssetDeploymentEvidenceRouteShowsUnconfiguredState(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	findingID := seedConsoleDependabot(t, db, "deployment-route", 1, "CVE-2099-0001")
	finding, err := db.GetFindingDetail(t.Context(), findingID)
	if err != nil {
		t.Fatal(err)
	}
	before := nativeSnapshot(t, db)
	route := "/assets/" + finding.Asset.ID
	body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
	if !strings.Contains(body, "配備先未設定") {
		t.Fatal("asset detail does not explicitly distinguish unconfigured deployment evidence")
	}
	nativeConsoleRequest(t, srv, http.MethodHead, route, http.StatusOK)
	if after := nativeSnapshot(t, db); after != before {
		t.Fatal("read-only asset detail changed persisted records")
	}
}

func TestAssetDeploymentEvidenceRouteShowsOnlyExactEnabledBindings(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	findingID := seedConsoleDependabot(t, db, "deployment-route", 1, "CVE-2099-0001")
	otherID := seedConsoleDependabot(t, db, "another-route", 2, "CVE-2099-0002")
	finding, err := db.GetFindingDetail(t.Context(), findingID)
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.GetFindingDetail(t.Context(), otherID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Hour)
	srv.consoleNow = func() time.Time { return now }
	save := func(assetID, repo, env, target string) model.DeploymentIdentity {
		t.Helper()
		id := model.DeploymentIdentity{AssetID: assetID, Repository: repo, Environment: env, Provider: "cloudflare", Account: strings.Repeat("a", 32), Target: target}
		_, err := db.SaveCloudflareDeploymentBinding(t.Context(), store.CloudflareDeploymentBinding{Identity: id, Enabled: true}, func(_ context.Context, got model.DeploymentIdentity) error {
			if got != id {
				t.Fatalf("authorization scope mismatch: %+v", got)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	prod := save(finding.Asset.ID, "example/deployment-route", "production", "prod-worker")
	_ = save(finding.Asset.ID, "example/deployment-route", "staging", "stage-worker")
	disabled := save(finding.Asset.ID, "example/deployment-route", "disabled", "disabled-worker")
	foreign := save(other.Asset.ID, "example/another-route", "production", "foreign-worker")
	record := func(id model.DeploymentIdentity, name string) {
		t.Helper()
		at := now.Add(-time.Hour)
		all, zero := 10000, 0
		fetch := model.DeploymentFetch{Identity: id, FinishedAt: at, Result: model.DeploymentFetchSuccess}
		snap := &model.DeploymentSnapshot{Identity: id, DeploymentID: name, DeployedAt: at.Add(-time.Minute), ObservedAt: at, EvidenceID: name, Versions: []model.DeployedVersion{{VersionID: name + "-primary", TrafficBasisPoints: &all}, {VersionID: name + "-zero", TrafficBasisPoints: &zero}}}
		if err := db.RecordDeploymentObservation(t.Context(), id, fetch, snap, now); err != nil {
			t.Fatal(err)
		}
	}
	record(prod, "production-observation")
	record(disabled, "disabled-observation")
	binding, err := db.GetCloudflareDeploymentBinding(t.Context(), disabled.AssetID, disabled.Environment)
	if err != nil || binding == nil {
		t.Fatalf("read binding: %v", err)
	}
	binding.Enabled = false
	if _, err := db.SaveCloudflareDeploymentBinding(t.Context(), *binding, func(_ context.Context, got model.DeploymentIdentity) error {
		if got != disabled {
			t.Fatalf("disable auth mismatch: %+v", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	record(foreign, "foreign-observation")
	err = db.RecordDeploymentObservation(t.Context(), prod, model.DeploymentFetch{Identity: prod, FinishedAt: now.Add(-time.Minute), Result: model.DeploymentFetchFailed, FailureKind: model.DeploymentFailureTimeout}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	before := nativeSnapshot(t, db)
	beforeBindings, err := db.ListCloudflareDeploymentBindings(t.Context(), finding.Asset.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	beforeObservation, err := db.QueryDeploymentObservation(t.Context(), prod, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/assets/"+finding.Asset.ID, http.StatusOK)
	for _, want := range []string{"配備バージョン別観測（横スクロール可能）", "production-observation-primary", "production-observation-zero", "0%（通常配分なし）", "過去の成功観測", "取得失敗", "stage-worker", "未取得", "disabled-worker", "配備先は設定されていますが無効です"} {
		if !strings.Contains(body, want) {
			t.Errorf("asset page missing %q", want)
		}
	}
	for _, bad := range []string{"foreign-worker", "foreign-observation", "disabled-observation", "配備先未設定"} {
		if strings.Contains(body, bad) {
			t.Errorf("unexpected asset evidence %q", bad)
		}
	}
	if after := nativeSnapshot(t, db); after != before {
		t.Fatal("asset route read mutated security state")
	}
	afterBindings, err := db.ListCloudflareDeploymentBindings(t.Context(), finding.Asset.ID, 20)
	if err != nil || !reflect.DeepEqual(beforeBindings, afterBindings) {
		t.Fatal("asset route changed binding records")
	}
	afterObservation, err := db.QueryDeploymentObservation(t.Context(), prod, now, 24*time.Hour)
	if err != nil || !reflect.DeepEqual(beforeObservation, afterObservation) {
		t.Fatal("asset route changed observation records")
	}
}

func TestAssetDeploymentEvidenceRouteReenabledBindingDoesNotPromoteOldObservation(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	findingID := seedConsoleDependabot(t, db, "deployment-reenable", 1, "CVE-2099-0003")
	finding, err := db.GetFindingDetail(t.Context(), findingID)
	if err != nil {
		t.Fatal(err)
	}
	id := model.DeploymentIdentity{AssetID: finding.Asset.ID, Repository: "example/deployment-reenable", Environment: "production", Provider: "cloudflare", Account: strings.Repeat("b", 32), Target: "reenable-worker"}
	authorized := func(_ context.Context, got model.DeploymentIdentity) error {
		if got != id {
			t.Fatalf("wrong authorized identity: %+v", got)
		}
		return nil
	}
	binding, err := db.SaveCloudflareDeploymentBinding(t.Context(), store.CloudflareDeploymentBinding{Identity: id, Enabled: true}, authorized)
	if err != nil {
		t.Fatal(err)
	}
	at := binding.ConfiguredAt
	points := 10000
	if err = db.RecordDeploymentObservation(t.Context(), id, model.DeploymentFetch{Identity: id, FinishedAt: at, Result: model.DeploymentFetchSuccess}, &model.DeploymentSnapshot{Identity: id, DeploymentID: "old-config-deploy", DeployedAt: at.Add(-time.Minute), ObservedAt: at, EvidenceID: "old-config-evidence", Versions: []model.DeployedVersion{{VersionID: "old-config-version", TrafficBasisPoints: &points}}}, at); err != nil {
		t.Fatal(err)
	}
	binding.Enabled = false
	binding, err = db.SaveCloudflareDeploymentBinding(t.Context(), binding, authorized)
	if err != nil {
		t.Fatal(err)
	}
	binding.Enabled = true
	binding, err = db.SaveCloudflareDeploymentBinding(t.Context(), binding, authorized)
	if err != nil {
		t.Fatal(err)
	}
	if !binding.ConfiguredAt.After(at) {
		t.Fatal("config revision timestamp not newer")
	}
	srv.consoleNow = func() time.Time { return binding.ConfiguredAt.Add(time.Second) }
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/assets/"+finding.Asset.ID, http.StatusOK)
	if !strings.Contains(body, "設定変更後未取得") || !strings.Contains(body, "設定変更前の成功観測") || !strings.Contains(body, "old-config-version") || strings.Contains(body, "観測あり（最新）") {
		t.Fatal("prior observation was not clearly retained as history after re-enabling")
	}
}
