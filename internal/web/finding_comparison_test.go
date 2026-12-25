package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingpreviewwire"
)

func comparisonQuery(base findingPreviewResponse) url.Values {
	return url.Values{
		"as_of":      {base.Result.AsOf.Format(time.RFC3339Nano)},
		"compare":    {fmt.Sprintf("%x", sha256.Sum256(base.InputSnapshot))},
		"finding_id": {base.Result.FindingID}, "asset_id": {base.Result.AssetID}, "cve": {base.Result.CVE},
		"exposure": {"internet"}, "criticality": {"critical"},
		"applicability": {"unknown"}, "reachability": {"unknown"}, "observed_at": {""}, "expires_at": {""},
	}
}

func renderedSnapshot(t *testing.T, body, id string) string {
	t.Helper()
	_, rest, found := strings.Cut(body, `id="`+id+`"`)
	_, value, opened := strings.Cut(rest, ">")
	replay, _, closed := strings.Cut(value, "</textarea>")
	if !found || !opened || !closed {
		t.Fatalf("missing replay input %s", id)
	}
	return html.UnescapeString(replay)
}

func TestFindingComparisonReplaysBoundHypothesesAndLeavesBaselineIntact(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "worker", 1, "CVE-2026-0001")
	other := seedConsoleDependabot(t, db, "payments", 2, "CVE-2026-0001")
	at := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	importAPIEnrichment(t, db, "epss", "#model_version:synthetic,score_date:2026-11-06\ncve,epss,percentile\nCVE-2026-0001,0,0\n", at.Add(-72*time.Hour), 381)
	before := nativeSnapshot(t, db)
	base := readPreviewResponse(t, srv, id, at)
	q := comparisonQuery(base)
	route := "/findings/" + id + "/priority-preview?"
	form := nativeConsoleRequest(t, srv, http.MethodGet, route+"as_of="+q.Get("as_of"), http.StatusOK)
	if !strings.Contains(form, `name="compare" value="`+q.Get("compare")+`"`) || strings.Contains(form, `id="comparison-snapshot"`) {
		t.Fatal("base form must pin the exact snapshot without running a comparison")
	}
	cli := buildPreviewFindingCLI(t)
	for _, schema := range []string{"profile", "assessment"} {
		decode := findingpreviewwire.DecodeProfile
		if schema == "assessment" {
			q.Set("applicability", "not_affected")
			q.Set("observed_at", "2026-11-07T09:00:00+09:00")
			q.Set("expires_at", "2026-11-10T00:00:00Z")
			decode = findingpreviewwire.DecodeAssessment
		}
		body := nativeConsoleRequest(t, srv, http.MethodGet, route+q.Encode(), http.StatusOK)
		if renderedSnapshot(t, body, "preview-snapshot") != string(base.InputSnapshot) || strings.Contains(body, other) ||
			!strings.Contains(body, "preview-finding --schema "+schema) || !strings.Contains(body, "仮定による差分") ||
			!strings.Contains(body, "基準の試算") || !strings.Contains(body, "インターネット") {
			t.Fatalf("%s comparison lost its baseline, labels or scope", schema)
		}
		snapshot := renderedSnapshot(t, body, "comparison-snapshot")
		projected, err := decode([]byte(snapshot))
		if err != nil {
			t.Fatal(err)
		}
		if !projected.PreviewOnly || projected.FindingID != id || projected.AssetID != base.Result.AssetID ||
			projected.CVE != base.Result.CVE || !projected.AsOf.Equal(at) || projected.EPSS == nil || !reflect.DeepEqual(projected.EPSS, base.Result.EPSS) ||
			projected.InputSnapshot.CVSSKnown || projected.InputSnapshot.Profile.Authentication != "unknown" ||
			projected.InputSnapshot.Profile.Exposure != "internet" || projected.InputSnapshot.Assessment.Reachability != "unknown" {
			t.Fatalf("lost binding, evidence or unknowns for %s", schema)
		}
		if schema == "assessment" && (projected.ScoreResult.Status != "not_affected" || !strings.Contains(body, "計画対応") || !strings.Contains(body, "実証")) {
			t.Fatal("hypothetical non-applicability must remain an unverified model outcome")
		}
		cmd := exec.Command(cli, "--schema", schema)
		cmd.Stdin = strings.NewReader(snapshot)
		output, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		// Compare wire results directly. A decoded +09:00 timestamp may use
		// the host's local zone instead of a fixed-offset location.
		want, err := json.Marshal(projected)
		if err != nil {
			t.Fatal(err)
		}
		var replay struct {
			Result json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(output, &replay); err != nil || !bytes.Equal(replay.Result, want) || !strings.Contains(body, fmt.Sprintf("%d〜%d", projected.ScoreResult.Lower, projected.ScoreResult.Upper)) {
			t.Fatalf("%s CLI replay did not match the presented result: %v", schema, err)
		}
	}
	q.Set("expires_at", q.Get("as_of"))
	expired := nativeConsoleRequest(t, srv, http.MethodGet, route+q.Encode(), http.StatusOK)
	if !strings.Contains(expired, "評価時点で失効") || strings.Contains(expired, "計画対応") {
		t.Fatal("expired assessment marked applicable")
	}
	q.Set("reachability", "reachable")
	q.Set("expires_at", "2026-11-10T00:00:00Z")
	conflict := nativeConsoleRequest(t, srv, http.MethodGet, route+q.Encode(), http.StatusOK)
	if !strings.Contains(conflict, "到達可能との仮定もあります") || !strings.Contains(conflict, "対象の版と根拠を確認") {
		t.Fatal("reachable and not affected assumptions need an explicit warning")
	}
	if !reflect.DeepEqual(readPreviewResponse(t, srv, id, at), base) || nativeSnapshot(t, db) != before {
		t.Fatal("comparison modified stored data or base API output")
	}
}

func TestFindingComparisonRejectsTargetDriftAndIncompleteClaims(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "worker", 1, "CVE-2026-0001")
	other := seedConsoleDependabot(t, db, "api", 2, "CVE-2026-0001")
	at := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	base := readPreviewResponse(t, srv, id, at)
	foreign := readPreviewResponse(t, srv, other, at)
	route := "/findings/" + id + "/priority-preview?"
	q := comparisonQuery(base)
	q.Set("applicability", "affected")
	q.Set("reachability", "reachable")
	q.Set("observed_at", "2026-11-08T00:00:00Z")
	q.Set("expires_at", "2026-11-10T00:00:00Z")
	nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+other+"/priority-preview?"+q.Encode(), http.StatusConflict)
	for field, value := range map[string]string{"asset_id": foreign.Result.AssetID, "finding_id": other, "cve": "CVE-2099-0002", "compare": "wrong", "as_of": "2026-11-10T00:00:00Z"} {
		bad := q.Clone()
		bad.Set(field, value)
		body := nativeConsoleRequest(t, srv, http.MethodGet, route+bad.Encode(), http.StatusConflict)
		if strings.Contains(body, "comparison-snapshot") || strings.Contains(body, other) {
			t.Errorf("accepted or echoed foreign %s", field)
		}
	}
	for field, value := range map[string]string{"exposure": "PRIVATE-invalid", "criticality": "restricted", "reachability": "affected", "observed_at": "2026-11-09T01:00:00Z", "expires_at": "2026-11-08T00:00:00Z", "applicability": ""} {
		bad := q.Clone()
		bad.Set(field, value)
		body := nativeConsoleRequest(t, srv, http.MethodGet, route+bad.Encode(), http.StatusBadRequest)
		if strings.Contains(body, "comparison-snapshot") || strings.Contains(body, "PRIVATE-invalid") {
			t.Errorf("invalid %s rendered", field)
		}
	}
	for _, key := range []string{"as_of", "compare", "asset_id", "expires_at", "exposure"} {
		bad := q.Clone()
		bad.Del(key)
		nativeConsoleRequest(t, srv, http.MethodGet, route+bad.Encode(), http.StatusBadRequest)
	}
	nativeConsoleRequest(t, srv, http.MethodGet, route+q.Encode()+"&exposure=internal", http.StatusBadRequest)
	empty := comparisonQuery(base)
	empty.Set("criticality", "unknown")
	empty.Set("exposure", "unknown")
	nativeConsoleRequest(t, srv, http.MethodGet, route+empty.Encode(), http.StatusBadRequest)
	empty.Set("exposure", "internal")
	empty.Set("observed_at", q.Get("observed_at"))
	nativeConsoleRequest(t, srv, http.MethodGet, route+empty.Encode(), http.StatusBadRequest)
	unsupported := seedConsoleDependabot(t, db, "unbound", 3, "GHSA-example")
	unsupportedQuery := comparisonQuery(readPreviewResponse(t, srv, unsupported, at))
	nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+unsupported+"/priority-preview?"+unsupportedQuery.Encode(), http.StatusConflict)
	findingsAPIRequest(t, srv, http.MethodGet, "/api/v1"+route+q.Encode(), http.StatusBadRequest)
	importAPIEnrichment(t, db, "epss", "#model_version:synthetic,score_date:2026-11-08\ncve,epss,percentile\nCVE-2026-0001,0.9,1\n", at.Add(-24*time.Hour), 382)
	nativeConsoleRequest(t, srv, http.MethodGet, route+q.Encode(), http.StatusConflict)
}
