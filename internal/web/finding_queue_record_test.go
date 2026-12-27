package web

import (
	"net/http"
	"strings"
	"testing"
)

func TestQueueRecordSummaryIdentifiesDependabotAlert(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	alerts := map[string]string{
		seedConsoleDependabot(t, db, "service", 41, "CVE-2099-0001"): "41",
		seedConsoleDependabot(t, db, "service", 42, "CVE-2099-0001"): "42",
	}
	for _, route := range []string{"/findings", "/findings?view=cve"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
		records := strings.Split(body, `<details class="finding-origin">`)[1:]
		if len(records) != len(alerts) {
			t.Fatalf("%s: got %d records, want %d", route, len(records), len(alerts))
		}
		for id, number := range alerts {
			want := `<span class="assistive">　example/service アラート ` + number + "</span>"
			found := false
			for _, record := range records {
				summary, rest, ok := strings.Cut(record, "</summary>")
				states, _, closed := strings.Cut(rest, "</details>")
				if ok && closed && strings.Contains(states, "<dt>Finding ID</dt><dd>"+id+"</dd>") {
					found = strings.Contains(summary, want) && strings.Count(summary, "アラート ") == 1
				}
			}
			if !found {
				t.Errorf("%s: expected alert %s once on record summary for %s", route, number, id)
			}
		}
	}
}

func TestQueueRecordSummaryIdentifiesTrivyAssetType(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	seedConsoleDependabot(t, db, "demo", 1, "CVE-2099-0001")
	for _, route := range []string{"/findings", "/findings?view=cve"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
		records := strings.Split(body, `<details class="finding-origin">`)[1:]
		if len(records) != 3 {
			t.Fatalf("%s: got %d records, want 3", route, len(records))
		}
		seen := map[string]bool{}
		for _, record := range records {
			summary, rest, ok := strings.Cut(record, "</summary>")
			states, _, closed := strings.Cut(rest, "</details>")
			if !ok || !closed || !strings.Contains(summary, "指標と記録") {
				t.Fatalf("%s: missing record summary", route)
			}
			if strings.Contains(summary, "dependabot ·") {
				if strings.Contains(summary, "種別") {
					t.Errorf("%s: unexpected asset type on Dependabot summary", route)
				}
				continue
			}
			for kind, id := range ids {
				if strings.Contains(states, "<dt>Asset ID</dt><dd>"+id+"</dd>") {
					seen[kind] = true
					if strings.Contains(summary, "アラート ") || strings.Count(summary, "種別") != 1 || !strings.Contains(summary, `<span class="assistive">　種別 `+kind+"</span>") {
						t.Errorf("%s: expected type %s once in %s", route, kind, summary)
					}
				}
			}
		}
		if len(seen) != 2 || !strings.Contains(body, "dependabot ·") {
			t.Fatalf("%s: expected both Trivy types and Dependabot", route)
		}
	}
}
