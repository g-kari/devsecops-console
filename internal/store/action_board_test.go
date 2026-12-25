package store

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestActionEvidenceSourceFilterAcrossPageBoundary(t *testing.T) {
	s := newSecurityQueryTestStore(t)
	at := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	const cve = "CVE-2099-0001"
	const count = securityPageMaxLimit + 1
	assets := []string{"a", "b"}
	for _, asset := range assets {
		insertSecurityQueryAsset(t, s, asset, "example/"+asset)
	}
	// Equal last-seen timestamps order by ID. The first row only has a
	// Trivy observation, and the final row has an older Dependabot one too.
	for i := 0; i <= count; i++ {
		id := fmt.Sprintf("finding-%03d", i)
		insertSecurityQueryFinding(t, s, id, assets[i%len(assets)], "high", "active", at,
			map[string]any{"vulnerability_id": cve, "package_name": "demo_100%"})
		if i > 0 {
			observed := at
			if i == count {
				observed = at.Add(-time.Nanosecond)
			}
			insertSecurityQueryObservation(t, s, id, "dependabot", i, observed)
		}
		if i == 0 || i == count {
			insertSecurityQueryObservation(t, s, id, "trivy", count+1+i, at)
		}
	}
	before := journalSnapshot(t, s, false)
	for _, tc := range []struct {
		source       string
		first, total int
	}{
		{"", 0, count + 1},
		{"dependabot", 1, count},
	} {
		q := FindingQuery{Source: tc.source, Severity: "high", CVEID: cve, Search: "demo_100%", Limit: securityPageMaxLimit}
		for _, offset := range []int{0, securityPageMaxLimit, tc.total} {
			q.Offset = offset
			rows, total, err := s.QueryActionEvidence(t.Context(), q)
			want := min(q.Limit, tc.total-offset)
			if err != nil || total != tc.total || len(rows) != want {
				t.Fatalf("query %+v: got %d/%d, want %d/%d, err=%v", q, len(rows), total, want, tc.total, err)
			}
			for index, row := range rows {
				i := tc.first + offset + index
				source, observation := "dependabot", i
				if tc.source == "" && (i == 0 || i == count) {
					source, observation = "trivy", count+1+i
				}
				if row.Position != offset+index || row.ID != fmt.Sprintf("finding-%03d", i) ||
					row.AssetID != assets[i%len(assets)] || row.Source != source || row.ObservationID != fmt.Sprintf("observation-%04d", observation) {
					t.Fatalf("query %+v row %d: want finding %d, %s observation %d, got %s/%s/%s/%s at %d",
						q, index, i, source, observation, row.ID, row.AssetID, row.Source, row.ObservationID, row.Position)
				}
			}
		}
		q.Limit, q.Offset = securityPageMaxLimit+1, 0
		if _, _, err := s.QueryActionEvidence(t.Context(), q); err == nil {
			t.Fatalf("accepted oversized page %+v", q)
		}
	}
	if journalSnapshot(t, s, false) != before {
		t.Fatal("reading filtered or unfiltered evidence changed retained records")
	}
}

func TestActionBoardGroupsBeforePagingAndChecksLatestEvidence(t *testing.T) {
	s := newSecurityQueryTestStore(t)
	at := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE ingest_runs SET scope='example',finished_at='2026-11-05T10:01:00Z'`)
	for _, id := range []string{"a", "b"} {
		insertSecurityQueryAsset(t, s, id, "sha256:"+strings.Repeat(id, 64))
	}
	exec(`UPDATE assets SET environment='prod'`)
	for i, row := range []struct{ id, asset, version, status string }{
		{"one", "a", "1", "active"},
		{"other", "b", "1", "active"},
		{"three", "a", "1", "active"},
		{"four", "a", "2", "active"},
		{"five", "a", "1", "resolved"},
	} {
		insertSecurityQueryFinding(t, s, row.id, row.asset, "high", row.status, at, map[string]any{
			"vulnerability_id": "CVE-2099-0001", "package_name": "demo", "package_ecosystem": "npm",
			"installed_version": row.version, "fixed_version": "3", "file_path": "app/lock",
		})
		insertSecurityQueryObservation(t, s, row.id, "trivy", i, at)
	}
	exec(`UPDATE observations SET fingerprint='test-fingerprint'`)
	verify := func(q FindingQuery, now time.Time, records, cards, candidates int, want ...string) ActionBoard {
		t.Helper()
		page, err := s.QueryActionBoard(t.Context(), q, now)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, item := range page.Items {
			ids = append(ids, item.ID)
		}
		if page.Records != records || page.Cards != cards || page.Candidates != candidates || !slices.Equal(ids, want) {
			t.Fatalf("query %+v got records/cards/candidates=%d/%d/%d, ids %v, want %d/%d/%d %v", q, page.Records, page.Cards, page.Candidates, ids, records, cards, candidates, want)
		}
		return page
	}
	q := FindingQuery{CVEID: "CVE-2099-0001", Source: "trivy", Limit: 1}
	for offset, ids := range [][]string{{"five"}, {"four"}, {"one", "three"}, {"other"}, {}} {
		q.Offset = offset
		verify(q, at.Add(time.Hour), 5, 4, 3, ids...)
	}
	q.Offset, q.Limit, q.AssetID, q.SourceStatus = 0, 5, "a", "active"
	verify(q, at.Add(7*24*time.Hour), 3, 2, 2, "four", "one", "three")
	verify(q, at.Add(7*24*time.Hour+1), 3, 3, 3, "four", "one", "three")
	exec(`UPDATE ingest_runs SET coverage='partial'`)
	verify(q, at.Add(time.Hour), 3, 3, 3, "four", "one", "three")
	exec(`UPDATE ingest_runs SET coverage='full',scope='different'`)
	verify(q, at.Add(time.Hour), 3, 3, 3, "four", "one", "three")
	exec(`UPDATE ingest_runs SET scope='example'`)
	insertSecurityQueryObservation(t, s, "one", "trivy", 99, at)
	page := verify(q, at.Add(time.Hour), 3, 3, 3, "four", "one", "three")
	if !page.Items[1].Ambiguous || page.Items[1].Bound {
		t.Fatal("tied observations were treated as verified")
	}
	exec(`UPDATE observations SET observed_at='2026-11-05T10:00:00.000000001Z' WHERE id='observation-0099'`)
	page = verify(q, at.Add(time.Hour), 3, 3, 3, "four", "one", "three")
	if page.Items[1].Ambiguous || page.Items[1].Bound || page.Items[1].ObservationID != "observation-0099" {
		t.Fatal("fell back to an older matching observation")
	}
}
