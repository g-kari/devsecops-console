package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
)

func fixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/missing.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPreviewWAFDisplaysGapAndOnlyOneAggregateFinding(t *testing.T) {
	in := fixture(t)
	var out, diag bytes.Buffer
	if run(nil, strings.NewReader(in), &out, &diag) != 0 || diag.Len() != 0 {
		t.Fatalf("preview failed: %s", diag.String())
	}
	var r adapter.WAFReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	p := r.Rules[0].Current
	if p.Total != nil || p.Complete != 3 || p.Windows[1].State != "missing" || p.Windows[2].Finding == nil || strings.Count(out.String(), `"observation":`) != 1 {
		t.Fatal("expected only a 10:30 finding and no total")
	}
	out.Reset()
	if run([]string{"--html"}, strings.NewReader(in), &out, &diag) != 0 {
		t.Fatal(diag.String())
	}
	page := out.String()
	for _, want := range []string{"合成データ", "account-1", "zone-1", "rule-1", "block", "10件以上", "45 / 60分", "10:15–10:30", "欠落", "正常 0件", "遅延", "要調査", p.Windows[2].Finding.Finding.ID, "期間合計</dt><dd>保留", "前日比</dt><dd>保留", "2026-12-15", "2026-12-16", "UTC"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(page, "15件") || strings.Contains(page, "<script") || strings.Contains(page, "https:") {
		t.Fatal("partial sum, script or external source")
	}
}

func TestPreviewWAFDisplaysComparisonOnlyWhenComplete(t *testing.T) {
	input := strings.Replace(fixture(t), `"aggregates": [`, `"aggregates": [
		{"account":"account-1","zone":"zone-1","rule":"rule-1","action":"block","start":"2026-12-16T10:15:00Z","updated_at":"2026-12-16T10:30:00Z","state":"full","count":1},`, 1)
	zeros := regexp.MustCompile(`"count":[0-9]+`).ReplaceAllString(input, `"count":0`)
	for _, tc := range []struct{ input, total, change, state string }{
		{input, "16件", "+60.0%", "1件"},
		{zeros, "0件", "保留", "前日の合計が0件"},
		{strings.Replace(input, `"state":"full"`, `"state":"partial"`, 1), "保留", "保留", "部分取得"},
		{strings.Replace(input, `"retention_hours": 48`, `"retention_hours": 12`, 1), "16件", "保留", "保持期限切れ"},
	} {
		var out, diag bytes.Buffer
		if run([]string{"--html"}, strings.NewReader(tc.input), &out, &diag) != 0 {
			t.Fatal(diag.String())
		}
		for _, want := range []string{"期間合計</dt><dd>" + tc.total, "前日比</dt><dd>" + tc.change, tc.state} {
			if !strings.Contains(html.UnescapeString(out.String()), want) {
				t.Errorf("missing %q", want)
			}
		}
	}
}

func TestPreviewWAFDelayBoundaryMatchesJSONAndHTML(t *testing.T) {
	const snapshot = `{
		"schema":"cloudflare-waf-synthetic-v1","retention_hours":48,
		"start":"2026-12-16T10:00:00Z","end":"2026-12-16T10:15:00Z","as_of":"2026-12-16T%[1]sZ",
		"targets":[{"account":"account-1","zone":"zone-1","rule":"rule-1","action":"block","threshold":10}],
		"aggregates":[{"account":"account-1","zone":"zone-1","rule":"rule-1","action":"block",
			"start":"2026-12-16T10:00:00Z","updated_at":"2026-12-16T%[2]sZ","state":"full","count":1}]
	}`
	for _, tc := range []struct {
		name, asOf, updated string
		late                bool
	}{
		{"deadline", "10:30:00", "10:30:00", false},
		{"one nanosecond later", "10:30:00.000000001", "10:30:00.000000001", true},
		{"later preview of on-time update", "10:30:00.000000001", "10:30:00", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf(snapshot, tc.asOf, tc.updated)
			var out, diag bytes.Buffer
			if run(nil, strings.NewReader(input), &out, &diag) != 0 {
				t.Fatal(diag.String())
			}
			var r adapter.WAFReport
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			w := r.Rules[0].Current.Windows[0]
			if r.AsOf.Format(time.RFC3339Nano) != "2026-12-16T"+tc.asOf+"Z" ||
				w.UpdatedAt.Format(time.RFC3339Nano) != "2026-12-16T"+tc.updated+"Z" || w.Late != tc.late {
				t.Fatalf("unexpected JSON timing: %s", out.String())
			}
			out.Reset()
			if run([]string{"--html"}, strings.NewReader(input), &out, &diag) != 0 {
				t.Fatal(diag.String())
			}
			page := out.String()
			if !strings.Contains(page, "基準日時 2026-12-16 "+tc.asOf+" UTC") {
				t.Errorf("HTML lost JSON reference time %s", tc.asOf)
			}
			_, rows, found := strings.Cut(page, "<tbody>")
			row, _, closed := strings.Cut(rows, "</tr>")
			if !found || !closed || !strings.Contains(row, "10:00–10:15") || strings.Contains(row, "遅延") != w.Late {
				t.Errorf("HTML interval disagrees with JSON late=%t: %s", w.Late, row)
			}
		})
	}
}

func TestPreviewWAFRejectsRawInputWithoutEcho(t *testing.T) {
	for _, args := range [][]string{nil, {"--html"}, {"PRIVATE"}} {
		var out, diag bytes.Buffer
		in := strings.Replace(fixture(t), `"count":2`, `"count":2,"request_body":"PRIVATE"`, 1)
		if run(args, strings.NewReader(in), &out, &diag) == 0 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "PRIVATE") {
			t.Fatal("invalid input produced output or leaked content")
		}
	}
}
