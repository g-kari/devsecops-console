package adapter

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

const wafScope = `"account":"account-1","zone":"zone-1","rule":"rule-1","action":"block"`
const wafTarget = `{` + wafScope + `,"threshold":10}`

func wafInput(rows ...string) string {
	return `{"schema":"cloudflare-waf-synthetic-v1","start":"2026-12-16T10:00:00Z","end":"2026-12-16T11:00:00Z","as_of":"2026-12-16T11:30:00Z","retention_hours":48,"targets":[` + wafTarget + `],"aggregates":[` + strings.Join(rows, ",") + `]}`
}

func wafRow(day, minute, count int) string {
	return fmt.Sprintf(`{%s,"start":"2026-12-%02dT10:%02d:00Z","updated_at":"2026-12-%02dT11:00:00Z","state":"full","count":%d}`, wafScope, day, minute, day, count)
}

func wafPreview(t *testing.T, input string) WAFReport {
	t.Helper()
	report, err := PreviewCloudflareWAF(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestCloudflareWAFMissingQuarterHoldsTotalAndComparison(t *testing.T) {
	rows := []string{wafRow(16, 0, 0), wafRow(16, 30, 10), wafRow(16, 45, 9)}
	for m := 0; m < 60; m += 15 {
		rows = append(rows, wafRow(15, m, 10))
	}
	r := wafPreview(t, wafInput(rows...)).Rules[0]
	p := r.Current
	if p.Complete != 3 || len(p.Windows) != 4 || p.Total != nil || r.ChangePercent != nil || r.Previous.Total == nil || *r.Previous.Total != 40 {
		t.Fatalf("45/60 coverage: %+v", r)
	}
	missing := p.Windows[1]
	if missing.State != "missing" || missing.Start.Format(time.RFC3339) != "2026-12-16T10:15:00Z" || missing.End.Minute() != 30 || missing.Count != nil {
		t.Fatalf("missing window: %+v", missing)
	}
	if p.Windows[0].State != "full" || *p.Windows[0].Count != 0 || p.Windows[0].Finding != nil || missing.Finding != nil || p.Windows[3].Finding != nil {
		t.Fatal("zero, gap or below-threshold window became a finding")
	}
	for _, w := range r.Previous.Windows {
		if w.Finding != nil {
			t.Fatal("comparison generated a finding")
		}
	}
	f := p.Windows[2].Finding
	if f == nil || f.Asset.Provider != "cloudflare" || f.Asset.NativeID != "zone-1" || f.Asset.ID != f.Finding.AssetID ||
		f.Finding.RuleID != "rule-1" || f.Finding.Severity != "unknown" || f.Finding.VulnerabilityID != "" ||
		f.Observation.Source != "cloudflare_waf" || f.Observation.RawRef != "" || f.Observation.FindingID != f.Finding.ID ||
		f.Finding.ID == "" || f.Observation.Fingerprint == "" || !strings.Contains(f.Finding.Title, "合成") {
		t.Fatalf("threshold finding: %+v", f)
	}
	rows = append(rows, wafRow(16, 15, 1))
	r = wafPreview(t, wafInput(rows...)).Rules[0]
	if r.Current.Complete != 4 || *r.Current.Total != 20 || r.ChangePercent == nil || *r.ChangePercent != -50 {
		t.Fatalf("filled hour: %+v", r)
	}
}

func TestCloudflareWAFPartialFailureAndZeroAreDistinct(t *testing.T) {
	partial := strings.Replace(wafRow(16, 0, 99), "full", "partial", 1)
	failed := strings.Replace(wafRow(16, 15, 0), `"full","count":0`, `"failed"`, 1)
	input := wafInput(partial, failed, wafRow(16, 30, 0))
	p := wafPreview(t, strings.Replace(input, "11:30:00Z", "11:14:59Z", 1)).Rules[0].Current
	if p.Total != nil || p.Complete != 1 {
		t.Fatalf("incomplete hour: %+v", p)
	}
	for i, state := range []string{"partial", "failed", "full", "waiting"} {
		w := p.Windows[i]
		if w.State != state || w.Finding != nil || (w.Count != nil) != (state == "full") {
			t.Errorf("want %s: %+v", state, w)
		}
	}
	zero := []string{wafRow(16, 0, 0), wafRow(16, 15, 0), wafRow(16, 30, 0), wafRow(16, 45, 0)}
	r := wafPreview(t, wafInput(zero...)).Rules[0]
	if r.Current.Total == nil || *r.Current.Total != 0 || r.Previous.Total != nil || r.ChangePercent != nil {
		t.Fatalf("complete zero and absent yesterday: %+v", r)
	}
	for m := 0; m < 60; m += 15 {
		zero = append(zero, wafRow(15, m, 0))
	}
	r = wafPreview(t, wafInput(zero...)).Rules[0]
	if r.Previous.Total == nil || *r.Previous.Total != 0 || r.ChangePercent != nil {
		t.Fatal("zero denominator must not produce a percentage")
	}
}

func TestCloudflareWAFReplaysCorrectionsAndRetention(t *testing.T) {
	row := wafRow(16, 0, 10)
	correction := strings.Replace(wafRow(16, 0, 12), "11:00:00Z", "11:10:00Z", 1)
	quarter := func(rows ...string) WAFWindow { return wafPreview(t, wafInput(rows...)).Rules[0].Current.Windows[0] }
	first := quarter(row)
	latest := quarter(row, correction, row, correction)
	if !reflect.DeepEqual(latest, quarter(correction)) || !latest.Late || *latest.Count != 12 || latest.Finding.Finding.ID != first.Finding.Finding.ID || latest.Finding.Observation.Fingerprint == first.Finding.Observation.Fingerprint {
		t.Fatalf("revision: %+v", latest)
	}
	conflicting := wafRow(16, 0, 13)
	for _, w := range []WAFWindow{quarter(row, conflicting, row), quarter(conflicting, row)} {
		if w.State != "conflict" || w.Finding != nil || w.Count != nil {
			t.Errorf("conflict: %+v", w)
		}
	}
	if !reflect.DeepEqual(latest, quarter(conflicting, row, correction)) || !reflect.DeepEqual(latest, quarter(correction, conflicting, row)) {
		t.Fatal("superseded conflict affected authoritative revision")
	}
	if quarter(row, strings.Replace(correction, "full", "partial", 1)).Finding != nil || quarter(row, strings.Replace(correction, `"count":12`, `"count":5`, 1)).Finding != nil {
		t.Fatal("newer correction left a stale finding")
	}
	input := strings.Replace(wafInput(row, wafRow(16, 15, 10)), "11:30:00Z", "11:15:00Z", 1)
	p := wafPreview(t, strings.Replace(input, `"retention_hours":48`, `"retention_hours":1`, 1)).Rules[0].Current
	if w := p.Windows[0]; w.State != "expired" || w.Count != nil || w.Finding != nil || p.Windows[1].Finding == nil || p.Windows[3].State != "missing" || p.Total != nil {
		t.Fatalf("retention boundary and grace deadline: %+v", p)
	}
}

func TestCloudflareWAFSeparatesTargetsAndWindows(t *testing.T) {
	for _, pair := range [][2]string{{"account-1", "account-2"}, {"zone-1", "zone-2"}, {"rule-1", "rule-2"}, {"block", "log"}} {
		change := func(s string) string { return strings.Replace(s, pair[0], pair[1], 1) }
		row := wafRow(16, 0, 10)
		input := strings.Replace(wafInput(row, change(row), wafRow(16, 15, 10)), wafTarget, wafTarget+","+change(wafTarget), 1)
		r := wafPreview(t, input).Rules
		a, b := r[0].Current.Windows, r[1].Current.Windows
		if b[1].State != "missing" || a[0].Finding.Finding.ID == b[0].Finding.Finding.ID || a[0].Finding.Finding.ID == a[1].Finding.Finding.ID {
			t.Fatalf("%v mixed scopes or windows", pair)
		}
	}
}

func TestCloudflareWAFRejectsUntrustedOrAmbiguousInput(t *testing.T) {
	good := wafInput(wafRow(16, 0, 10))
	for _, pair := range [][2]string{
		{"synthetic", "live"}, {`"threshold":10`, `"threshold":0`}, {wafTarget, wafTarget + "," + wafTarget},
		{wafTarget, strings.Replace(wafTarget, "zone-1", "zone-2", 1)},
		{`"retention_hours":48`, `"retention_hours":0`}, {"10:00:00Z", "10:01:00Z"}, {"11:30:00Z", "10:45:00Z"},
		{"10:00:00Z", "10:00:00.0000000001Z"}, {"11:30:00Z", "12:30:00+01:00"},
		{"10:00:00Z", "11:00:00Z"}, {"16T10:00:00Z", "15T09:45:00Z"},
		{wafRow(16, 0, 10), strings.Replace(wafRow(16, 0, 10), "10:00:00Z", "11:00:00Z", 1)},
		{`"aggregates":[` + wafRow(16, 0, 10) + `]`, `"aggregates":null`},
		{`"threshold":10`, `"threshold":-1`}, {"full", "failed"},
		{`"updated_at":"2026-12-16T11:00:00Z"`, `"updated_at":"2026-12-16T10:14:59Z"`},
		{`"updated_at":"2026-12-16T11:00:00Z"`, `"updated_at":"2026-12-16T11:30:01Z"`},
		{wafRow(16, 0, 10), wafRow(16, 1, 10)}, {wafRow(16, 0, 10), wafRow(14, 0, 10)},
		{`,"count":10`, ""}, {`"count":10`, `"count":null`}, {`"count":10`, `"count":-1`},
		{`"count":10`, `"count":10,"count":0`}, {`"count":10`, `"count":10,"Count":0`},
		{`"count":10`, `"count":10,"cookie":"PRIVATE"`}, {"account-1", "PRIVATE"}, {"rule-1", "PRIVATE"}, {"block", "PRIVATE"}, {"full", "PRIVATE"},
		{"11:30:00Z", "PRIVATE"}, {`"count":10`, `"count":9223372036854775807`},
	} {
		report, err := PreviewCloudflareWAF(strings.NewReader(strings.Replace(good, pair[0], pair[1], 1)))
		if err == nil || strings.Contains(err.Error(), "PRIVATE") || !reflect.DeepEqual(report, WAFReport{}) {
			t.Errorf("invalid %q returned result or unsafe error: %v", pair, err)
		}
	}
	if _, err := PreviewCloudflareWAF(strings.NewReader(good + strings.Repeat(" ", 1<<20))); err == nil {
		t.Fatal("accepted oversized input")
	}
	b, err := json.Marshal(wafPreview(t, wafInput()))
	if err != nil || !strings.Contains(string(b), `"total":null`) || !strings.Contains(string(b), `"change_percent":null`) || !strings.Contains(string(b), `"schema":"cloudflare-waf-synthetic-report-v1"`) {
		t.Fatalf("missing represented incorrectly: %s / %v", b, err)
	}
}

func TestCloudflareWAFFullDayExcludesNextDayAndSeparatesYesterday(t *testing.T) {
	input := strings.Replace(wafInput(wafRow(16, 0, 10), wafRow(15, 0, 10)), "16T11:00:00Z", "17T10:00:00Z", 1)
	input = strings.Replace(input, "16T11:30:00Z", "17T10:00:00Z", 1)
	r := wafPreview(t, input).Rules[0]
	if len(r.Current.Windows) != 96 || len(r.Previous.Windows) != 96 || !r.Previous.Windows[95].End.Equal(r.Current.Windows[0].Start) ||
		r.Current.Complete != 1 || r.Previous.Complete != 1 || r.Current.Windows[95].State != "waiting" {
		t.Fatalf("incorrect half-open day boundaries: %+v", r)
	}
}
