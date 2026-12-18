package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const (
	wafInterval = 15 * time.Minute
	wafMaxBytes = 1 << 20
	wafMaxCount = 1_000_000_000_000 // 96 intervals fit comfortably in int64.
	wafSource   = "cloudflare_waf"
)

// WAFScope identifies one synthetic Cloudflare rule and action within a zone.
type WAFScope struct {
	Account string `json:"account"`
	Zone    string `json:"zone"`
	Rule    string `json:"rule"`
	Action  string `json:"action"`
}

// WAFTarget sets the inclusive investigation threshold for one 15-minute interval.
type WAFTarget struct {
	WAFScope
	Threshold int64 `json:"threshold"`
}

// WAFReport is a point-in-time preview. No observations are persisted or sent.
type WAFReport struct {
	Schema         string    `json:"schema"`
	AsOf           time.Time `json:"as_of"`
	RetentionHours int       `json:"retention_hours"`
	Rules          []WAFRule `json:"rules"`
}

// WAFRule keeps the comparison undefined if either period has gaps or the base is zero.
type WAFRule struct {
	Target        WAFTarget `json:"target"`
	Current       WAFPeriod `json:"current"`
	Previous      WAFPeriod `json:"previous"`
	ChangePercent *float64  `json:"change_percent"`
}

// WAFPeriod includes every expected interval, even for a wholly absent target.
type WAFPeriod struct {
	Windows  []WAFWindow `json:"windows"`
	Complete int         `json:"complete"`
	Total    *int64      `json:"total"`
}

// WAFWindow reports counts only for confirmed intervals. Only a complete current
// interval at or above its target's threshold can carry an investigation finding.
type WAFWindow struct {
	Start     time.Time              `json:"start"`
	End       time.Time              `json:"end"`
	State     string                 `json:"state"`
	UpdatedAt time.Time              `json:"updated_at,omitzero"`
	Late      bool                   `json:"late"`
	Count     *int64                 `json:"count"`
	Finding   *model.SecurityFinding `json:"finding,omitempty"`
}

type wafInputDocument struct {
	Schema         string           `json:"schema"`
	Start          time.Time        `json:"start"`
	End            time.Time        `json:"end"`
	AsOf           time.Time        `json:"as_of"`
	RetentionHours int              `json:"retention_hours"`
	Targets        []WAFTarget      `json:"targets"`
	Aggregates     []jsontext.Value `json:"aggregates"`
}

type wafAggregate struct {
	WAFScope
	Start     time.Time `json:"start"`
	UpdatedAt time.Time `json:"updated_at"`
	State     string    `json:"state"`
	Count     *int64    `json:"count"`
}

var (
	wafAccount = regexp.MustCompile(`^account-[1-9][0-9]{0,5}$`)
	wafZone    = regexp.MustCompile(`^zone-[1-9][0-9]{0,5}$`)
	wafRule    = regexp.MustCompile(`^rule-[1-9][0-9]{0,5}$`)
	// time.Parse truncates excess fractional digits. Never round an off-grid
	// start into an expected interval or collapse distinct revision times.
	wafClock = regexp.MustCompile(`^"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z"$`)
	wafJSON  = json.JoinOptions(json.RejectUnknownMembers(true), json.WithUnmarshalers(json.UnmarshalFunc(func(b []byte, t *time.Time) error {
		if !wafClock.Match(b) || t.UnmarshalJSON(b) != nil {
			return errors.New("invalid WAF clock")
		}
		return nil
	})))
)

// PreviewCloudflareWAF reconciles one bounded synthetic snapshot with its explicit
// targets. Never return decoder errors, which may contain untrusted field names or values.
func PreviewCloudflareWAF(r io.Reader) (WAFReport, error) {
	if r == nil {
		return WAFReport{}, errors.New("missing WAF preview input")
	}
	data, err := io.ReadAll(io.LimitReader(r, wafMaxBytes+1))
	if err != nil || len(data) > wafMaxBytes {
		return WAFReport{}, errors.New("unreadable or oversized WAF preview input")
	}
	var d wafInputDocument
	if json.Unmarshal(data, &d, wafJSON) != nil || d.Schema != "cloudflare-waf-synthetic-v1" ||
		len(d.Targets) < 1 || len(d.Targets) > 16 || d.Aggregates == nil || len(d.Aggregates) > 4096 ||
		d.RetentionHours < 1 || d.RetentionHours > 168 {
		return WAFReport{}, errors.New("invalid WAF preview document")
	}
	if !wafBoundary(d.Start) || !wafBoundary(d.End) || !d.Start.Before(d.End) || d.End.Sub(d.Start) > 24*time.Hour ||
		d.AsOf.Before(d.End) {
		return WAFReport{}, errors.New("invalid WAF preview period")
	}
	byTarget := make(map[WAFScope]map[time.Time]wafAggregate, len(d.Targets))
	for _, t := range d.Targets {
		if !wafAccount.MatchString(t.Account) || !wafZone.MatchString(t.Zone) || !wafRule.MatchString(t.Rule) ||
			(t.Action != "block" && t.Action != "managed_challenge" && t.Action != "log") ||
			t.Threshold < 1 || t.Threshold > wafMaxCount || byTarget[t.WAFScope] != nil {
			return WAFReport{}, errors.New("invalid or duplicate WAF target")
		}
		byTarget[t.WAFScope] = make(map[time.Time]wafAggregate)
	}
	for i, raw := range d.Aggregates {
		var a wafAggregate
		if json.Unmarshal(raw, &a, wafJSON) != nil || byTarget[a.WAFScope] == nil || !d.valid(a) {
			return WAFReport{}, fmt.Errorf("invalid WAF aggregate at index %d", i)
		}
		windows := byTarget[a.WAFScope]
		old := windows[a.Start]
		switch {
		case a.UpdatedAt.After(old.UpdatedAt):
			windows[a.Start] = a
		case a.UpdatedAt.Equal(old.UpdatedAt) && !sameWAFValue(old, a):
			// Replays cannot clear a contradiction. Only a newer revision can.
			windows[a.Start] = wafAggregate{UpdatedAt: a.UpdatedAt, State: "conflict"}
		}
	}
	report := WAFReport{Schema: "cloudflare-waf-synthetic-report-v1", AsOf: d.AsOf, RetentionHours: d.RetentionHours}
	for _, t := range d.Targets {
		windows := byTarget[t.WAFScope]
		rule := WAFRule{Target: t, Current: d.period(t, windows, 0), Previous: d.period(t, windows, -24*time.Hour)}
		if a, b := rule.Current.Total, rule.Previous.Total; a != nil && b != nil && *b > 0 {
			change := float64(*a-*b) * 100 / float64(*b)
			rule.ChangePercent = &change
		}
		report.Rules = append(report.Rules, rule)
	}
	return report, nil
}

func wafBoundary(t time.Time) bool {
	return t.Year() >= 2 && t.Equal(t.Truncate(wafInterval))
}

func (d wafInputDocument) valid(a wafAggregate) bool {
	inPeriod := func(t time.Time) bool { return !t.Before(d.Start) && t.Before(d.End) }
	if !wafBoundary(a.Start) || (!inPeriod(a.Start) && !inPeriod(a.Start.Add(24*time.Hour))) ||
		a.UpdatedAt.Before(a.Start.Add(wafInterval)) || a.UpdatedAt.After(d.AsOf) {
		return false
	}
	switch a.State {
	case "full", "partial":
		return a.Count != nil && *a.Count >= 0 && *a.Count <= wafMaxCount
	case "failed":
		return a.Count == nil
	}
	return false
}

func sameWAFValue(a, b wafAggregate) bool {
	return a.State == b.State && (a.Count == nil || *a.Count == *b.Count)
}

func (d wafInputDocument) period(t WAFTarget, windows map[time.Time]wafAggregate, offset time.Duration) WAFPeriod {
	var p WAFPeriod
	var sum int64
	expiredThrough := d.AsOf.Add(-time.Duration(d.RetentionHours) * time.Hour)
	for start := d.Start.Add(offset); start.Before(d.End.Add(offset)); start = start.Add(wafInterval) {
		w := WAFWindow{Start: start, End: start.Add(wafInterval)}
		deadline := w.End.Add(wafInterval)
		a, ok := windows[start]
		switch {
		case !w.End.After(expiredThrough):
			w.State = "expired"
		case !ok && d.AsOf.Before(deadline):
			w.State = "waiting"
		case !ok:
			w.State = "missing"
		default:
			w.State, w.UpdatedAt, w.Late = a.State, a.UpdatedAt, a.UpdatedAt.After(deadline)
			if a.State == "full" {
				w.Count = a.Count
				sum += *a.Count
				p.Complete++
				if offset == 0 && *a.Count >= t.Threshold {
					w.Finding = wafFinding(t, w)
				}
			}
		}
		p.Windows = append(p.Windows, w)
	}
	if p.Complete == len(p.Windows) {
		p.Total = &sum
	}
	return p
}

func wafFinding(t WAFTarget, w WAFWindow) *model.SecurityFinding {
	asset := model.Asset{
		ID:   stableSecurityID("asset", "cloudflare", "zone", t.Account, t.Zone),
		Type: "zone", Provider: "cloudflare", Account: t.Account, NativeID: t.Zone,
	}
	start, end := w.Start.Format(time.RFC3339), w.End.Format(time.RFC3339)
	key := stableSecurityID(wafSource, t.Account, t.Zone, t.Rule, t.Action)
	nativeID := stableSecurityID(key, start, end)
	id := stableSecurityID("finding", wafSource, t.Account, nativeID)
	title := fmt.Sprintf("【合成】Cloudflare WAF %s %s %s – %s で%d件（閾値 %d件）を調査", t.Rule, t.Action, start, end, *w.Count, t.Threshold)
	finding := model.Finding{
		ID: id, AssetID: asset.ID, Category: "waf", CanonicalKey: key, RuleID: t.Rule, ToolName: "Cloudflare WAF", Title: title,
		Severity: "unknown", TriageStatus: model.TriageStatusNew, SourceStatus: model.SourceStatusActive,
		FirstSeen: w.End, LastSeen: w.End,
	}
	revision := w.UpdatedAt.Format(time.RFC3339Nano)
	digest := sha256.Sum256(fmt.Appendf(nil, "%s/%d/%d/%s", nativeID, *w.Count, t.Threshold, revision))
	fingerprint := hex.EncodeToString(digest[:])
	obs := model.Observation{ID: stableSecurityID("observation", id, fingerprint), Source: wafSource, Account: t.Account,
		SourceFindingID: nativeID, FindingID: id, IngestRunID: stableSecurityID("synthetic", nativeID, revision),
		Fingerprint: fingerprint, ObservedAt: w.UpdatedAt}
	return &model.SecurityFinding{Asset: asset, Finding: finding, Observation: obs}
}
