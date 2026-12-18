package notification

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

type digestFixture struct {
	db      *store.Store
	cfg     *config.Config
	allowed []store.NotificationTarget
	start   time.Time
	path    string
}

func newDigestFixture(t *testing.T) *digestFixture {
	t.Helper()
	f := &digestFixture{cfg: config.Defaults(), path: filepath.Join(t.TempDir(), "synthetic.db"),
		start: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	f.cfg.Targets = []config.Target{{Owner: "example"}}
	f.open(t)
	t.Cleanup(func() {
		if err := f.db.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, source := range []string{"dependabot", "github_code_scanning", "trivy"} {
		target := store.ConnectorTarget{Kind: "repository", Subject: "10000000-0000-4000-8000-000000000001", Scope: "example/private-repo"}
		if source == "trivy" {
			target.Kind, target.Scope = "filesystem", "private-build"
		}
		targets := []store.ConnectorTarget{target}
		if source == "dependabot" {
			other := target
			other.Subject = "30000000-0000-4000-8000-000000000003"
			targets = append(targets, other)
		}
		if err := f.db.SaveConnectorInventory(t.Context(), store.ConnectorInventory{Source: source, Revision: 1,
			ValidFrom: f.start, ValidUntil: f.start.Add(24 * time.Hour), State: "complete", Targets: targets}); err != nil {
			t.Fatal(err)
		}
		f.allowed = append(f.allowed, store.NotificationTarget{Source: source, Revision: 1, Target: target})
	}
	return f
}

func (f *digestFixture) open(t *testing.T) {
	t.Helper()
	if f.db != nil {
		if err := f.db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	f.db, err = store.NewWithPath(f.path)
	if err != nil {
		t.Fatal(err)
	}
}

func (f *digestFixture) batch(t *testing.T, provider, destination string) *FindingBatcher {
	t.Helper()
	guard := policy.NewGuard(func() (config.Snapshot, error) { return config.Snapshot{Config: *f.cfg}, nil })
	b, err := NewFindingBatcher(f.db, provider, destination, guard, func() ([]store.NotificationTarget, error) { return f.allowed, nil })
	if err != nil {
		t.Fatal(err)
	}
	b.now = func() time.Time { return f.start }
	return b
}

func (f *digestFixture) bind(t *testing.T, target store.NotificationTarget, id string, count *int) {
	t.Helper()
	if err := f.db.RecordConnectorEvidence(t.Context(), store.ConnectorEvidence{Source: target.Source, Target: target.Target,
		Revision: target.Revision, RunID: id, ResultCount: count}); err != nil {
		t.Fatal(err)
	}
}

func (f *digestFixture) run(t *testing.T, target store.NotificationTarget, at time.Time, result, coverage, state string, severity model.Severity) {
	t.Helper()
	ctx := t.Context()
	r, err := f.db.StartIngestRun(ctx, target.Source, target.Target.Scope, at)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	if state != "" {
		count++
		a := model.Alert{Owner: "example", Repo: "private-repo", Number: 42, Severity: severity, State: state,
			Summary: "SECRET @everyone", Description: "raw description", HTMLURL: "https://example.invalid/SECRET"}
		if err := f.db.ObserveDependabot(ctx, a, r.ID, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.FinishIngestRun(ctx, r.ID, result, coverage, "private_error", at); err != nil {
		t.Fatal(err)
	}
	var verified *int
	if result == "success" && coverage == "full" {
		verified = &count
	}
	f.bind(t, target, r.ID, verified)
}

func (f *digestFixture) codeScan(t *testing.T) {
	t.Helper()
	target := f.allowed[1]
	const input = `[{"number":42,"state":"open","rule":{"id":"SECRET","security_severity_level":"high"},"tool":{"name":"PRIVATE"},"most_recent_instance":{"location":{"path":"raw/file.go","start_line":1}}}]`
	run := model.IngestRun{ID: "00000000-0000-4000-8000-000000000042", Connector: target.Source, Scope: target.Target.Scope, StartedAt: f.start, FinishedAt: &f.start,
		Result: "success", Coverage: "partial", Cursor: "sha256:" + strings.Repeat("f", 64)}
	items, err := adapter.ParseCodeScanningJSON(strings.NewReader(input), adapter.CodeScanningOptions{Repository: run.Scope, RunID: run.ID, ObservedAt: f.start})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := f.db.ImportSecurityFindings(t.Context(), run, items); err != nil {
			t.Fatal(err)
		}
	}
	f.bind(t, target, run.ID, nil)
}

func TestFindingBatchAcrossSourcesRestartsAndIsolatesDestinations(t *testing.T) {
	f := newDigestFixture(t)
	ctx, at := t.Context(), f.start
	f.run(t, f.allowed[0], at, "success", "full", "open", model.SeverityCritical)
	f.codeScan(t)
	legacy := store.NotificationGroupKey("slack", "SECRET", "example", "private-repo")
	if err := f.db.SaveNotificationGroup(legacy, "old-message"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.ScheduleNotification("old", legacy, "example", "private-repo", "old-state", at); err != nil {
		t.Fatal(err)
	}
	for _, provider := range []string{"slack", "discord"} {
		if err := f.batch(t, provider, "SECRET").Queue(ctx, at); err != nil {
			t.Fatal(err)
		}
	}
	f.run(t, f.allowed[2], at.Add(30*time.Minute), "failed", "unknown", "", "")
	slack := f.batch(t, "slack", "SECRET")
	if err := slack.Queue(ctx, at.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.open(t)
	slack = f.batch(t, "slack", "SECRET")
	var calls int
	send := func(_ context.Context, id, text string) Delivery {
		calls++
		if id == "" {
			t.Fatal("empty delivery ID")
		}
		for _, want := range []string{"dependabot", "github_code_scanning", "trivy", "取得失敗 1", "部分取得 1", "重大 1", "高 1"} {
			if !strings.Contains(text, want) {
				t.Errorf("missing %q in %s", want, text)
			}
		}
		for _, bad := range []string{"SECRET", "PRIVATE", "private", "@", "example", "raw", "https", f.allowed[0].Target.Subject, "解消"} {
			if strings.Contains(text, bad) {
				t.Errorf("unexpected %q in %s", bad, text)
			}
		}
		return Delivery{Delivered: true}
	}
	for _, b := range []*FindingBatcher{slack, f.batch(t, "discord", "SECRET")} {
		before := calls
		for _, offset := range []time.Duration{time.Hour - time.Nanosecond, time.Hour, 2 * time.Hour} {
			if err := b.Flush(ctx, at.Add(offset), send); err != nil {
				t.Fatal(err)
			}
			if offset < time.Hour && calls != before {
				t.Fatal("early delivery")
			}
			if err := b.Queue(ctx, at.Add(offset)); err != nil {
				t.Fatal(err)
			}
		}
		if calls != before+1 {
			t.Fatalf("deliveries=%d, want 1", calls-before)
		}
	}
	if err := f.batch(t, "slack", "another").Flush(ctx, at.Add(3*time.Hour), send); err != nil || calls != 2 {
		t.Fatalf("destination leak: %d %v", calls, err)
	}
	if id, err := f.db.NotificationGroup(legacy); err != nil || id != "old-message" {
		t.Fatalf("legacy ID %q, %v", id, err)
	}
	if rows, err := f.db.DueNotifications("old", at); err != nil || len(rows) != 1 || rows[0].Fingerprint != "old-state" {
		t.Fatalf("legacy batch %+v, %v", rows, err)
	}
}

func TestFindingBatchNeverInfersResolution(t *testing.T) {
	f := newDigestFixture(t)
	f.allowed = f.allowed[:1]
	f.cfg.NotificationInterval = 0
	b := f.batch(t, "slack", "synthetic")
	var texts []string
	for i, step := range []struct{ result, coverage, state, want string }{
		{"success", "full", "open", "重大 1"},
		{"partial", "partial", "fixed", "部分取得 1"},
		{"success", "unknown", "fixed", "取得不明 1"},
		{"failed", "unknown", "", "取得失敗 1"},
		{"success", "full", "", "取得確認 1"},
		{"success", "full", "fixed", "検出元で解消 1"},
		{"failed", "unknown", "", "取得失敗 1"},
		{"success", "full", "fixed", "取得確認 1"},
		{"success", "full", "open", "再発 1"},
	} {
		now := f.start.Add(time.Duration(i) * time.Minute)
		f.run(t, f.allowed[0], now, step.result, step.coverage, step.state, model.SeverityCritical)
		if err := b.Queue(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if err := b.Flush(t.Context(), now, func(_ context.Context, _, text string) Delivery {
			texts = append(texts, text)
			return Delivery{Delivered: true}
		}); err != nil {
			t.Fatal(err)
		}
		if len(texts) != i+1 || !strings.Contains(texts[i], step.want) || i != 5 && strings.Contains(texts[i], "解消") {
			t.Fatalf("step %d want %q got %v", i, step.want, texts)
		}
	}
}

func TestFindingBatchDoesNotExposeLookupErrors(t *testing.T) {
	f := newDigestFixture(t)
	b := f.batch(t, "slack", "synthetic")
	if err := b.Queue(t.Context(), f.start); err != nil {
		t.Fatal(err)
	}
	send := func(context.Context, string, string) Delivery {
		t.Fatal("sent without authorization")
		return Delivery{}
	}
	b.grants = func() ([]store.NotificationTarget, error) { return nil, errors.New("SECRET grant") }
	if err := b.Flush(t.Context(), f.start.Add(time.Hour), send); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("grant error: %v", err)
	}
	b.guard = policy.NewGuard(func() (config.Snapshot, error) { return config.Snapshot{}, errors.New("SECRET settings") })
	if err := b.Flush(t.Context(), f.start.Add(time.Hour), send); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("settings error: %v", err)
	}
}

func TestFindingBatchRechecksAccessAndRetriesOnlyConfirmedRejection(t *testing.T) {
	f := newDigestFixture(t)
	f.allowed = f.allowed[:1]
	ctx, at := t.Context(), f.start
	f.cfg.NotificationInterval = 0
	f.run(t, f.allowed[0], at, "success", "full", "open", model.SeverityHigh)
	b := f.batch(t, "discord", "test")
	if err := b.Queue(ctx, at); err != nil {
		t.Fatal(err)
	}
	calls := 0
	send := func(context.Context, string, string) Delivery {
		calls++
		return Delivery{Rejected: true, RetryAfter: time.Minute}
	}
	checkNoSend := func(now time.Time) {
		t.Helper()
		before := calls
		if err := b.Flush(ctx, now, send); err != nil || before != calls {
			t.Fatalf("unexpected delivery: %d, %v", calls, err)
		}
	}
	f.cfg.Targets[0].Excludes = []string{"private-repo"}
	checkNoSend(at)
	f.cfg.Targets[0].Excludes = nil
	f.cfg.NotifyMinSeverity = "critical"
	checkNoSend(at)
	f.cfg.NotifyMinSeverity = "high"
	allowed := f.allowed
	f.allowed = nil
	checkNoSend(at)
	f.allowed = allowed
	if err := b.Flush(ctx, at, send); !errors.Is(err, ErrDeliveryRejected) || calls != 1 {
		t.Fatalf("429: %d %v", calls, err)
	}
	f.open(t)
	b = f.batch(t, "discord", "test")
	checkNoSend(at.Add(time.Minute - time.Nanosecond))
	var attempt string
	err := b.Flush(ctx, at.Add(time.Minute), func(_ context.Context, id, _ string) Delivery { attempt = id; return Delivery{} })
	if !errors.Is(err, ErrDeliveryUnknown) || attempt == "" {
		t.Fatalf("lost response: %q %v", attempt, err)
	}
	f.open(t)
	b = f.batch(t, "discord", "test")
	if err := b.Flush(ctx, at.Add(time.Hour), send); !errors.Is(err, ErrDeliveryUnknown) || calls != 1 {
		t.Fatalf("unknown was retried: %d %v", calls, err)
	}
	if err := b.Reconcile(ctx, "wrong", true, at.Add(time.Hour)); err == nil {
		t.Fatal("accepted unrelated receipt")
	}
	if err := b.Reconcile(ctx, attempt, true, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	checkNoSend(at.Add(2 * time.Hour))
}

func TestFindingBatchUpdateDuringSendAndLostCommit(t *testing.T) {
	f := newDigestFixture(t)
	f.allowed = f.allowed[:1]
	ctx, at := t.Context(), f.start
	b := f.batch(t, "slack", "test")
	f.run(t, f.allowed[0], at, "success", "full", "open", model.SeverityHigh)
	if err := b.Queue(ctx, at); err != nil {
		t.Fatal(err)
	}
	calls := 0
	var attempt string
	send := func(_ context.Context, id, text string) Delivery {
		calls++
		switch calls {
		case 1:
			if !strings.Contains(text, "高 1") {
				t.Fatal(text)
			}
			f.run(t, f.allowed[0], at.Add(time.Hour), "success", "full", "open", model.SeverityCritical)
			if err := b.Queue(ctx, at.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		case 2:
			if !strings.Contains(text, "更新 1") || !strings.Contains(text, "重大 1") {
				t.Fatal(text)
			}
			attempt = id
			if err := f.db.Close(); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("duplicate send")
		}
		return Delivery{Delivered: true}
	}
	for _, offset := range []time.Duration{time.Hour, 2*time.Hour - time.Nanosecond} {
		if err := b.Flush(ctx, at.Add(offset), send); err != nil || calls != 1 {
			t.Fatalf("before second deadline: calls=%d err=%v", calls, err)
		}
	}
	if err := b.Flush(ctx, at.Add(2*time.Hour), send); !errors.Is(err, ErrDeliveryUnknown) || calls != 2 {
		t.Fatalf("commit failure: calls=%d err=%v", calls, err)
	}
	f.open(t)
	b = f.batch(t, "slack", "test")
	if id, err := b.PendingAttempt(ctx); err != nil || id != attempt {
		t.Fatalf("receipt lost after restart: %q %v", id, err)
	}
	if err := b.Flush(ctx, at.Add(3*time.Hour), send); !errors.Is(err, ErrDeliveryUnknown) {
		t.Fatalf("commit failure retried: %v", err)
	}
	if err := f.batch(t, "discord", "test").Reconcile(ctx, attempt, true, at); err == nil {
		t.Fatal("cross-destination settlement")
	}
	if err := b.Reconcile(ctx, attempt, true, at.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := b.Reconcile(ctx, attempt, false, at.Add(3*time.Hour)); err == nil {
		t.Fatal("replaced a delivered receipt")
	}
	if err := b.Flush(ctx, at.Add(4*time.Hour), send); err != nil {
		t.Fatal(err)
	}
}

func TestFindingBatchTriageClosureIsPrivateAndIndependent(t *testing.T) {
	f := newDigestFixture(t)
	f.cfg.NotificationInterval = 0
	f.allowed = f.allowed[:1]
	ctx, at := t.Context(), f.start
	f.run(t, f.allowed[0], at, "success", "full", "open", model.SeverityCritical)
	b := f.batch(t, "slack", "SECRET-destination")
	findings, err := f.db.QueryFindings(ctx)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings: %d %v", len(findings), err)
	}
	finding := findings[0]
	p, err := webauth.NewPolicy("test", []webauth.Grant{{Subject: "SECRET-person", Scope: "asset:" + finding.AssetID, Role: webauth.Analyst}})
	if err != nil {
		t.Fatal(err)
	}
	access := store.FindingTriageAccess{
		Principal: webauth.SessionSnapshot{Provider: webauth.Provider, Issuer: "test", Subject: "SECRET-person", AuthenticatedAt: at, ExpiresAt: at.Add(time.Hour)},
		Recheck:   func(string) (*webauth.Policy, time.Time, error) { return p, at, nil },
	}
	var texts []string
	flush := func() {
		t.Helper()
		if err := b.Queue(ctx, at); err != nil {
			t.Fatal(err)
		}
		if err := b.Flush(ctx, at, func(_ context.Context, _, text string) Delivery {
			texts = append(texts, text)
			return Delivery{Delivered: true}
		}); err != nil {
			t.Fatal(err)
		}
	}
	flush()
	cmd := findingtriage.Command{ID: "triage", FindingID: finding.ID, Owner: "SECRET-owner", Reason: "SECRET-reason", To: model.TriageStatusTriaged}
	access.DecisionID = strings.Repeat("a", 64)
	if _, err := f.db.WriteFindingTriage(ctx, cmd, access); err != nil {
		t.Fatal(err)
	}
	cmd.ID, cmd.To, cmd.ExpectedRevision, cmd.EvidenceRef = "close", model.TriageStatusClosed, 1, "SECRET-evidence"
	access.DecisionID = strings.Repeat("b", 64)
	for range 2 {
		if _, err := f.db.WriteFindingTriage(ctx, cmd, access); err != nil {
			t.Fatal(err)
		}
		flush()
	}
	if len(texts) != 2 || !strings.Contains(texts[1], "判断終了 1") || !strings.Contains(texts[1], "重大 1") || strings.Contains(texts[1], "解消") {
		t.Fatalf("local closure confused with resolution: %v", texts)
	}
	d, err := f.db.FindingDelivery(ctx, b.scope)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, sensitive := range []string{"SECRET", "raw", "private", finding.ID, finding.AssetID, f.allowed[0].Target.Subject} {
		if strings.Contains(b.scope+string(data)+strings.Join(texts, ""), sensitive) {
			t.Fatalf("unexpected private data: %q", sensitive)
		}
	}
}

func TestFindingBatchIgnoresUnboundOrRetiredReceipts(t *testing.T) {
	f := newDigestFixture(t)
	ctx, at := t.Context(), f.start
	f.allowed = f.allowed[:1]
	target := f.allowed[0]
	f.run(t, target, at, "success", "full", "open", model.SeverityHigh)
	r, err := f.db.StartIngestRun(ctx, target.Source, target.Target.Scope, at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.FinishIngestRun(ctx, r.ID, "failed", "unknown", "secret", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	b := f.batch(t, "discord", "dev")
	if err := b.Queue(ctx, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	send := func(_ context.Context, _, text string) Delivery {
		calls++
		if strings.Contains(text, "失敗") || !strings.Contains(text, "高 1") {
			t.Fatal(text)
		}
		return Delivery{Delivered: true}
	}
	f.allowed[0].Target.Subject = "20000000-0000-4000-8000-000000000002"
	if err := b.Flush(ctx, at.Add(2*time.Hour), send); err != nil || calls != 0 {
		t.Fatalf("wrong subject: %d %v", calls, err)
	}
	f.allowed[0] = target
	f.allowed[0].Revision = 2
	if err := b.Flush(ctx, at.Add(2*time.Hour), send); err != nil || calls != 0 {
		t.Fatalf("wrong version: %d %v", calls, err)
	}
	f.allowed[0] = target
	if err := b.Flush(ctx, at.Add(2*time.Hour), send); err != nil || calls != 1 {
		t.Fatalf("bound receipt: %d %v", calls, err)
	}
	f.run(t, target, at.Add(3*time.Hour), "failed", "unknown", "", "")
	if err := b.Queue(ctx, at.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := b.Flush(ctx, at.Add(24*time.Hour), send); err != nil || calls != 1 {
		t.Fatalf("expired target: %d %v", calls, err)
	}
}
