package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSavedDependabotSettingsReopenAndReadWithoutReceiptAttribution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.sqlite")
	db, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()
	ctx := context.Background()
	at := time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC)
	d := DependabotSettings{Revision: 3, State: "complete", Targets: []ConnectorTarget{
		{Kind: "repository", Scope: "org/first", Subject: "unknown"}, {Kind: "repository", Scope: "org/second", Subject: "unknown"},
	}}
	if err := db.SaveDependabotSettings(ctx, d, at); err != nil {
		t.Fatal(err)
	}
	id := insertConnectorStatusRun(t, db, 77, "dependabot", "org/first", "success", "full", at, &at)
	bind := ConnectorEvidence{Source: "dependabot", Revision: int64(d.Revision), RunID: id, Target: d.Targets[0], ResultCount: new(0)}
	if err := db.RecordConnectorEvidence(ctx, bind); err == nil {
		t.Fatal("mapped a receipt to unverified settings")
	}
	bind.Target.Subject = inventoryActor
	if err := db.RecordConnectorEvidence(ctx, bind); err == nil {
		t.Fatal("invented a subject binding")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	before := previewDatabaseState(t, db)
	q := ConnectorStatusQuery{Source: "dependabot", AsOf: at, Scope: "org/first", Limit: 1}
	p, err := db.QueryConnectorCoverage(ctx, q)
	if err != nil || len(p.Items) != 1 || p.Items[0].Status != "unknown" || p.Items[0].LatestAttempt != nil || *p.Groups[0].TargetDenominator != 2 || p.Groups[0].CoverageRate != nil || !p.MatchesSavedSettings(d) {
		t.Fatalf("saved history: %+v %v", p, err)
	}
	d.Targets[1].Scope = "org/changed"
	if p.MatchesSavedSettings(d) {
		t.Fatal("unchecked scope outside the page")
	}
	if !reflect.DeepEqual(before, previewDatabaseState(t, db)) {
		t.Fatal("reading settings changed the database")
	}
	if _, err := db.db.Exec("DELETE FROM dependabot_settings_targets WHERE scope='org/second'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.QueryConnectorCoverage(ctx, q); !errors.Is(err, ErrInvalidConnectorSnapshot) {
		t.Fatalf("incomplete snapshot returned: %v", err)
	}
}

func TestSaveDependabotSettingsRollsBackInvalidAndOutOfOrderEvents(t *testing.T) {
	db := newConnectorStatusStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	if err := db.SaveDependabotSettings(ctx, DependabotSettings{Revision: 1, State: "known_empty"}, at); err != nil {
		t.Fatal(err)
	}
	before := previewDatabaseState(t, db)
	good := ConnectorTarget{Kind: "repository", Scope: "org/api", Subject: "unknown"}
	for _, tc := range []struct {
		rev     uint64
		when    time.Time
		targets []ConnectorTarget
	}{
		{1, at.Add(time.Hour), []ConnectorTarget{good}},
		{2, at.Add(-time.Nanosecond), []ConnectorTarget{good}},
		{2, at, []ConnectorTarget{good}},
		{2, at.Add(time.Hour), []ConnectorTarget{good, good}},
		{2, at.Add(time.Hour), []ConnectorTarget{{Kind: "repository", Scope: "https://private.invalid/raw", Subject: "unknown"}}},
		{2, at.Add(time.Hour), []ConnectorTarget{{Kind: "repository", Scope: "org/api", Subject: inventoryActor}}},
		{2, at.Add(time.Hour), []ConnectorTarget{{Kind: "owner", Scope: "org", Subject: "unknown"}}},
	} {
		d := DependabotSettings{Revision: tc.rev, State: "complete", Targets: tc.targets}
		if err := db.SaveDependabotSettings(ctx, d, tc.when); err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("invalid settings accepted or leaked: %v", err)
		}
		if !reflect.DeepEqual(before, previewDatabaseState(t, db)) {
			t.Fatal("a rejected version left rows")
		}
	}
}
