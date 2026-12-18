package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAuditedFindingContextCommitsEventAndChangeTogether(t *testing.T) {
	s := newFindingContextTestStore(t)
	ctx := t.Context()
	at := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	audit := FindingContextAudit{
		DecisionID: strings.Repeat("a", 64), ActorDigest: strings.Repeat("b", 64),
		Recheck: func(assetID string) (time.Time, error) {
			if assetID != "a" {
				t.Fatalf("unexpected stored Asset %q", assetID)
			}
			return at, nil
		},
	}
	c := FindingContext{FindingID: "first", AssetID: "b", Environment: "private-name", DeployedVersion: "private-version"}
	if err := s.WriteAuditedFindingContext(ctx, c, false, audit); err != nil {
		t.Fatal(err)
	}
	original := readTestFindingContexts(t, s, "first")["first"][0]
	c.Revision = original.Revision
	c.DeployedVersion = "replacement"
	// A duplicate decision ID makes the event INSERT fail after the
	// replacement has been staged. The previous row must survive intact.
	if err := s.WriteAuditedFindingContext(ctx, c, false, audit); err == nil {
		t.Fatal("duplicate receipt committed")
	}
	audit.DecisionID = strings.Repeat("c", 64)
	rejected := audit
	revoked := errors.New("revoked")
	rejected.Recheck = func(string) (time.Time, error) { return time.Time{}, revoked }
	if err := s.WriteAuditedFindingContext(ctx, c, true, rejected); !errors.Is(err, revoked) {
		t.Fatalf("revoked delete: %v", err)
	}
	if got := readTestFindingContexts(t, s, "first")["first"]; len(got) != 1 || got[0] != original {
		t.Fatalf("rollback lost original: %+v", got)
	}
	if err := s.WriteAuditedFindingContext(ctx, c, true, audit); err != nil {
		t.Fatal(err)
	}
	events, err := s.QueryEvents(ctx, "first")
	if err != nil || len(events) != 2 {
		t.Fatalf("events=%v, want two committed changes: %v", events, err)
	}
	revision := strconv.FormatInt(original.Revision, 10)
	if events[0].EventType != "finding.context_saved" || events[0].BeforeRef != "0" || events[0].AfterRef != revision ||
		events[1].EventType != "finding.context_deleted" || events[1].BeforeRef != revision || events[1].AfterRef != "0" ||
		events[1].ID != audit.DecisionID || events[1].Actor != "web:"+audit.ActorDigest || !events[1].Timestamp.Equal(at) {
		t.Fatalf("invalid change history: %+v", events)
	}
	raw, err := json.Marshal(events)
	if err != nil || strings.Contains(string(raw), "private-") {
		t.Fatal("audit exposed operator input")
	}
}

func newFindingContextTestStore(t *testing.T) *Store {
	t.Helper()
	s := newSecurityQueryTestStore(t)
	insertSecurityQueryAsset(t, s, "a", "example/one")
	insertSecurityQueryAsset(t, s, "b", "example/two")
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	insertSecurityQueryFinding(t, s, "first", "a", "high", "active", at, nil)
	insertSecurityQueryFinding(t, s, "second", "a", "low", "resolved", at, nil)
	insertSecurityQueryFinding(t, s, "other", "b", "medium", "active", at, nil)
	return s
}

func readTestFindingContexts(t *testing.T, s *Store, ids ...string) map[string][]FindingContext {
	t.Helper()
	got, err := s.FindingContexts(context.Background(), ids)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestFindingContextsShareOnlyEnvironmentNamesWithinAsset(t *testing.T) {
	s := newFindingContextTestStore(t)
	ctx := context.Background()
	before, err := s.GetFindingDetail(ctx, "first")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []FindingContext{
		{FindingID: "first", AssetID: "b", Environment: " stage ", DeployedVersion: " 2 ", Exposure: "internal"},
		{FindingID: "first", Environment: "prod", DeployedVersion: "1", Exposure: "public"},
		{FindingID: "other", Environment: "lab", DeployedVersion: "3", Exposure: "private"},
	} {
		if err := s.SaveFindingContext(ctx, c); err != nil {
			t.Fatalf("save %+v: %v", c, err)
		}
	}
	got := readTestFindingContexts(t, s, "first", "second", "second", "other")
	want := []FindingContext{
		{FindingID: "second", AssetID: "a", Environment: "prod"},
		{FindingID: "second", AssetID: "a", Environment: "stage"},
	}
	if !slices.Equal(got["second"], want) {
		t.Fatalf("suggestions = %+v, want %+v", got["second"], want)
	}
	first := got["first"]
	if len(first) != 2 || first[0].Environment != "prod" || first[0].Revision <= 0 || first[0].Exposure != "public" ||
		first[1].Environment != "stage" || first[1].AssetID != "a" || first[1].DeployedVersion != "2" || first[1].Revision <= 0 {
		t.Fatalf("unexpected saved deployments: %+v", first)
	}
	if other := got["other"]; len(other) != 1 || other[0].Environment != "lab" || other[0].AssetID != "b" {
		t.Fatalf("unrelated asset received environments: %+v", other)
	}
	own := want[0]
	own.DeployedVersion = "4"
	if err := s.SaveFindingContext(ctx, own); err != nil {
		t.Fatal(err)
	}
	got = readTestFindingContexts(t, s, "first", "second")
	if !slices.Equal(got["first"], first) || len(got["second"]) != 2 || got["second"][0].DeployedVersion != "4" || got["second"][0].Exposure != "" {
		t.Fatalf("overlapping environment names affected another entry: %+v", got)
	}
	if err := s.DeleteFindingContext(ctx, first[1]); err != nil {
		t.Fatal(err)
	}
	got = readTestFindingContexts(t, s, "first", "second")
	if !slices.Equal(got["first"], first[:1]) || len(got["second"]) != 1 || got["second"][0].Environment != "prod" {
		t.Fatalf("deletion should also retire unused suggestions: %+v", got)
	}
	after, err := s.GetFindingDetail(ctx, "first")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Error("deployment changes altered the source finding, asset or history")
	}
}

func TestFindingContextRejectsStaleWritesEvenAfterRecreation(t *testing.T) {
	s := newFindingContextTestStore(t)
	ctx := context.Background()
	c := FindingContext{FindingID: "first", Environment: "prod", DeployedVersion: "1"}
	if err := s.SaveFindingContext(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFindingContext(ctx, c); !errors.Is(err, ErrFindingContextConflict) {
		t.Fatalf("duplicate creation: got %v, want conflict", err)
	}
	read := func() FindingContext {
		t.Helper()
		got := readTestFindingContexts(t, s, "first")["first"]
		if len(got) != 1 {
			t.Fatalf("got %+v, want one saved context", got)
		}
		return got[0]
	}
	original := read()
	update := original
	update.DeployedVersion = "2"
	if err := s.SaveFindingContext(ctx, update); err != nil {
		t.Fatal(err)
	}
	updated := read()
	if updated.Revision <= original.Revision || updated.DeployedVersion != "2" {
		t.Fatalf("update did not advance revision and version: %+v", updated)
	}
	if err := s.SaveFindingContext(ctx, original); !errors.Is(err, ErrFindingContextConflict) {
		t.Fatalf("stale update: got %v, want conflict", err)
	}
	if err := s.DeleteFindingContext(ctx, original); !errors.Is(err, ErrFindingContextConflict) {
		t.Fatalf("stale deletion: got %v, want conflict", err)
	}
	if err := s.DeleteFindingContext(ctx, updated); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFindingContext(ctx, updated); !errors.Is(err, ErrFindingContextConflict) {
		t.Fatalf("update after delete: got %v, want conflict", err)
	}
	if err := s.SaveFindingContext(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFindingContext(ctx, original); !errors.Is(err, ErrFindingContextConflict) {
		t.Fatalf("stale deletion after recreation: got %v, want conflict", err)
	}
}

func TestFindingContextValidatesManualInput(t *testing.T) {
	s := newFindingContextTestStore(t)
	ctx := context.Background()
	for _, c := range []FindingContext{
		{FindingID: "first", Environment: "  "},
		{FindingID: "first", Environment: "a\nb"},
		{FindingID: "first", Environment: strings.Repeat("本", 65)},
		{FindingID: "first", Environment: "a", DeployedVersion: strings.Repeat("v", 129)},
		{FindingID: "first", Environment: "a", DeployedVersion: "\xff"},
		{FindingID: "first", Environment: "a", Exposure: "other"},
		{FindingID: "first", Environment: "a", Revision: -1},
	} {
		if err := s.SaveFindingContext(ctx, c); !errors.Is(err, ErrInvalidFindingContext) {
			t.Errorf("save %+v: got %v, want invalid context", c, err)
		}
	}
	if err := s.SaveFindingContext(ctx, FindingContext{FindingID: "missing", Environment: "prod"}); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("missing finding: got %v, want not found", err)
	}
	c := FindingContext{FindingID: "first", Environment: strings.Repeat("本", 64), DeployedVersion: strings.Repeat("版", 128)}
	if err := s.SaveFindingContext(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFindingContext(ctx, c); !errors.Is(err, ErrInvalidFindingContext) {
		t.Errorf("delete without revision: got %v, want invalid context", err)
	}
}
