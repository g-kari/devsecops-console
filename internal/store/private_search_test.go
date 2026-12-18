package store

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestPrivateSearchTransactionSerializesRevisionsAndRollsBackMissingReceipt(t *testing.T) {
	db, err := NewPrivateSearchDB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx := t.Context()
	now := func() (time.Time, error) { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), nil }
	initial, err := db.Change(ctx, "owner", "first", "create", PrivateSearch{Name: "調査中", Version: "v1", Conditions: "limit=50&severity=low"}, now)
	if err != nil {
		t.Fatal(err)
	}
	// A duplicate decision ID forces receipt failure after the conditional DELETE.
	if _, err := db.Change(ctx, "owner", "first", "delete", initial, now); err == nil || errors.Is(err, ErrSearchConflict) {
		t.Fatalf("audit failure: %v", err)
	}
	items, err := db.List(ctx, "owner", initial.ID)
	if err != nil || len(items) != 1 || items[0] != initial {
		t.Fatal("rolled-back search missing")
	}
	updated := initial
	updated.Conditions = "limit=50&severity=high"
	results := make(chan error, 8)
	for i := range cap(results) {
		go func() {
			_, err := db.Change(ctx, "owner", strconv.Itoa(i), "update", updated, now)
			results <- err
		}()
	}
	success := 0
	for range cap(results) {
		switch err := <-results; {
		case err == nil:
			success++
		case !errors.Is(err, ErrSearchConflict):
			t.Errorf("concurrent update: %v", err)
		}
	}
	if success != 1 {
		t.Fatalf("commits = %d, want 1", success)
	}
	var total int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM search_changes WHERE owner=? AND id=? AND current=previous+1`, "owner", initial.ID).Scan(&total); err != nil || total != 2 {
		t.Fatalf("receipts=%d: %v", total, err)
	}
	items, err = db.List(ctx, "owner", initial.ID)
	if err != nil || len(items) != 1 || items[0].Revision != 2 || items[0].Conditions != updated.Conditions {
		t.Fatal("winner not committed")
	}
}
