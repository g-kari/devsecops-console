package main

import (
	"encoding/json"
	"os"
	"testing"
)

// The deployed roadmap rejects more than 100 update entries. This contract
// keeps the live snapshot readable; archive older evidence before rolling it off.
func TestPublicRoadmapUpdateLimit(t *testing.T) {
	const limit = 100
	raw, err := os.ReadFile("docs/site-roadmap.json")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot struct {
		Updates []json.RawMessage `json:"updates"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Updates == nil {
		t.Fatal("public roadmap requires an updates array")
	}
	if n := len(snapshot.Updates); n > limit {
		t.Fatalf("public roadmap has %d updates (site limit %d); preserve older entries in a pinned archive before publishing", n, limit)
	}
}
