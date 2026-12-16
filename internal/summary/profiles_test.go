package summary

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestProfileInventoryOnlyReadsKnownBaseVariables(t *testing.T) {
	seen := make(map[string]int)
	items := profiles(func(name string) string {
		if !strings.HasPrefix(name, "DEVSECOPS_AI_") || !strings.HasSuffix(name, "_BASE_URL") {
			t.Fatalf("listing profiles looked up %q", name)
		}
		seen[name]++
		if name == "DEVSECOPS_AI_2_BASE_URL" {
			return "https://second.example/v1"
		}
		return ""
	})
	if len(items) != 9 || len(seen) != 8 || seen["DEVSECOPS_AI_BASE_URL"] != 1 ||
		items[0].ID != "hermes" || !items[0].Configured || items[1].Configured ||
		items[2].ID != "compatible-2" || !items[2].Configured || items[8].ID != "compatible-8" {
		t.Fatalf("expected Hermes and slot 2 configured, got %+v", items)
	}
}

func TestProfileIDCannotSelectAnEnvironmentVariable(t *testing.T) {
	for _, id := range []string{"", "compatible-1", "compatible-02", "compatible-9", "https://example.org", "OTHER_API_KEY"} {
		if _, err := connection(id, func(name string) string {
			t.Fatalf("profile %q unexpectedly read %q", id, name)
			return ""
		}, nil); err == nil {
			t.Errorf("expected profile %q to be rejected", id)
		}
	}
}

func TestProfileUsesOnlyItsOwnKeyAndModelList(t *testing.T) {
	getenv := func(name string) string {
		switch name {
		case "DEVSECOPS_AI_2_BASE_URL":
			return "https://second.example/v1"
		case "DEVSECOPS_AI_2_API_KEY":
			return "fixture"
		default:
			t.Fatalf("unexpected environment lookup %q for slot 2", name)
			return ""
		}
	}
	calls := 0
	httpClient := fakeRequester(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != "https://second.example/v1/models" || req.Method != "GET" ||
			req.Header.Get("Authorization") != "Bearer fixture" || req.ContentLength != 0 {
			t.Fatal("expected one empty model list request using the second profile")
		}
		return reply(200, `{"data":[{"id":"fixture"},{"id":"demo"},{"id":"demo"},{"id":"bad model"}]}`), nil
	})
	var out strings.Builder
	err := run(context.Background(), []string{"models", "--provider", "compatible-2"}, http.NoBody, &out, getenv, httpClient)
	if err != nil || calls != 1 || out.String() != "demo\n" {
		t.Fatalf("expected filtered model list from slot 2, got %q (%d requests, %v)", out.String(), calls, err)
	}
	err = run(context.Background(), []string{"models", "--provider", "compatible-2"}, http.NoBody, io.Discard, func(name string) string {
		if name == "DEVSECOPS_AI_2_API_KEY" {
			return ""
		}
		return getenv(name)
	}, httpClient)
	if err == nil || calls != 1 {
		t.Fatal("expected a missing key to stop the operation without a fallback")
	}
}
