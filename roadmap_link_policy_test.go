package main

import (
	"encoding/json"
	"net/url"
	"os"
	"testing"
)

// Use canonical HTTPS links accepted by the deployed Site. External
// documentation belongs in a repository reference document rather than
// changing the Site's allowed origins.
func publicRoadmapLinkAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	return u.Host == "github.com" || raw == "https://devsecops-console.0g0.workers.dev/"
}

func TestPublicRoadmapLinkPolicy(t *testing.T) {
	raw, err := os.ReadFile("docs/site-roadmap.json")
	if err != nil {
		t.Fatal(err)
	}
	type evidence struct {
		URL string `json:"url"`
	}
	type entry struct {
		ID       string     `json:"id"`
		Evidence []evidence `json:"evidence"`
	}
	var snapshot struct {
		Rows       []entry    `json:"rows"`
		Milestones []entry    `json:"milestones"`
		Updates    []evidence `json:"updates"`
		CI         evidence   `json:"ci"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	check := func(label, raw string) {
		t.Helper()
		if !publicRoadmapLinkAllowed(raw) {
			t.Errorf("%s has a link not accepted by the public roadmap; preserve the source in a repository reference document", label)
		}
	}
	for _, row := range snapshot.Rows {
		for _, link := range row.Evidence {
			check(row.ID, link.URL)
		}
	}
	for _, milestone := range snapshot.Milestones {
		for _, link := range milestone.Evidence {
			check(milestone.ID, link.URL)
		}
	}
	for _, update := range snapshot.Updates {
		check("update", update.URL)
	}
	check("ci", snapshot.CI.URL)
}

func TestPublicRoadmapLinkPolicyExamples(t *testing.T) {
	for _, tc := range []struct {
		name string
		link string
		want bool
	}{
		{"repository", "https://github.com/g-kari/devsecops-console/blob/main/docs/roadmap-external-references.md#cloudflare-worker-deployments", true},
		{"console", "https://devsecops-console.0g0.workers.dev/", true},
		{"cloudflare docs", "https://developers.cloudflare.com/api/workers/deployments/methods/list/", false},
		{"trivy docs", "https://trivy.dev/docs/latest/guide/references/modes/client-server/", false},
		{"non-https", "http://github.com/", false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := publicRoadmapLinkAllowed(tc.link); got != tc.want {
				t.Errorf("allowed = %v, want %v", got, tc.want)
			}
		})
	}
}
