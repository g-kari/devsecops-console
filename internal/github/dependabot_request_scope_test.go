package github

import (
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestDependabotRequestScopeFollowsEffectiveQueryShape(t *testing.T) {
	owner := config.Target{Owner: "Example", Excludes: []string{" beta", "Alpha", "ALPHA "}}
	repo := config.Target{Owner: "Example", Repo: "Alpha", Excludes: []string{"not-used"}}
	tests := []struct {
		name       string
		a, b       config.Target
		amin, bmin string
		wantEqual  bool
	}{
		{"owner case, exclude order, duplicates and no-filter alias", owner, config.Target{Owner: "example", Excludes: []string{"alpha", "beta"}}, "LOW", "", true},
		{"owner team exclusion differs", owner, config.Target{Owner: "example", Excludes: []string{"alpha"}}, "low", "low", false},
		{"repo ignores owner-level exclusions", repo, config.Target{Owner: "example", Repo: "alpha"}, "HIGH", "high", true},
		{"changed severity changes identity", repo, repo, "high", "low", false},
		{"owner is not exhaustive single repo", owner, repo, "low", "low", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			equal := DependabotRequestScope(tc.a, tc.amin) == DependabotRequestScope(tc.b, tc.bmin)
			if equal != tc.wantEqual {
				t.Fatalf("equal=%v want %v", equal, tc.wantEqual)
			}
		})
	}
}
