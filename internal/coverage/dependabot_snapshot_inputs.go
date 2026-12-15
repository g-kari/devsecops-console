package coverage

import (
	"fmt"
	"slices"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
)

// DependabotInputsFromSnapshot derives both projection and receipt-lookup
// inputs from one detached configuration snapshot. Callers pass nil when
// configuration could not be read; a successful empty snapshot differs from
// an unavailable one. Only scope names, the revision and the owner-wide flag
// leave this function. No credential, raw settings or receipt data is retained.
func DependabotInputsFromSnapshot(snapshot *config.Snapshot) (*Inventory, []string, error) {
	if snapshot == nil {
		return nil, nil, nil
	}
	inventory := &Inventory{
		Revision:       snapshot.Revision,
		ExplicitScopes: []string{},
	}
	targets := snapshot.Config.Targets
	exactSpelling := make(map[string]struct{}, len(targets))
	spellingsByKey := make(map[string]int, len(targets))
	for i, target := range targets {
		owner, repo := target.Owner, target.Repo
		if !ownerPattern.MatchString(owner) || (repo != "" && (!repoPattern.MatchString(repo) || repo == "." || repo == "..")) {
			return nil, nil, fmt.Errorf("derive Dependabot input: invalid target at position %d", i+1)
		}
		if repo == "" {
			inventory.HasOwnerWideScopes = true
			continue
		}
		if !policy.IsMonitored(targets, owner, repo) {
			continue
		}
		exact := owner + "/" + repo
		if _, repeated := exactSpelling[exact]; repeated {
			continue
		}
		exactSpelling[exact] = struct{}{}
		spellingsByKey[strings.ToLower(exact)]++
		inventory.ExplicitScopes = append(inventory.ExplicitScopes, exact)
	}
	slices.Sort(inventory.ExplicitScopes)
	// Keep all spellings for projection to mark an ambiguous row. Never
	// send those spellings to the exact receipt reader or invent a winner.
	readScopes := []string{}
	for _, exact := range inventory.ExplicitScopes {
		if spellingsByKey[strings.ToLower(exact)] == 1 {
			readScopes = append(readScopes, exact)
		}
	}
	return inventory, readScopes, nil
}
