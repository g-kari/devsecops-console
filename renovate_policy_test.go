package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
)

// Keep Renovate-managed automerge enabled, while requiring its own
// status-check-aware PR flow rather than scheduling platform-native merges.
// External presets and hosting-platform settings are separate evidence.
func checkRenovateAutomergePolicy(raw []byte) error {
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	safe := []struct {
		key  string
		want any
	}{
		{"platformAutomerge", false},
		{"ignoreTests", false},
		{"automergeType", "pr"},
	}
	if cfg["automerge"] != true {
		return errors.New("Renovate automerge must remain enabled")
	}
	for _, rule := range safe {
		if cfg[rule.key] != rule.want {
			return fmt.Errorf("Renovate root %s must be %v", rule.key, rule.want)
		}
	}

	// A later per-package, manager, or update-type override must not
	// silently undo the root safeguard. Disabling automerge for a
	// particular package remains allowed.
	var checkNested func(any) error
	checkNested = func(value any) error {
		switch node := value.(type) {
		case map[string]any:
			for _, rule := range safe {
				if got, present := node[rule.key]; present && got != rule.want {
					return fmt.Errorf("unsafe Renovate override: %s must be %v", rule.key, rule.want)
				}
			}
			for _, child := range node {
				if err := checkNested(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range node {
				if err := checkNested(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return checkNested(cfg)
}

func TestRenovateAutomergePolicy(t *testing.T) {
	raw, err := os.ReadFile("renovate.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRenovateAutomergePolicy(raw); err != nil {
		t.Fatal(err)
	}
}

func TestRenovateAutomergePolicyExamples(t *testing.T) {
	const safe = `"automerge":true,"platformAutomerge":false,"ignoreTests":false,"automergeType":"pr"`
	for _, tc := range []struct {
		name   string
		config string
		want   bool
	}{
		{"explicit safe root", `{` + safe + `}`, true},
		{"ordinary rule and local opt-out", `{` + safe + `,"packageRules":[{"matchUpdateTypes":["minor"],"automerge":true},{"automerge":false}],"minimumReleaseAge":"1 day"}`, true},
		{"safe nested values", `{` + safe + `,"packageRules":[{"platformAutomerge":false,"ignoreTests":false,"automergeType":"pr"}]}`, true},
		{"platform path omitted", `{"automerge":true,"ignoreTests":false,"automergeType":"pr"}`, false},
		{"platform path enabled", `{"automerge":true,"platformAutomerge":true,"ignoreTests":false,"automergeType":"pr"}`, false},
		{"ignoreTests omitted", `{"automerge":true,"platformAutomerge":false,"automergeType":"pr"}`, false},
		{"ignoreTests enabled", `{"automerge":true,"platformAutomerge":false,"ignoreTests":true,"automergeType":"pr"}`, false},
		{"branch flow", `{"automerge":true,"platformAutomerge":false,"ignoreTests":false,"automergeType":"branch"}`, false},
		{"disabled automerge", `{"automerge":false,"platformAutomerge":false,"ignoreTests":false,"automergeType":"pr"}`, false},
		{"nested native override", `{` + safe + `,"packageRules":[{"platformAutomerge":true}]}`, false},
		{"nested skip check override", `{` + safe + `,"patch":{"ignoreTests":true}}`, false},
		{"nested branch override", `{` + safe + `,"vulnerabilityAlerts":{"automergeType":"branch"}}`, false},
		{"malformed bool", `{"automerge":true,"platformAutomerge":"false","ignoreTests":false,"automergeType":"pr"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkRenovateAutomergePolicy([]byte(tc.config)); (err == nil) != tc.want {
				t.Errorf("validation=%v, want valid=%v", err, tc.want)
			}
		})
	}
}
