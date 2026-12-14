package github

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

// DependabotRequestScope identifies the request shape passed to a configured
// collector. It does not identify the credential, prove enumeration access, or
// describe how long the settings were active. Keep the version fixed unless
// effective request semantics change. Do not add credentials or arbitrary
// config fields to the payload.
func DependabotRequestScope(target config.Target, minimumSeverity string) [sha256.Size]byte {
	payload := struct {
		Format   string   `json:"format"`
		Owner    string   `json:"owner"`
		Repo     string   `json:"repo"`
		Severity string   `json:"severity"`
		Excludes []string `json:"excludes,omitempty"`
	}{
		Format:   "dependabot-request-v1",
		Owner:    strings.ToLower(target.Owner),
		Repo:     strings.ToLower(target.Repo),
		Severity: buildSeverityParam(minimumSeverity),
	}
	if target.Repo == "" {
		for _, exclude := range target.Excludes {
			if normalized := strings.ToLower(strings.TrimSpace(exclude)); normalized != "" {
				payload.Excludes = append(payload.Excludes, normalized)
			}
		}
		slices.Sort(payload.Excludes)
		payload.Excludes = slices.Compact(payload.Excludes)
	}
	// All fields are strings or a string slice, which cannot fail to encode.
	body, _ := json.Marshal(payload)
	return sha256.Sum256(body)
}
