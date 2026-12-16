package summary

import (
	"context"
	"os"
	"strconv"
)

// Profile exposes a fixed CLI identifier and setup instructions. Neither the
// endpoint value nor credentials are included in the web view.
type Profile struct {
	ID           string
	Name         string
	BaseVariable string
	KeyVariable  string
	Configured   bool
}

// Slots are generated locally. A request can only select a whole pair, never
// supply the endpoint, a credential, or even a suffix for an environment lookup.
func compatibleSlots() []Profile {
	slots := []Profile{{
		ID:           "compatible",
		Name:         "OpenAI 互換 1",
		BaseVariable: "DEVSECOPS_AI_BASE_URL",
		KeyVariable:  "DEVSECOPS_AI_API_KEY",
	}}
	for i := 2; i <= 8; i++ {
		n := strconv.Itoa(i)
		slots = append(slots, Profile{
			ID:           "compatible-" + n,
			Name:         "OpenAI 互換 " + n,
			BaseVariable: "DEVSECOPS_AI_" + n + "_BASE_URL",
			KeyVariable:  "DEVSECOPS_AI_" + n + "_API_KEY",
		})
	}
	return slots
}

func compatibleProfile(id string) (Profile, bool) {
	for _, p := range compatibleSlots() {
		if p.ID == id {
			return p, true
		}
	}
	return Profile{}, false
}

// Profiles lists locally provisioned endpoints without reading keys or calling a provider.
func Profiles() []Profile {
	return profiles(os.Getenv)
}

func profiles(getenv func(string) string) []Profile {
	result := []Profile{{ID: "hermes", Name: "Hermes Proxy", Configured: true}}
	for _, p := range compatibleSlots() {
		p.Configured = getenv(p.BaseVariable) != ""
		result = append(result, p)
	}
	return result
}

// ListModels checks one profile. It never reads findings or generates text.
func ListModels(ctx context.Context, id string) ([]string, error) {
	c, err := connection(id, os.Getenv, newHTTPClient())
	if err != nil {
		return nil, err
	}
	return c.models(ctx)
}
