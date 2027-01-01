package config

import (
	"strings"
	"testing"
)

func TestLoadRejectsNonpositivePollInterval(t *testing.T) {
	for _, value := range []string{"0s", "-1m"} {
		t.Run(value, func(t *testing.T) {
			path := writeTemp(t, "poll_interval: "+value)
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "poll_interval") {
				t.Fatalf("expected poll_interval validation error; got %v", err)
			}
		})
	}
}
