package summary

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSavedProfileUsesOnlyItsOwnPair(t *testing.T) {
	var raw string
	v := Vault{
		get:    func(string, string) (string, error) { return raw, nil },
		set:    func(_, _, data string) error { raw = data; return nil },
		remove: func(string, string) error { raw = ""; return nil },
	}
	const base = "https://saved.example/v1"
	const secret = "fixture-only-secret"
	if err := v.Save(base, "demo", secret); err != nil {
		t.Fatal(err)
	}
	before := raw
	for _, tc := range [][3]string{{"https://other.example", "demo", ""}, {"http://example.org", "demo", secret}, {base + "?q=1", "demo", secret}, {base, "bad model", secret}, {base, secret, secret}, {base + "/" + secret, "demo", secret}} {
		if v.Save(tc[0], tc[1], tc[2]) == nil || raw != before {
			t.Fatal("unsafe update")
		}
	}
	info, _, err := v.Inspect(t.Context(), false)
	if err != nil || info.Base != base || info.Model != "demo" {
		t.Fatal("missing metadata")
	}
	calls := 0
	h := fakeRequester(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Fatal("wrong pair")
		}
		if r.Method == "GET" && r.URL.String() == base+"/models" {
			return reply(200, list), nil
		}
		var body struct{ Model string }
		if r.Method != "POST" || r.URL.String() != base+"/chat/completions" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Model != "demo" {
			t.Fatal("wrong model or URL")
		}
		return reply(503, ""), nil
	})
	generate := func() error {
		return runWithVault(context.Background(), []string{"generate", "--provider", "saved", "--public"}, strings.NewReader(sample), io.Discard, testEnv, h, v)
	}
	if generate() == nil || calls != 2 {
		t.Fatal("unexpected fallback")
	}
	if err := v.Delete(); err != nil {
		t.Fatal(err)
	}
	if generate() == nil || calls != 2 {
		t.Fatal("deleted profile used")
	}
	if err := v.Save("http://127.0.0.1:8000/v1", "demo", ""); err != nil {
		t.Fatal(err)
	}
	v.set = func(string, string, string) error { return errors.New(secret) }
	if err := v.Save(base, "demo", secret); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatal("unsafe error")
	}
}
