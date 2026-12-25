package summary

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

type fakeRequester func(*http.Request) (*http.Response, error)

func (f fakeRequester) Do(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer func() { _ = req.Body.Close() }()
	}
	return f(req)
}

func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

func testEnv(name string) string {
	switch name {
	case "DEVSECOPS_AI_BASE_URL":
		return "https://models.example.org/v1/"
	case "DEVSECOPS_AI_API_KEY":
		return "test-only-value"
	}
	return ""
}

const (
	list       = `{"data":[{"id":"test-only-value"},{"id":"demo"},{"id":"demo"},{"id":"other"}]}`
	sample     = `{"source":"https://example.org/news","original":"Sample is not affected. Status unknown.","identifier":"CVE-2099-1234","version":"1.2.3"}`
	translated = "CVE-2099-1234 1.2.3 は影響なし。状況は不明。"
)

func TestModelsGetsOnlyListWithoutReadingInput(t *testing.T) {
	var out strings.Builder
	in := strings.NewReader(sample)
	calls := 0
	httpClient := fakeRequester(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != config.HermesProxyDefaultURL+"/models" || req.Method != http.MethodGet || req.ContentLength != 0 {
			t.Fatalf("expected an empty Hermes models GET, got %s %s", req.Method, req.URL)
		}
		return reply(200, `{"data":[{"id":"demo"}]}`), nil
	})
	err := run(context.Background(), []string{"models", "--provider", "hermes"}, in, &out, func(key string) string {
		t.Fatalf("unexpected environment lookup %q", key)
		return ""
	}, httpClient)
	if err != nil || calls != 1 || in.Len() != len(sample) || out.String() != "demo\n" {
		t.Fatalf("expected one GET and demo with no input consumed, got %d calls, %q, %v", calls, out.String(), err)
	}
}

func TestGenerateRequiresExplicitPublicInputBeforeAnyRequest(t *testing.T) {
	for _, input := range []string{
		"", sample + sample, strings.Repeat(" ", 16385), strings.Replace(sample, "news", "news?q=1", 1),
		strings.Replace(sample, "Sample", "Authorization: Bearer sample", 1),
		strings.Replace(sample, "Sample", "test-only-value", 1),
		strings.Replace(sample, "original", "log", 1), strings.Replace(sample, "1.2.3", "private", 1),
	} {
		args := []string{"generate", "--provider", "compatible", "--model", "demo"}
		if input == "" {
			input = sample
		} else {
			args = append(args, "--public")
		}
		err := run(context.Background(), args, strings.NewReader(input), io.Discard, testEnv, fakeRequester(func(*http.Request) (*http.Response, error) {
			t.Fatal("unexpected network request")
			return nil, nil
		}))
		if err == nil {
			t.Errorf("expected %q and %.100q to be rejected", args, input)
		}
	}
}

func TestCompatibleRejectsInsecureOrAmbiguousBase(t *testing.T) {
	for _, base := range []string{"", "http://example.org", "https://a@b", "https://a?q=b", "https://a/b/../c", "https://a#b"} {
		if _, err := connection("compatible", func(string) string { return base }, nil); err == nil {
			t.Errorf("expected invalid connection for %q", base)
		}
	}
}

func TestGenerateKeepsSourceLocalAndReportsProvenance(t *testing.T) {
	calls := 0
	httpClient := fakeRequester(func(req *http.Request) (*http.Response, error) {
		calls++
		if _, ok := req.Context().Deadline(); !ok || req.Header.Get("Authorization") != "Bearer test-only-value" {
			t.Fatal("missing deadline or test authorization header")
		}
		switch req.Method + " " + req.URL.String() {
		case "GET https://models.example.org/v1/models":
			return reply(200, list), nil
		case "POST https://models.example.org/v1/chat/completions":
			var body struct {
				Model    string
				Messages []struct{ Role, Content string }
			}
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if calls != 2 || body.Model != "demo" || len(body.Messages) != 2 || body.Messages[1].Role != "user" {
				t.Fatal("expected a model check followed by one two-message request")
			}
			var sent map[string]string
			if err := json.Unmarshal([]byte(body.Messages[1].Content), &sent); err != nil {
				t.Fatal(err)
			}
			if len(sent) != 3 || sent["original"] != "Sample is not affected. Status unknown." || sent["identifier"] != "CVE-2099-1234" || sent["version"] != "1.2.3" {
				t.Fatalf("expected only public text, ID and version, got %v", sent)
			}
			content, err := json.Marshal(answer{Translation: translated, Summary: translated})
			if err != nil {
				t.Fatal(err)
			}
			message, err := json.Marshal(string(content))
			if err != nil {
				t.Fatal(err)
			}
			return reply(200, `{"model":"demo-1","choices":[{"finish_reason":"stop","message":{"content":`+string(message)+`}}]}`), nil
		default:
			t.Fatalf("unexpected call %s %s", req.Method, req.URL)
			return nil, nil
		}
	})
	var out strings.Builder
	args := []string{"generate", "--provider", "compatible", "--model", "demo", "--public", "--json"}
	if err := run(context.Background(), args, strings.NewReader(sample), &out, testEnv, httpClient); err != nil {
		t.Fatal(err)
	}
	var report struct {
		AIGenerated           bool
		GeneratedAt, Provider string
		Model, Original       string
		Source                string
		Translation, Summary  string
	}
	if err := json.Unmarshal([]byte(out.String()), &report); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339, report.GeneratedAt); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !report.AIGenerated || report.Model != "demo-1" || report.Provider != "compatible" ||
		report.Original != "Sample is not affected. Status unknown." || report.Source != "https://example.org/news" ||
		report.Translation != translated || report.Summary != translated {
		t.Fatalf("unexpected generation metadata or text: %+v", report)
	}
}

func TestGenerateDoesNotRetryOrExposeServerErrors(t *testing.T) {
	for _, status := range []int{302, 401, 503} {
		var out strings.Builder
		calls := 0
		args := []string{"generate", "--provider", "compatible", "--model", "demo", "--public"}
		err := run(context.Background(), args, strings.NewReader(sample), &out, testEnv, fakeRequester(func(*http.Request) (*http.Response, error) {
			calls++
			return reply(status, "test-only-value"), nil
		}))
		if err == nil || strings.Contains(err.Error(), "test-only-value") || out.Len() != 0 || calls != 1 {
			t.Errorf("HTTP %d should stop after one request without exposing server text", status)
		}
	}
}

func TestConsistencyChecksIdentifiersVersionsAndQualifiers(t *testing.T) {
	p := publicText{Original: "CVE-2099-1234 is not affected in 1.2.3. Status unknown."}
	if !p.consistent(translated) {
		t.Fatalf("expected %q to be accepted", translated)
	}
	for _, changed := range []string{
		strings.Replace(translated, "1234", "1235", 1), strings.Replace(translated, "1.2.3", "1.2.4", 1),
		strings.Replace(translated, "なし", "あり", 1), strings.Replace(translated, "不明", "確定", 1),
		translated + " GHSA-abcd-1234-wxyz", translated + "\x1b[0m",
	} {
		if p.consistent(changed) {
			t.Errorf("expected %q to be rejected", changed)
		}
	}
}
