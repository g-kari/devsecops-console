package ghcommand

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const syntheticAppToken = "synthetic-installation-only"
const appAlertPath = "/repos/example/portal/dependabot/alerts"

type appRoundTrip func(*http.Request) (*http.Response, error)

func (f appRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func appResponse(status int, body, link string) *http.Response {
	h := make(http.Header)
	if link != "" {
		h.Set("Link", link)
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

func verifyAppJWT(t *testing.T, key *rsa.PublicKey, now time.Time, auth string) {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(auth, "Bearer "), ".")
	if len(parts) != 3 {
		t.Error("missing app JWT")
		return
	}
	decode := base64.RawURLEncoding.DecodeString
	header, _ := decode(parts[0])
	claims, _ := decode(parts[1])
	sig, _ := decode(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	expected := fmt.Sprintf(`{"iss":"123","iat":%d,"exp":%d}`, now.Unix()-60, now.Unix()+540)
	if string(header) != `{"alg":"RS256","typ":"JWT"}` || string(claims) != expected ||
		rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		t.Error("invalid App JWT signature or lifetime")
	}
}

func TestAppRepositoryUsesScopedExpiringGrantsWithoutCLI(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "synthetic-app.pem")
	blob := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(path, blob, 0600); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"DEVSECOPS_GITHUB_APP_ID=123", "DEVSECOPS_GITHUB_APP_INSTALLATION_ID=456",
		"DEVSECOPS_GITHUB_APP_PRIVATE_KEY_FILE=" + path, "GH_TOKEN=unrelated-fixture",
	}
	cfg := Settings{Mode: GitHubAppMode}
	c, err := NewWithEnvironment("never-resolve-this", cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	if c.execute != nil || len(c.environment) > 0 || len(c.secrets) > 0 {
		t.Fatal("App mode retained CLI context")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.app.now = func() time.Time { return now }
	var grants, reads atomic.Int32
	c.app.client.Transport = appRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.github.com" || req.URL.Scheme != "https" ||
			req.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
			t.Error("unexpected API host or version")
		}
		auth := req.Header.Get("Authorization")
		if strings.HasPrefix(req.URL.Path, "/app/") {
			verifyAppJWT(t, &key.PublicKey, now, auth)
		} else if auth != "Bearer "+syntheticAppToken {
			t.Error("read did not use installation identity")
		}
		switch req.Method + " " + req.URL.Path {
		case "GET /app/installations/456":
			return appResponse(200, `{"id":456,"app_id":123,"account":{"login":"example"}}`, ""), nil
		case "POST /app/installations/456/access_tokens":
			grants.Add(1)
			body, err := io.ReadAll(req.Body)
			if err != nil || string(body) != `{"repositories":["portal"],"permissions":{"metadata":"read","vulnerability_alerts":"read"}}` {
				t.Error("unexpected grant scope")
			}
			expiry := now.Add(time.Hour).Format(time.RFC3339)
			data := fmt.Sprintf(`{"token":%q,"expires_at":%q,"permissions":{"vulnerability_alerts":"read","metadata":"read"},"repositories":[{"full_name":"example/portal"}]}`, syntheticAppToken, expiry)
			return appResponse(201, data, ""), nil
		case "GET /rate_limit":
			return appResponse(200, `{"rate":{"remaining":4000,"reset":123}}`, ""), nil
		case "GET /repos/example/portal":
			return appResponse(200, `{"archived":false,"default_branch":"main","homepage":"example"}`, ""), nil
		case "GET /repos/example/portal/contributors":
			return appResponse(200, `[{"login":"sample"}]`, ""), nil
		case "GET " + appAlertPath:
			reads.Add(1)
			query := req.URL.Query()
			if query.Get("state") != "open" || query.Get("severity") != "critical,high" || query.Get("per_page") != "100" {
				t.Error("lost original scope")
			}
			if query.Get("after") == "" {
				return appResponse(200, `[{"number":1,"state":"open"}]`, `<https://api.github.com/repositories/123/dependabot/alerts?after=page%2Btwo>; rel="next"`), nil
			}
			if query.Get("after") != "page+two" {
				t.Error("lost pagination cursor")
			}
			return appResponse(200, `[{"number":2,"state":"open"}]`, ""), nil
		case "POST /graphql":
			query, _ := DependabotUpdatesQuery("example", "portal")
			data, _ := json.Marshal(map[string]string{"query": query})
			body, err := io.ReadAll(req.Body)
			if err != nil || string(data) != string(body) {
				t.Error("expected fixed read query")
			}
			return appResponse(200, `{"data":{}}`, ""), nil
		default:
			t.Error("unexpected API operation")
			return nil, errAppRead
		}
	})
	ctx := t.Context()
	if login, err := c.Identity(ctx); err != nil || login != "example" {
		t.Fatalf("installation: %q, %v", login, err)
	}
	bound, err := c.AppRepository("example", "portal")
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string, args ...string) {
		t.Helper()
		got, err := bound.Output(ctx, args...)
		if err != nil || string(got) != want {
			t.Errorf("unexpected read result for %s: %v", args[0], err)
		}
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			check("4000\t123", "api", "rate_limit", "--jq", "[.rate.remaining, .rate.reset] | @tsv")
		})
	}
	wg.Wait()
	check("false", "repo", "view", "example/portal", "--json", "isArchived", "--jq", ".isArchived")
	check("main", "repo", "view", "example/portal", "--json", "defaultBranchRef", "--jq", ".defaultBranchRef.name")
	check("example", "repo", "view", "example/portal", "--json", "homepageUrl", "--jq", ".homepageUrl")
	check(`[{"login":"sample"}]`, "api", "repos/example/portal/contributors?per_page=100")
	query, _ := DependabotUpdatesQuery("example", "portal")
	check(`{"data":{}}`, "api", "graphql", "-f", "query="+query)
	pathWithFilter := appAlertPath + "?state=open&severity=critical,high"
	check(`[{"number":1,"state":"open"},{"number":2,"state":"open"}]`, "api", pathWithFilter, "--paginate")
	check("2", "api", pathWithFilter, "--jq", "length")
	if grants.Load() != 1 || reads.Load() != 4 {
		t.Fatal("expected one shared grant and complete pagination")
	}
	now = now.Add(56 * time.Minute)
	check("2", "api", pathWithFilter, "--jq", "length")
	if grants.Load() != 2 {
		t.Fatal("expected refresh before expiry")
	}
	wrongOwner, err := c.AppRepository("other", "portal")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongOwner.Output(ctx, "api", "rate_limit", "--jq", "[.rate.remaining, .rate.reset] | @tsv"); !errors.Is(err, errAppAuth) || grants.Load() != 2 {
		t.Fatal("issued for a different owner")
	}
	serialized, err := json.Marshal(c)
	if err != nil || string(serialized) != "{}" || strings.Contains(fmt.Sprintf("%+v %#v", c, c), syntheticAppToken) {
		t.Fatal("diagnostics included credential data")
	}
}

func TestAppRejectsMixedSettingsAndUnboundCommands(t *testing.T) {
	for _, cfg := range []Settings{
		{Mode: GitHubAppMode, Host: "other.invalid"},
		{Mode: GitHubAppMode, ExpectedLogin: "someone"},
		{Mode: GitHubAppMode, TokenEnv: "TOKEN"},
	} {
		if cfg.Validate() == nil {
			t.Error("accepted mixed authentication modes")
		}
	}
	for _, env := range [][]string{nil, {"GH_TOKEN=unused"}, {"DEVSECOPS_GITHUB_APP_ID=1", "devsecops_github_app_id=2"}} {
		if _, err := NewWithEnvironment("gh", Settings{Mode: GitHubAppMode}, env); !errors.Is(err, errAppConfig) {
			t.Error("invalid startup configuration allowed")
		}
	}
	c := &Context{app: &installationApp{}}
	if _, err := c.Output(t.Context(), "pr", "merge", "1", "--repo", "example/portal"); !errors.Is(err, ErrAppReadOnly) {
		t.Fatal("allowed unbound command")
	}
	if _, err := c.AppRepository("example", ""); !errors.Is(err, ErrAppReadOnly) {
		t.Fatal("owner-wide request allowed")
	}
	r, err := c.AppRepository("example", "portal")
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"pr", "merge", "1", "--repo", "example/portal"},
		{"api", "/repos/example/other/dependabot/alerts?state=open", "--paginate"},
		{"api", "/orgs/example/dependabot/alerts?state=open", "--paginate"},
		{"api", "user"}, {"api", "repos/example/portal/releases/latest"},
		{"api", "graphql", "-f", "query=mutation {}"},
	} {
		if _, err := r.Output(t.Context(), args...); !errors.Is(err, ErrAppReadOnly) {
			t.Error("unexpected command accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.Output(ctx, "api", appAlertPath+"?state=open", "--paginate"); !errors.Is(err, context.Canceled) {
		t.Error("lost cancellation")
	}
}

func TestAppPaginationRejectsIncompleteResultsAndBoundsFailures(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const link = `<https://api.github.com/repositories/123/dependabot/alerts?after=next>; rel="next"`
	for _, tc := range []struct {
		name   string
		status int
		body   string
		link   string
		want   error
	}{
		{"expired", 401, syntheticAppToken, "", errAppAuth},
		{"denied", 403, syntheticAppToken, "", ErrAccess},
		{"rate", 429, syntheticAppToken, "", ErrRateLimit},
		{"redirect", 302, "", "", errAppRead},
		{"null", 200, "null", "", errAppRead},
		{"invalid row", 200, "[{}]", "", errAppRead},
		{"invalid cursor", 200, "[]", `<https://other.invalid/?after=1>; rel="next"`, errAppRead},
		{"repeated cursor", 200, "[]", link, errAppRead},
		{"echo", 200, `[{"number":1,"state":"open","other":"` + syntheticAppToken + `"}]`, "", errAppRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			transport := appRoundTrip(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Host != "api.github.com" || req.URL.Path != appAlertPath || calls > 2 {
					t.Fatal("unexpected continuation")
				}
				if calls == 1 {
					return appResponse(200, `[{"number":1,"state":"open"}]`, link), nil
				}
				return appResponse(tc.status, tc.body, tc.link), nil
			})
			app := &installationApp{
				now:    func() time.Time { return now },
				client: &http.Client{Transport: transport},
			}
			r := appRepository{app: app, name: "example/portal"}
			app.tokens.Store(r.name, &repositoryToken{value: syntheticAppToken, expires: now.Add(time.Hour)})
			got, err := r.Output(t.Context(), "api", appAlertPath+"?state=open", "--paginate")
			if !errors.Is(err, tc.want) || strings.Contains(string(got)+err.Error(), syntheticAppToken) || strings.Contains(string(got), "number") {
				t.Errorf("partial data or incorrect error classification: %v", err)
			}
		})
	}
	cursor, err := nextAppCursor([]string{`<https://api.github.com/example?before=a>; rel="prev", ` + link})
	if err != nil || cursor != "next" {
		t.Fatal("expected next cursor after previous relation")
	}
}
