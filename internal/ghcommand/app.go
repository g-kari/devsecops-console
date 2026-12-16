package ghcommand

import (
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"time"
)

// GitHubAppMode selects the direct installation API for explicit monitoring targets.
const GitHubAppMode = "github_app"

// ErrAppReadOnly also covers unsupported CLI commands in App mode.
var ErrAppReadOnly = errors.New("github_app supports read-only monitoring of explicit owner/repo targets")

var errAppConfig = errors.New("github_app requires a local App ID, installation ID and readable RSA private key file")
var errAppAuth = errors.New("github_app could not verify the selected installation or its read permissions")
var errAppRead = errors.New("github_app read failed or returned incomplete data")

// github.New constructs the first context during startup. Config clones and
// connectivity requests share the same local identity until process restart.
var startupApp = sync.OnceValues(func() (*installationApp, error) {
	return loadApp(os.Environ())
})

type installationApp struct {
	id           int64
	installation int64
	key          *rsa.PrivateKey
	client       *http.Client
	now          func() time.Time
	tokens       sync.Map // canonical owner/repo -> *repositoryToken
}

type repositoryToken struct {
	mu      sync.Mutex
	value   string
	expires time.Time
}

func newAppContext(settings Settings, load func() (*installationApp, error)) (*Context, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	app, err := load()
	if err != nil {
		return nil, err
	}
	return &Context{settings: settings, app: app}, nil
}

func loadApp(environment []string) (*installationApp, error) {
	values := make(map[string]string)
	for _, entry := range environment {
		name, value, ok := strings.Cut(entry, "=")
		name = strings.ToUpper(name)
		switch name {
		case "DEVSECOPS_GITHUB_APP_ID", "DEVSECOPS_GITHUB_APP_INSTALLATION_ID", "DEVSECOPS_GITHUB_APP_PRIVATE_KEY_FILE":
			if _, found := values[name]; found || !ok || value == "" {
				return nil, errAppConfig
			}
			values[name] = value
		}
	}
	id, err := strconv.ParseInt(values["DEVSECOPS_GITHUB_APP_ID"], 10, 64)
	if err != nil || id <= 0 {
		return nil, errAppConfig
	}
	installation, err := strconv.ParseInt(values["DEVSECOPS_GITHUB_APP_INSTALLATION_ID"], 10, 64)
	if err != nil || installation <= 0 {
		return nil, errAppConfig
	}
	path := values["DEVSECOPS_GITHUB_APP_PRIVATE_KEY_FILE"]
	if !filepath.IsAbs(path) {
		return nil, errAppConfig
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errAppConfig
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errAppConfig
	}
	const maxKey = 64 << 10
	data, err := io.ReadAll(io.LimitReader(file, maxKey+1))
	if err != nil || len(data) > maxKey {
		return nil, errAppConfig
	}
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errAppConfig
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	}
	if err != nil || key == nil || key.N.BitLen() < 2048 {
		return nil, errAppConfig
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &installationApp{id: id, installation: installation, key: key, client: client, now: time.Now}, nil
}

func (a *installationApp) jwt() (string, error) {
	now := a.now().Unix()
	encode := base64.RawURLEncoding.EncodeToString
	header := encode([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims := fmt.Sprintf(`{"iss":"%d","iat":%d,"exp":%d}`, a.id, now-60, now+540)
	payload := header + "." + encode([]byte(claims))
	digest := sha256.Sum256([]byte(payload))
	signature, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", errAppAuth
	}
	return payload + "." + encode(signature), nil
}

// request only accepts paths constructed by the fixed operations in this package.
// Upstream error bodies, URLs, key paths and tokens are never surfaced to callers.
func (a *installationApp) request(ctx context.Context, path, bearer string, body []byte, want int) ([]byte, http.Header, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://api.github.com"+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, errAppRead
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, errAppRead
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return nil, nil, errAppAuth
		case http.StatusForbidden, http.StatusNotFound:
			if resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "" {
				return nil, nil, ErrRateLimit
			}
			return nil, nil, ErrAccess
		case http.StatusTooManyRequests:
			return nil, nil, ErrRateLimit
		default:
			return nil, nil, errAppRead
		}
	}
	const maxPage = 16 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err != nil || len(data) > maxPage || !json.Valid(data) || bytes.Contains(data, []byte(bearer)) {
		return nil, nil, errAppRead
	}
	return data, resp.Header, nil
}

func (a *installationApp) installationPath() string {
	return "/app/installations/" + strconv.FormatInt(a.installation, 10)
}

func (a *installationApp) installationOwner(ctx context.Context) (string, error) {
	jwt, err := a.jwt()
	if err != nil {
		return "", err
	}
	data, _, err := a.request(ctx, a.installationPath(), jwt, nil, http.StatusOK)
	if err != nil {
		return "", err
	}
	var result struct {
		ID      int64
		AppID   int64 `json:"app_id"`
		Account struct{ Login string }
		Paused  *time.Time `json:"suspended_at"`
	}
	if json.Unmarshal(data, &result) != nil || result.ID != a.installation || result.AppID != a.id ||
		result.Paused != nil || !ownerName.MatchString(result.Account.Login) {
		return "", errAppAuth
	}
	return result.Account.Login, nil
}

// Scope every token to one configured repository. Different repositories can
// refresh independently, while concurrent reads on one repository share a grant.
func (a *installationApp) token(ctx context.Context, repo string) (string, error) {
	value, _ := a.tokens.LoadOrStore(strings.ToLower(repo), &repositoryToken{})
	cached := value.(*repositoryToken)
	cached.mu.Lock()
	defer cached.mu.Unlock()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if cached.value != "" && a.now().Add(5 * time.Minute).Before(cached.expires) {
		return cached.value, nil
	}
	owner, name, _ := strings.Cut(repo, "/")
	login, err := a.installationOwner(ctx)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(owner, login) {
		return "", errAppAuth
	}
	jwt, err := a.jwt()
	if err != nil {
		return "", err
	}
	// qualifiedRepo validated the name against a restricted ASCII alphabet.
	body := fmt.Sprintf(`{"repositories":["%s"],"permissions":{"metadata":"read","vulnerability_alerts":"read"}}`, name)
	data, _, err := a.request(ctx, a.installationPath()+"/access_tokens", jwt, []byte(body), http.StatusCreated)
	if err != nil {
		return "", err
	}
	var grant struct {
		Token        string
		Expires      time.Time `json:"expires_at"`
		Permissions  map[string]string
		Repositories []struct {
			FullName string `json:"full_name"`
		}
	}
	const maxLifetime = 65 * time.Minute
	if json.Unmarshal(data, &grant) != nil || grant.Token == "" || strings.ContainsAny(grant.Token, " \t\r\n") ||
		!grant.Expires.After(a.now().Add(time.Minute)) || grant.Expires.After(a.now().Add(maxLifetime)) ||
		grant.Permissions["vulnerability_alerts"] != "read" || len(grant.Repositories) != 1 ||
		!strings.EqualFold(grant.Repositories[0].FullName, repo) {
		return "", errAppAuth
	}
	for permission, access := range grant.Permissions {
		if access != "read" || (permission != "metadata" && permission != "vulnerability_alerts") {
			return "", errAppAuth
		}
	}
	cached.value, cached.expires = grant.Token, grant.Expires
	return cached.value, nil
}
