package ghcommand

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// AppBinder narrows an application identity to one configured target.
type AppBinder interface {
	AppRepository(owner, repo string) (Runner, error)
}

// AppRepository binds a single explicit target. Unbound operations, owner-wide
// discovery, release updates and PR changes cannot reach the App transport.
func (c *Context) AppRepository(owner, repo string) (Runner, error) {
	name := owner + "/" + repo
	if _, err := qualifiedRepo(name); err != nil || c.app == nil {
		return nil, ErrAppReadOnly
	}
	return &appRepository{app: c.app, name: name}, nil
}

type appRepository struct {
	app  *installationApp
	name string
}

// Output adapts only the existing monitoring calls. It never executes a
// subprocess, accepts an external URL, evaluates jq or runs arbitrary GraphQL.
func (r *appRepository) Output(ctx context.Context, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := pinGitHub(args); err != nil {
		return nil, ErrAppReadOnly
	}
	out, err := r.read(ctx, args)
	if errors.Is(err, ErrRateLimit) || errors.Is(err, ErrAccess) {
		// Preserve the CLI runner's bounded rate-limit and skip categories.
		return []byte(err.Error()), err
	}
	return out, err
}

func (r *appRepository) call(ctx context.Context, path string, body []byte) ([]byte, http.Header, error) {
	token, err := r.app.token(ctx, r.name)
	if err != nil {
		return nil, nil, err
	}
	data, headers, err := r.app.request(ctx, path, token, body, http.StatusOK)
	if errors.Is(err, errAppAuth) {
		// Never repeat a failed request. A later poll can acquire a fresh grant.
		if value, ok := r.app.tokens.Load(strings.ToLower(r.name)); ok {
			cached := value.(*repositoryToken)
			cached.mu.Lock()
			if cached.value == token {
				cached.value = ""
			}
			cached.mu.Unlock()
		}
	}
	return data, headers, err
}

func (r *appRepository) read(ctx context.Context, args []string) ([]byte, error) {
	base := "/repos/" + r.name
	switch {
	case slices.Equal(args, []string{"api", "rate_limit", "--jq", "[.rate.remaining, .rate.reset] | @tsv"}):
		data, _, err := r.call(ctx, "/rate_limit", nil)
		if err != nil {
			return nil, err
		}
		var result struct {
			Rate *struct{ Remaining, Reset int64 }
		}
		if json.Unmarshal(data, &result) != nil || result.Rate == nil {
			return nil, errAppRead
		}
		return []byte(strconv.FormatInt(result.Rate.Remaining, 10) + "\t" + strconv.FormatInt(result.Rate.Reset, 10)), nil
	case slices.Equal(args, []string{"api", "repos/" + r.name + "/contributors?per_page=100"}):
		data, _, err := r.call(ctx, base+"/contributors?per_page=100", nil)
		return data, err
	case len(args) == 7 && args[0] == "repo" && args[1] == "view" && args[2] == r.name:
		return r.metadata(ctx, base, args[3:])
	case len(args) == 4 && args[0] == "api" && args[1] == "graphql":
		owner, name, _ := strings.Cut(r.name, "/")
		query, err := DependabotUpdatesQuery(owner, name)
		if err != nil || args[3] != "query="+query {
			return nil, ErrAppReadOnly
		}
		body, err := json.Marshal(map[string]string{"query": query})
		if err != nil {
			return nil, errAppRead
		}
		data, _, err := r.call(ctx, "/graphql", body)
		return data, err
	case args[0] == "api" && strings.HasPrefix(args[1], base+"/dependabot/alerts?"):
		endpoint, err := url.Parse(args[1])
		if err != nil || endpoint.Query().Get("state") != "open" {
			return nil, ErrAppReadOnly
		}
		count := slices.Equal(args[2:], []string{"--jq", "length"})
		if !count && !slices.Equal(args[2:], []string{"--paginate"}) {
			return nil, ErrAppReadOnly
		}
		return r.alerts(ctx, endpoint, count)
	default:
		return nil, ErrAppReadOnly
	}
}

func (r *appRepository) metadata(ctx context.Context, base string, args []string) ([]byte, error) {
	var result struct {
		Archived      *bool
		Homepage      string
		DefaultBranch string `json:"default_branch"`
	}
	switch strings.Join(args, " ") {
	case "--json isArchived --jq .isArchived", "--json homepageUrl --jq .homepageUrl", "--json defaultBranchRef --jq .defaultBranchRef.name":
	default:
		return nil, ErrAppReadOnly
	}
	data, _, err := r.call(ctx, base, nil)
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(data, &result) != nil || result.Archived == nil {
		return nil, errAppRead
	}
	switch args[1] {
	case "isArchived":
		return []byte(strconv.FormatBool(*result.Archived)), nil
	case "homepageUrl":
		return []byte(result.Homepage), nil
	default:
		return []byte(result.DefaultBranch), nil
	}
}

func (r *appRepository) alerts(ctx context.Context, endpoint *url.URL, count bool) ([]byte, error) {
	q := endpoint.Query()
	q.Set("per_page", "100")
	all := make([]json.RawMessage, 0)
	seen := make(map[string]bool)
	total := 0
	for range 1000 {
		data, header, err := r.call(ctx, endpoint.Path+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		total += len(data)
		var items []json.RawMessage
		if total > 128<<20 || json.Unmarshal(data, &items) != nil || items == nil {
			return nil, errAppRead
		}
		for _, item := range items {
			var record struct {
				Number int
				State  string
			}
			if json.Unmarshal(item, &record) != nil || record.Number <= 0 || record.State != "open" {
				return nil, errAppRead
			}
		}
		all = append(all, items...)
		next, err := nextAppCursor(header.Values("Link"))
		if err != nil || seen[next] {
			return nil, errAppRead
		}
		if next == "" {
			if count {
				return []byte(strconv.Itoa(len(all))), nil
			}
			return json.Marshal(all)
		}
		seen[next] = true
		q.Set("after", next)
	}
	return nil, errAppRead
}

// Extract only the opaque cursor. GitHub may use a numeric repository URL
// for Link, so rebuild every request with the original owner, repo and filters.
func nextAppCursor(links []string) (string, error) {
	var next string
	for _, link := range links {
		for link != "" {
			raw, rel, ok := strings.Cut(strings.TrimSpace(link), ">;")
			if !ok || !strings.HasPrefix(raw, "<") {
				return "", errAppRead
			}
			rel, link, _ = strings.Cut(strings.TrimSpace(rel), ",")
			rel = strings.TrimSpace(rel)
			switch rel {
			case `rel="prev"`, `rel="first"`, `rel="last"`:
				continue
			case `rel="next"`:
			default:
				return "", errAppRead
			}
			u, err := url.Parse(raw[1:])
			if err != nil || u.Scheme != "https" || u.Host != "api.github.com" || u.User != nil || next != "" {
				return "", errAppRead
			}
			next = u.Query().Get("after")
			if next == "" || len(next) > 4096 {
				return "", errAppRead
			}
		}
	}
	return next, nil
}
