// Package linear implements the narrow GraphQL operations used by the local CLI.
package linear

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const endpoint = "https://api.linear.app/graphql"

var (
	uuidPattern  = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	keyPattern   = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_]{0,31}$`)
	issuePattern = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_]{0,31}-[1-9][0-9]{0,15}$`)
	slugPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}$`)
)

// UUID accepts canonical lowercase identifiers.
func UUID(s string) bool { return uuidPattern.MatchString(s) }

// IssueRef permits a UUID or a human-readable Linear identifier.
func IssueRef(s string) bool { return UUID(s) || issuePattern.MatchString(s) }

// Team holds the stable destination and its display key.
type Team struct {
	ID  string
	Key string
}

// Issue contains only the fields needed for a local reference.
type Issue struct {
	ID         string
	Identifier string
	URL        string
	Team       Team
	State      struct{ Name string }
}

// Link reconstructs a trusted issue URL without the title, query, or fragment.
// Validate again on reads so a stored value can never redirect to another host.
func (i Issue) Link() string {
	u, err := url.Parse(i.URL)
	if err != nil || u.Scheme != "https" || u.Host != "linear.app" || u.User != nil || u.RawPath != "" {
		return ""
	}
	parts := strings.Split(u.Path, "/")
	if len(parts) < 4 || !slugPattern.MatchString(parts[1]) || parts[2] != "issue" || parts[3] != i.Identifier || !issuePattern.MatchString(i.Identifier) {
		return ""
	}
	return "https://linear.app/" + parts[1] + "/issue/" + i.Identifier
}

// Matches checks the remote identity, destination and display fields before use.
func (i Issue) Matches(teamID, ref string) bool {
	return UUID(i.ID) && (ref == i.ID || ref == i.Identifier) && UUID(teamID) && i.Team.ID == teamID &&
		keyPattern.MatchString(i.Team.Key) && strings.HasPrefix(i.Identifier, i.Team.Key+"-") &&
		i.Link() != "" && strings.TrimSpace(i.State.Name) != "" && utf8.RuneCountInString(i.State.Name) <= 100 &&
		strings.IndexFunc(i.State.Name, unicode.IsControl) < 0
}

// Client sends personal API key requests only to the fixed Linear endpoint.
type Client struct {
	key  string
	http *http.Client
}

// New prepares a client without making a request.
func New(key string) (*Client, error) {
	if key == "" || strings.IndexFunc(key, unicode.IsSpace) >= 0 || strings.IndexFunc(key, unicode.IsControl) >= 0 {
		return nil, errors.New("LINEAR_API_KEY に個人用 API キーを設定してください")
	}
	return &Client{key: key, http: &http.Client{
		Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

type response struct {
	Errors []json.RawMessage
	Data   struct {
		Viewer      struct{ ID string }
		Team        Team
		Issue       Issue
		IssueCreate struct {
			Success bool
			Issue   Issue
		}
	}
}

func (c *Client) call(ctx context.Context, query string, vars map[string]any) (response, error) {
	data, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return response{}, fmt.Errorf("prepare Linear request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return response{}, fmt.Errorf("prepare Linear request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.key)
	res, err := c.http.Do(req)
	if err != nil {
		return response{}, errors.New("接続先の Linear と通信できません")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return response{}, fmt.Errorf("応答エラー (Linear HTTP %d)", res.StatusCode)
	}
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var result response
	if err != nil || len(body) > limit || json.Unmarshal(body, &result) != nil || len(result.Errors) != 0 {
		return response{}, errors.New("正常な応答を確認できません。権限と対象を確認してください")
	}
	return result, nil
}

// Destination checks the active account and team before preview and approval.
func (c *Client) Destination(ctx context.Context, team string) (string, Team, error) {
	r, err := c.call(ctx, `query Destination($id: String!) { viewer { id } team(id: $id) { id key } }`, map[string]any{"id": team})
	if err != nil {
		return "", Team{}, err
	}
	if !UUID(r.Data.Viewer.ID) || !UUID(team) || r.Data.Team.ID != team || !keyPattern.MatchString(r.Data.Team.Key) {
		return "", Team{}, errors.New("利用者またはチームを確認できません")
	}
	return r.Data.Viewer.ID, r.Data.Team, nil
}

const issueFields = `{ id identifier url team { id key } state { name } }`

// Lookup fetches a saved UUID or a user-selected issue without mutating it.
func (c *Client) Lookup(ctx context.Context, team, ref string) (string, Issue, error) {
	if !IssueRef(ref) || !UUID(team) {
		return "", Issue{}, errors.New("指定した Issue の参照形式が不正です")
	}
	r, err := c.call(ctx, `query Lookup($id: String!) { viewer { id } issue(id: $id) `+issueFields+` }`, map[string]any{"id": ref})
	if err != nil {
		return "", Issue{}, err
	}
	if !UUID(r.Data.Viewer.ID) || !r.Data.Issue.Matches(team, ref) {
		return "", Issue{}, errors.New("指定したチームの Issue と一致しません")
	}
	return r.Data.Viewer.ID, r.Data.Issue, nil
}

// Create submits exactly one mutation using an already reserved UUID.
func (c *Client) Create(ctx context.Context, team, id, title, description string) (Issue, error) {
	if !UUID(id) || !UUID(team) || id[14] != '4' {
		return Issue{}, errors.New("起票先または予約 ID が不正です")
	}
	input := map[string]string{"id": id, "teamId": team, "title": title, "description": description}
	r, err := c.call(ctx, `mutation Create($input: IssueCreateInput!) { issueCreate(input: $input) { success issue `+issueFields+` } }`, map[string]any{"input": input})
	if err != nil {
		return Issue{}, err
	}
	if !r.Data.IssueCreate.Success || !r.Data.IssueCreate.Issue.Matches(team, id) {
		return Issue{}, errors.New("起票結果を確認できません")
	}
	return r.Data.IssueCreate.Issue, nil
}
