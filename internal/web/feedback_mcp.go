package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

const seederMCPEndpoint = "https://seeder-mcp.0g0.xyz/mcp"
const seederMCPTokenEnv = "DEVSECOPS_SEEDER_FEEDBACK_ACCESS_TOKEN"

var (
	errSeederCapability = errors.New("seeder request capability not confirmed")
	errSeederResponse   = errors.New("seeder request result unconfirmed")
	seederReference     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// ConfigureSeederFeedbackFromEnvironment opts into the fixed approved MCP
// endpoint, using an existing access token provided in the process environment.
// It performs no I/O, logs no credentials, and never acquires or refreshes tokens.
func (s *Server) ConfigureSeederFeedbackFromEnvironment() error {
	if os.Getenv("DEVSECOPS_SEEDER_FEEDBACK_ENABLED") != "1" {
		return nil
	}
	// Existing unauthenticated console may bind all interfaces. External
	// submission using one process credential is allowed only on a deliberately
	// loopback-bound local listener; protected remote access remains unmapped.
	host, _, err := net.SplitHostPort(s.address)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errSeederCapability
	}
	project := strings.TrimSpace(os.Getenv("DEVSECOPS_SEEDER_FEEDBACK_PROJECT_ID"))
	label := strings.TrimSpace(os.Getenv("DEVSECOPS_SEEDER_FEEDBACK_PROJECT_NAME"))
	if project == "" || len(project) > 128 || label == "" || len(label) > 256 || !validSeederToken(os.Getenv(seederMCPTokenEnv)) {
		return errSeederCapability
	}
	client := &seederMCPClient{endpoint: seederMCPEndpoint, token: func() string { return os.Getenv(seederMCPTokenEnv) }, http: &http.Client{
		Timeout:       8 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: false},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	sender, err := NewSeederFeedbackSender(client, project)
	if err != nil {
		return errSeederCapability
	}
	s.SetFeedbackSender(sender, label+" ("+project+")")
	s.feedback.mu.Lock()
	s.feedback.localOnly = true
	s.feedback.mu.Unlock()
	return nil
}
func validSeederToken(token string) bool {
	if token == "" || len(token) > 16384 {
		return false
	}
	for _, c := range token {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

type seederMCPClient struct {
	endpoint string
	token    func() string
	http     *http.Client
}
type seederMCPSession struct {
	client             *seederMCPClient
	token, version, id string
	next               int
}
type seederRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
	Method  string          `json:"method"`
}

func (c *seederMCPClient) session(ctx context.Context) (*seederMCPSession, error) {
	token := c.token()
	if !validSeederToken(token) {
		return nil, errSeederCapability
	}
	s := &seederMCPSession{client: c, token: token}
	init := struct {
		Version      string         `json:"protocolVersion"`
		Capabilities map[string]any `json:"capabilities"`
	}{}
	raw, err := s.call(ctx, "initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "devsecops-feedback", "version": "1.0.0"}})
	if err != nil || json.Unmarshal(raw, &init) != nil || (init.Version != "2025-11-25" && init.Version != "2025-06-18") || init.Capabilities["tools"] == nil {
		return nil, errSeederCapability
	}
	s.version = init.Version
	if _, err := s.post(ctx, 0, "notifications/initialized", nil); err != nil {
		return nil, errSeederCapability
	}
	return s, nil
}
func (s *seederMCPSession) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	s.next++
	return s.post(ctx, s.next, method, params)
}
func (s *seederMCPSession) post(ctx context.Context, id int, method string, params any) (json.RawMessage, error) {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != 0 {
		msg["id"] = id
	}
	if params != nil {
		msg["params"] = params
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return nil, errSeederResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.client.endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, errSeederResponse
	}
	// Do not make this request replayable by the HTTP transport.
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	if s.version != "" {
		req.Header.Set("MCP-Protocol-Version", s.version)
	}
	if s.id != "" {
		req.Header.Set("Mcp-Session-Id", s.id)
	}
	resp, err := s.client.http.Do(req)
	if err != nil {
		return nil, errSeederResponse
	}
	defer func() { _ = resp.Body.Close() }()
	if method == "initialize" {
		sid := resp.Header.Get("Mcp-Session-Id")
		if sid != "" {
			if len(sid) > 256 || !validSeederToken(sid) {
				return nil, errSeederResponse
			}
			s.id = sid
		}
	}
	if id == 0 {
		if resp.StatusCode != 202 {
			return nil, errSeederResponse
		}
		return nil, nil
	}
	if resp.StatusCode != 200 {
		return nil, errSeederResponse
	}
	ct, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, errSeederResponse
	}
	var raw json.RawMessage
	switch ct {
	case "application/json":
		payload, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if err != nil || len(payload) > 1<<20 {
			return nil, errSeederResponse
		}
		raw = payload
	case "text/event-stream":
		raw, err = readSeederSSE(resp.Body, id)
		if err != nil {
			return nil, errSeederResponse
		}
	default:
		return nil, errSeederResponse
	}
	var r seederRPCResponse
	if json.Unmarshal(raw, &r) != nil || r.JSONRPC != "2.0" || r.ID != id || r.Method != "" || len(r.Error) > 0 || len(r.Result) == 0 || string(r.Result) == "null" {
		return nil, errSeederResponse
	}
	return r.Result, nil
}

// Deliberately no reconnection/resume or unsolicited request handling. A
// truncated stream after create-request is an uncertain write, never replayed.
func readSeederSSE(body io.Reader, id int) (json.RawMessage, error) {
	reader := bufio.NewScanner(io.LimitReader(body, 1<<20))
	reader.Buffer(make([]byte, 4096), 1<<20)
	var data []string
	for reader.Scan() {
		line := reader.Text()
		if line == "" {
			if len(data) == 0 {
				continue
			}
			raw := json.RawMessage(strings.Join(data, "\n"))
			data = nil
			if len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
			var r seederRPCResponse
			if json.Unmarshal(raw, &r) != nil {
				return nil, errSeederResponse
			}
			if r.Method != "" {
				return nil, errSeederResponse
			}
			if r.ID == id {
				return raw, nil
			}
			return nil, errSeederResponse
		}
		if strings.HasPrefix(line, "data:") {
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	return nil, errSeederResponse
}

type seederStringSchema struct {
	Type   string               `json:"type"`
	Enum   []string             `json:"enum"`
	Const  json.RawMessage      `json:"const"`
	AnyOf  []seederStringSchema `json:"anyOf"`
	Header json.RawMessage      `json:"x-mcp-header"`
}
type seederToolSchema struct {
	Type       string                        `json:"type"`
	Properties map[string]seederStringSchema `json:"properties"`
	Required   []string                      `json:"required"`
}

// Seeder's optionalText is a string/empty-string union. Accept only the
// compatible shape, not arbitrary alternate types or header annotations.
func validSeederDescription(p seederStringSchema) bool {
	if len(p.Header) > 0 {
		return false
	}
	if p.Type == "string" && len(p.AnyOf) == 0 && len(p.Const) == 0 && len(p.Enum) == 0 {
		return true
	}
	if p.Type != "" || len(p.AnyOf) != 2 {
		return false
	}
	unrestricted, empty := false, false
	for _, option := range p.AnyOf {
		if len(option.Header) > 0 || len(option.AnyOf) > 0 || len(option.Enum) > 0 {
			return false
		}
		if option.Type == "string" && len(option.Const) == 0 {
			unrestricted = true
			continue
		}
		if (option.Type == "string" || option.Type == "") && string(option.Const) == `""` {
			empty = true
			continue
		}
		return false
	}
	return unrestricted && empty
}
func validSeederRequestSchema(schema seederToolSchema) bool {
	if schema.Type != "object" {
		return false
	}
	for _, key := range []string{"projectId", "title", "description", "priority"} {
		p, ok := schema.Properties[key]
		if !ok || len(p.Header) > 0 {
			return false
		}
		if key == "description" {
			if !validSeederDescription(p) {
				return false
			}
			continue
		}
		if p.Type != "string" || len(p.AnyOf) > 0 || len(p.Const) > 0 {
			return false
		}
		if key == "priority" {
			medium := false
			for _, value := range p.Enum {
				medium = medium || value == "medium"
			}
			if !medium {
				return false
			}
		}
	}
	project, title := false, false
	for _, key := range schema.Required {
		switch key {
		case "projectId":
			project = true
		case "title":
			title = true
		case "description", "priority":
		default:
			return false
		}
	}
	return project && title
}
func (s *seederMCPSession) check(ctx context.Context) error {
	cursor := ""
	matched := false
	seen := map[string]bool{}
	for page := 0; page < 8; page++ {
		params := map[string]string{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := s.call(ctx, "tools/list", params)
		var result struct {
			Tools []struct {
				Name        string           `json:"name"`
				InputSchema seederToolSchema `json:"inputSchema"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err != nil || json.Unmarshal(raw, &result) != nil {
			return errSeederCapability
		}
		for _, tool := range result.Tools {
			if tool.Name == "create-request" {
				if matched || !validSeederRequestSchema(tool.InputSchema) {
					return errSeederCapability
				}
				matched = true
			}
		}
		if result.NextCursor == "" {
			if matched {
				return nil
			}
			return errSeederCapability
		}
		if seen[result.NextCursor] || len(result.NextCursor) > 1024 {
			return errSeederCapability
		}
		cursor = result.NextCursor
		seen[cursor] = true
	}
	return errSeederCapability
}
func (c *seederMCPClient) CheckRequestCapability(ctx context.Context) error {
	session, err := c.session(ctx)
	if err != nil {
		return errSeederCapability
	}
	return session.check(ctx)
}
func (c *seederMCPClient) CreateRequest(ctx context.Context, p SeederCreateRequest) (string, error) {
	session, err := c.session(ctx)
	if err != nil {
		return "", errSeederCapability
	}
	if err = session.check(ctx); err != nil {
		return "", errSeederCapability
	}
	raw, err := session.call(ctx, "tools/call", map[string]any{"name": "create-request", "arguments": p})
	if err != nil {
		return "", errSeederResponse
	}
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
	}
	if json.Unmarshal(raw, &result) != nil || result.IsError {
		return "", errSeederResponse
	}
	if len(result.StructuredContent) != 0 && string(result.StructuredContent) != "null" {
		raw = result.StructuredContent
	} else {
		if len(result.Content) != 1 || result.Content[0].Type != "text" {
			return "", errSeederResponse
		}
		raw = json.RawMessage(result.Content[0].Text)
	}
	var receipt struct {
		RequestID string `json:"requestId"`
	}
	if json.Unmarshal(raw, &receipt) != nil || !seederReference.MatchString(receipt.RequestID) {
		return "", errSeederResponse
	}
	return receipt.RequestID, nil
}
