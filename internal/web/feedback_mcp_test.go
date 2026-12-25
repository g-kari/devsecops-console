package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const fixtureRequestID = "10000000-0000-4000-8000-000000000001"
const fixtureSchema = `{"type":"object","properties":{"projectId":{"type":"string"},"title":{"type":"string"},"description":{"anyOf":[{"type":"string"},{"type":"string","const":""}]},"priority":{"type":"string","enum":["low","medium","high"]}},"required":["projectId","title"]}`

type feedbackMCPFixture struct {
	methods  []string
	received SeederCreateRequest
	listMode string
	callMode string
}

func (f *feedbackMCPFixture) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer fixture-token" {
			t.Errorf("unexpected token header present=%v", got != "")
			w.WriteHeader(401)
			return
		}
		if r.Method != "POST" {
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(405)
			return
		}
		var req struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		f.methods = append(f.methods, req.Method)
		if req.Method != "initialize" && (r.Header.Get("Mcp-Session-Id") != "fixture-session" || r.Header.Get("MCP-Protocol-Version") != "2025-11-25") {
			t.Error("missing negotiated protocol/session header")
		}
		w.Header().Set("Content-Type", "application/json")
		var result string
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "fixture-session")
			result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"seeder","version":"test"}}`
		case "notifications/initialized":
			w.WriteHeader(202)
			return
		case "tools/list":
			switch f.listMode {
			case "missing":
				result = `{"tools":[]}`
			case "wrong-schema":
				result = `{"tools":[{"name":"create-request","inputSchema":{"type":"object"}}]}`
			case "unauthorized":
				w.WriteHeader(401)
				return
			default:
				result = `{"tools":[{"name":"create-request","inputSchema":` + fixtureSchema + `}]}`
			}
		case "tools/call":
			var p struct {
				Name      string              `json:"name"`
				Arguments SeederCreateRequest `json:"arguments"`
			}
			if json.Unmarshal(req.Params, &p) != nil || p.Name != "create-request" {
				t.Error("unexpected tool")
				w.WriteHeader(400)
				return
			}
			f.received = p.Arguments
			switch f.callMode {
			case "unknown":
				w.WriteHeader(503)
				return
			case "tool-error":
				result = `{"isError":true,"content":[{"type":"text","text":"private fixture"}]}`
			case "sse":
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprintf(w, "id: evt-1\ndata: \n\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"structuredContent\":{\"requestId\":\"%s\"}}}\n\n", req.ID, fixtureRequestID)
				return
			default:
				inner, _ := json.Marshal(map[string]string{"requestId": fixtureRequestID})
				payload, _ := json.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": string(inner)}}})
				result = string(payload)
			}
		default:
			t.Errorf("unexpected method %s", req.Method)
			w.WriteHeader(400)
			return
		}
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
	}
}
func newFeedbackMCPFixture(t *testing.T, f *feedbackMCPFixture) *seederMCPClient {
	server := httptest.NewTLSServer(f.handler(t))
	t.Cleanup(server.Close)
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &seederMCPClient{endpoint: server.URL, token: func() string { return "fixture-token" }, http: client}
}
func TestSeederMCPReadinessAndOneExplicitWrite(t *testing.T) {
	for _, mode := range []string{"json", "sse"} {
		t.Run(mode, func(t *testing.T) {
			f := &feedbackMCPFixture{callMode: mode}
			c := newFeedbackMCPFixture(t, f)
			if err := c.CheckRequestCapability(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(f.methods, []string{"initialize", "notifications/initialized", "tools/list"}) {
				t.Fatalf("preview performed wrong calls %v", f.methods)
			}
			want := SeederCreateRequest{ProjectID: "project-fixture", Title: "評価", Description: "本文だけ", Priority: "medium"}
			id, err := c.CreateRequest(context.Background(), want)
			if err != nil || id != fixtureRequestID || f.received != want {
				t.Fatalf("create result %q %v %#v", id, err, f.received)
			}
			if !reflect.DeepEqual(f.methods, []string{"initialize", "notifications/initialized", "tools/list", "initialize", "notifications/initialized", "tools/list", "tools/call"}) {
				t.Fatalf("unexpected sequence %v", f.methods)
			}
		})
	}
}
func TestSeederMCPRefusesUnavailableOrChangedSchema(t *testing.T) {
	for _, mode := range []string{"missing", "wrong-schema", "unauthorized"} {
		t.Run(mode, func(t *testing.T) {
			f := &feedbackMCPFixture{listMode: mode}
			c := newFeedbackMCPFixture(t, f)
			if id, err := c.CreateRequest(context.Background(), SeederCreateRequest{}); err != errSeederCapability || id != "" {
				t.Fatalf("failed closed: %q %v", id, err)
			}
			if !reflect.DeepEqual(f.methods, []string{"initialize", "notifications/initialized", "tools/list"}) {
				t.Fatalf("write attempted: %v", f.methods)
			}
		})
	}
}
func TestSeederMCPDoesNotRetryUncertainCreate(t *testing.T) {
	for _, mode := range []string{"unknown", "tool-error"} {
		t.Run(mode, func(t *testing.T) {
			f := &feedbackMCPFixture{callMode: mode}
			c := newFeedbackMCPFixture(t, f)
			if id, err := c.CreateRequest(context.Background(), SeederCreateRequest{}); err != errSeederResponse || id != "" {
				t.Fatalf("uncertain response: %q %v", id, err)
			}
			if !reflect.DeepEqual(f.methods, []string{"initialize", "notifications/initialized", "tools/list", "tools/call"}) {
				t.Fatalf("unexpected retry: %v", f.methods)
			}
		})
	}
}
func TestSeederMCPConfigurationExplicitAndFixedEndpoint(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	t.Setenv("DEVSECOPS_SEEDER_FEEDBACK_ENABLED", "")
	if err := s.ConfigureSeederFeedbackFromEnvironment(); err != nil || s.feedback.sender != nil {
		t.Fatal("default must remain disabled")
	}
	t.Setenv("DEVSECOPS_SEEDER_FEEDBACK_ENABLED", "1")
	if err := s.ConfigureSeederFeedbackFromEnvironment(); err == nil {
		t.Fatal("all-interface bind accepted")
	}
	s.address = "127.0.0.1:0"
	t.Setenv("DEVSECOPS_SEEDER_FEEDBACK_PROJECT_ID", "fixture-id")
	t.Setenv("DEVSECOPS_SEEDER_FEEDBACK_PROJECT_NAME", "fixture name")
	t.Setenv(seederMCPTokenEnv, "")
	if err := s.ConfigureSeederFeedbackFromEnvironment(); err == nil || s.feedback.sender != nil {
		t.Fatal("missing credential accepted")
	}
	t.Setenv(seederMCPTokenEnv, "fixture-token")
	if err := s.ConfigureSeederFeedbackFromEnvironment(); err != nil {
		t.Fatal(err)
	}
	sender := s.feedback.sender.(*seederFeedbackSender)
	client := sender.client.(*seederMCPClient)
	if client.endpoint != seederMCPEndpoint || sender.projectID != "fixture-id" || s.feedback.destination != "fixture name (fixture-id)" {
		t.Fatal("fixed configured endpoint and project expected")
	}
	if !s.feedback.localOnly {
		t.Fatal("local route guard missing")
	}
	if client.http.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("redirect not disabled")
	}
}

func TestSeederMCPPreviewAndExplicitConfirmThroughUI(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	fixture := &feedbackMCPFixture{}
	client := newFeedbackMCPFixture(t, fixture)
	sender, err := NewSeederFeedbackSender(client, "fixture-project")
	if err != nil {
		t.Fatal(err)
	}
	s.SetFeedbackSender(sender, "fixture-project")
	h := s.Handler()
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest("GET", "/feedback", nil))
	if len(fixture.methods) != 0 {
		t.Fatal("GET contacted provider")
	}
	var cookie *http.Cookie
	for _, v := range get.Result().Cookies() {
		if v.Name == "csrf_token" {
			cookie = v
		}
	}
	if cookie == nil {
		t.Fatal("CSRF cookie missing")
	}
	post := func(v url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/feedback", strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	form := url.Values{"csrf_token": {cookie.Value}, "category": {"ux"}, "rating": {"5"}, "title": {"fixture title"}, "description": {"fixture text"}}
	fixture.listMode = "missing"
	w := post(form)
	if w.Code != 503 || strings.Contains(w.Body.String(), `name="request_id"`) || strings.Contains(w.Body.String(), "上の内容をSeederに送信") {
		t.Fatalf("preview should fail closed %d", w.Code)
	}
	fixture.listMode = ""
	fixture.methods = nil
	w = post(form)
	if w.Code != 200 || !reflect.DeepEqual(fixture.methods, []string{"initialize", "notifications/initialized", "tools/list"}) {
		t.Fatalf("preview failed or unexpectedly wrote %d %v", w.Code, fixture.methods)
	}
	match := regexp.MustCompile(`name="request_id" value="([a-f0-9]{32})"`).FindStringSubmatch(w.Body.String())
	if len(match) != 2 {
		t.Fatal("missing confirmation")
	}
	fixture.methods = nil
	w = post(url.Values{"csrf_token": {cookie.Value}, "confirm": {"yes"}, "request_id": {match[1]}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), fixtureRequestID) || !reflect.DeepEqual(fixture.methods, []string{"initialize", "notifications/initialized", "tools/list", "tools/call"}) {
		t.Fatalf("confirmed write failed %d %v", w.Code, fixture.methods)
	}
	if fixture.received.ProjectID != "fixture-project" || fixture.received.Title != "fixture title" || !strings.Contains(fixture.received.Description, "fixture text") {
		t.Fatalf("unexpected submitted fields %#v", fixture.received)
	}
}

func TestSeederMCPFeedbackRejectsNonlocalHostAndPeers(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	s.feedback.localOnly = true
	h := s.Handler()
	for _, fixture := range []struct {
		host, peer string
		want       int
	}{
		{"127.0.0.1:8999", "127.0.0.1:1111", 200},
		{"localhost:8999", "127.0.0.1:1111", 200},
		{"[::1]:8999", "[::1]:1111", 200},
		{"external.invalid", "127.0.0.1:1111", 403},
		{"127.0.0.1:8999", "192.0.2.9:1111", 403},
	} {
		req := httptest.NewRequest("GET", "/feedback", nil)
		req.Host = fixture.host
		req.RemoteAddr = fixture.peer
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != fixture.want {
			t.Fatalf("host=%q peer=%q status=%d want=%d", fixture.host, fixture.peer, w.Code, fixture.want)
		}
	}
}
