package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestOpenAPIViewAndDownload(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	const path = "/api/v1/openapi.json"
	view := findingsAPIRequest(t, srv, http.MethodGet, path, http.StatusOK)
	assertFindingsJSON(t, view)
	if got := view.Header().Get("Content-Disposition"); got != "" {
		t.Errorf("view disposition = %q, want no attachment", got)
	}
	download := findingsAPIRequest(t, srv, http.MethodGet, path+"?download=1", http.StatusOK)
	assertFindingsJSON(t, download)
	if got := download.Header().Get("Content-Disposition"); got != `attachment; filename="devsecops-read-api.json"` {
		t.Errorf("unexpected download disposition %q", got)
	}
	if !bytes.Equal(view.Body.Bytes(), download.Body.Bytes()) || !bytes.Equal(view.Body.Bytes(), readOpenAPI) {
		t.Error("view and download must both serve the embedded document")
	}
	if got := download.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("download X-Content-Type-Options = %q, want nosniff", got)
	}
	head := findingsAPIRequest(t, srv, http.MethodHead, path, http.StatusOK)
	if head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(view.Body.Len()) {
		t.Error("HEAD should return the document length and no body")
	}

	for _, query := range []string{"download=", "download=0", "download=1&download=1", "url=local", "download=%ZZ"} {
		w := findingsAPIRequest(t, srv, http.MethodGet, path+"?"+query, http.StatusBadRequest)
		assertFindingsJSON(t, w)
		if w.Header().Get("Content-Disposition") != "" || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_query"}` {
			t.Errorf("query %q: expected only an invalid_query error", query)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		findingsAPIRequest(t, srv, method, path, http.StatusMethodNotAllowed)
	}
}

func TestOpenAPIReadContract(t *testing.T) {
	type operation struct {
		Parameters []struct {
			Name     string
			In       string
			Required bool
			Schema   struct {
				Minimum int
				Maximum int
				Default int
			}
		}
		Responses map[string]json.RawMessage
	}
	var doc struct {
		OpenAPI    string
		Paths      map[string]map[string]operation
		Components struct {
			Schemas map[string]struct {
				Properties map[string]json.RawMessage
				Required   []string
			}
		}
	}
	if err := json.Unmarshal(readOpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") || len(doc.Paths) != 3 {
		t.Fatalf("expected three OpenAPI 3.1 paths, got %d paths for %q", len(doc.Paths), doc.OpenAPI)
	}
	for path, params := range map[string][]string{
		"/api/v1/findings":      {"q", "source", "severity", "source_status", "asset_id", "cve", "limit", "offset"},
		"/api/v1/findings/{id}": {"id"},
		"/api/v1/assets":        {"limit", "offset"},
	} {
		methods := doc.Paths[path]
		get, ok := methods["get"]
		if !ok || len(methods) != 1 || get.Responses["200"] == nil || get.Responses["400"] == nil || get.Responses["500"] == nil {
			t.Fatalf("%s: expected GET only with success and error responses", path)
		}
		var names []string
		for _, p := range get.Parameters {
			names = append(names, p.Name)
			if p.Name == "id" {
				if p.In != "path" || !p.Required || get.Responses["404"] == nil {
					t.Errorf("%s: expected required path id and 404 response", path)
				}
			} else if p.In != "query" || p.Required {
				t.Errorf("%s: expected optional query parameter %q", path, p.Name)
			}
			if p.Name == "limit" && (p.Schema.Minimum != 1 || p.Schema.Maximum != findingsAPIMaxLimit || p.Schema.Default != findingsAPIDefaultLimit) {
				t.Errorf("%s: limit schema does not match pagination: %+v", path, p.Schema)
			}
			if p.Name == "offset" && (p.Schema.Minimum != 0 || p.Schema.Maximum != findingsAPIMaxOffset || p.Schema.Default != 0) {
				t.Errorf("%s: offset schema does not match pagination: %+v", path, p.Schema)
			}
		}
		slices.Sort(names)
		slices.Sort(params)
		if !slices.Equal(names, params) {
			t.Errorf("%s: parameters = %v, want %v", path, names, params)
		}
	}

	// Match promoted fields and omitempty on the actual response types.
	for name, response := range map[string]any{
		"FindingPage":                store.FindingPage{},
		"FindingDetail":              store.FindingDetail{},
		"AssetPage":                  store.AssetPage{},
		"Finding":                    store.FindingView{},
		"Asset":                      model.Asset{},
		"Observation":                model.Observation{},
		"Event":                      model.Event{},
		"FindingEnrichment":          model.FindingEnrichment{},
		"SecurityEnrichmentEvidence": model.SecurityEnrichmentEvidence{},
	} {
		schema := doc.Components.Schemas[name]
		count := 0
		for _, field := range reflect.VisibleFields(reflect.TypeOf(response)) {
			key, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			if key == "" || key == "-" {
				continue
			}
			count++
			if _, ok := schema.Properties[key]; !ok {
				t.Errorf("%s: missing property %q", name, key)
			}
			if slices.Contains(schema.Required, key) == strings.Contains(options, "omitempty") {
				t.Errorf("%s: required fields disagree with JSON tag on %q", name, key)
			}
		}
		if len(schema.Properties) != count {
			t.Errorf("%s: got %d properties, want %d", name, len(schema.Properties), count)
		}
	}
}
