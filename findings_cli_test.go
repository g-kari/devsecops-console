package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/web"
)

func TestFindingsCLIReadSaved(t *testing.T) {
	db, err := store.NewWithPath(filepath.Join(t.TempDir(), "synthetic.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	now := time.Now().UTC()
	for i, repo := range []string{"alpha", "beta", "hidden"} {
		_, err := db.SaveObservedWithError(t.Context(), &model.AlertRecord{Alert: model.Alert{
			Owner: "example", Repo: repo, Number: i + 1, State: "open", Severity: model.SeverityHigh,
			CVEID: fmt.Sprintf("CVE-2099-%04d", i+1), PackageName: "package-" + repo, PackageEcosystem: "npm", Summary: "Synthetic " + repo, CreatedAt: now, UpdatedAt: now,
		}, NotifiedAt: now})
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	cfg.Targets = []config.Target{{Owner: "example", Excludes: []string{"hidden"}}}
	handler := web.New(cfg, "", db, nil).Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/api/v1/findings") {
			t.Error("unexpected request")
			w.WriteHeader(400)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	run := func(args ...string) []byte {
		t.Helper()
		var out bytes.Buffer
		if err := runFindingsCLI(t.Context(), append([]string{"--url", srv.URL}, args...), &out); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	var page store.FindingPage
	if err := json.Unmarshal(run("--source", "dependabot", "--source-status", "active", "--severity", "high", "--limit", "1", "--offset", "1"), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || page.Offset != 1 || len(page.Items) != 1 {
		t.Fatalf("page=%+v", page)
	}
	if err := json.Unmarshal(run("--q", "package-alpha", "--cve", "CVE-2099-0001"), &page); err != nil || page.Total != 1 {
		t.Fatalf("filter %v %+v", err, page)
	}
	var detail store.FindingDetail
	if err := json.Unmarshal(run("--id", page.Items[0].ID), &detail); err != nil || detail.Finding.ID != page.Items[0].ID || detail.Asset.NativeID != "example/alpha" {
		t.Fatalf("detail %v %+v", err, detail)
	}
	if !bytes.Contains(run("--q", "hidden"), []byte(`"items":[]`)) {
		t.Error("excluded repository visible")
	}
}

func TestFindingsCLIHelpWriteError(t *testing.T) {
	reader, writer := io.Pipe()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := runFindingsCLI(t.Context(), []string{"--help"}, writer); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("help write error = %v, want closed pipe", err)
	}
}

func TestFindingsCLIErrors(t *testing.T) {
	for _, status := range []int{200, 302, 400, 403, 404, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", "/other")
			if r.URL.Path == "/other" {
				t.Error("followed redirect")
			}
			w.WriteHeader(status)
			if _, err := fmt.Fprint(w, `{"error":"private-marker"}`); err != nil {
				t.Error(err)
			}
		}))
		var out bytes.Buffer
		err := runFindingsCLI(t.Context(), []string{"--url", srv.URL}, &out)
		srv.Close()
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private-marker") {
			t.Fatalf("status %d: %v %s", status, err, out.String())
		}
	}
	for _, args := range [][]string{{"--url", "http://example.invalid"}, {"--id", ""}, {"--id", "../bad"}, {"--id", "00000000-0000-0000-0000-000000000000", "--q", "test"}, {"unexpected"}} {
		var out bytes.Buffer
		if err := runFindingsCLI(t.Context(), args, &out); err == nil || out.Len() != 0 {
			t.Errorf("accepted %v", args)
		}
	}
}
