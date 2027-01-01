package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestAssetFilterSummary(t *testing.T) {
	pages := map[string]string{}
	for _, account := range []string{
		"demo", "platform-engineering-production",
		strings.Repeat("W", 31), strings.Repeat("W", 32), strings.Repeat("W", 33),
		"全角アカウント本番", "全角アカウント本番環境", strings.Repeat("W", 240),
	} {
		q := store.ConsoleAssetQuery{Limit: 50, Provider: "github", Account: account, Region: "east", Environment: "prod", Criticality: "high", Source: "dependabot"}
		if account == "platform-engineering-production" {
			q.Region = "ap-northeast-1"
		}
		asset := model.Asset{ID: "00000000-0000-4000-8000-000000000001", NativeID: "example/aaa", Type: "repository", Provider: q.Provider, Account: q.Account, Region: q.Region, Environment: q.Environment, Criticality: q.Criticality}
		items := []store.ConsoleAssetItem{{Asset: asset, Findings: 2}}
		data := nativeAssetsPage{Title: "Assets", Query: q, Page: store.ConsoleAssetPage{Items: items, Total: 1, Limit: 50}}
		w := httptest.NewRecorder()
		(&Server{}).renderNativeFindings(w, httptest.NewRequest(http.MethodGet, "/assets", nil), http.StatusOK, "assets.html", data)
		body := w.Body.String()
		_, after, found := strings.Cut(body, "<summary>詳細条件")
		summary, _, _ := strings.Cut(after, "</summary>")
		if !found || !strings.Contains(summary, "6 件適用中") || !strings.Contains(summary, "asset-applied") || !strings.Contains(summary, "Account＝"+account) || !strings.Contains(body, `name="account" value="`+account+`"`) {
			t.Errorf("account length %d: expected compact summary and full applied account, got %q", len(account), summary)
		}
		if !strings.Contains(body, `<td class="asset-provider-scope">`) {
			t.Errorf("account length %d: missing responsive provider cell", len(account))
		}
		pages[account] = body
	}
	if os.Getenv("DEVSECOPS_ASSET_BROWSER") != "1" {
		return
	}
	payload, err := json.Marshal(pages)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/asset-filter-summary.mjs")
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
}
