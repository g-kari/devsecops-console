package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/awscollect"
	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type syntheticAWS struct {
	body     []byte
	complete bool
	calls    int
}

func (api *syntheticAWS) ReadPage(_ context.Context, req awscollect.Request) (awscollect.Page, error) {
	api.calls++
	return awscollect.Page{Request: req, Body: api.body, Complete: api.complete}, nil
}

func TestAWSIntegrationDistinguishesMissingFromEmptyAndLinksScopedAssets(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	at := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	view := func(want ...string) string {
		t.Helper()
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/integrations?as_of="+at.Format(time.RFC3339Nano), 200)
		for _, v := range want {
			if !strings.Contains(body, v) {
				t.Errorf("missing %q", v)
			}
		}
		if strings.Contains(body, "private-") || strings.Contains(body, "arn:aws:") {
			t.Fatal("unprojected evidence in UI")
		}
		return body
	}
	view("AWS 収集は既定で無効")
	target := awscollect.Target{Scope: awswire.Scope{Partition: "aws", Account: "123456789012", Region: "us-east-1"}, Source: awscollect.ASFF}
	api := &syntheticAWS{body: []byte(`{"Findings":[]}`)}
	c, err := db.NewAWSCollector(t.Context(), store.AWSCollectionConfig{Enabled: true, Reader: api, Targets: []awscollect.Target{target}, Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	view("未取得", "未着の区間", "最終照合", "次の確認予定")
	if err := c.Reconcile(t.Context()); err == nil {
		t.Fatal("missing complete flag")
	}
	if strings.Contains(view("部分取得", "2026-12-07T12:15:00Z"), "検出 0 件") {
		t.Fatal("gap shown as zero")
	}
	api.complete = true
	at = at.Add(awscollect.Interval)
	if err := c.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	view("完全取得", "検出 0 件", "2026-12-07T12:30:00Z")
	at = at.Add(awscollect.Interval)
	if strings.Contains(view("確認期限超過", "2026-12-07T12:15:00Z 〜 2026-12-07T12:30:00Z"), "検出 0 件") {
		t.Fatal("overdue shown as zero")
	}
	data, err := os.ReadFile(filepath.Join("..", "adapter", "testdata", "aws", "asff-2018-10-08.json"))
	if err != nil {
		t.Fatal(err)
	}
	api.body = []byte(strings.Replace(string(data), `"NextToken": "private-token",`, "", 1))
	if err := c.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := nativeSnapshot(t, db)
	view("検出 1 件", "/assets?provider=aws&amp;account=123456789012&amp;region=us-east-1&amp;source=aws_securityhub_asff")
	arn := "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"
	path := "/assets?provider=aws&q=" + url.QueryEscape(arn)
	body := nativeConsoleRequest(t, srv, http.MethodGet, path, 200)
	if strings.Contains(body, "i-0123456789abcdef0") || !strings.Contains(body, target.AssetKey(arn)) || !strings.Contains(body, "1 件が一致") {
		t.Fatal("ARN not matched by safe digest")
	}
	nativeConsoleRequest(t, srv, http.MethodGet, path+"&region=us-west-2", 400)
	if after := nativeSnapshot(t, db); before != after || api.calls != 3 {
		t.Fatalf("render triggered collection or mutation, calls=%d", api.calls)
	}
}
