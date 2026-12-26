package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

var findingID = regexp.MustCompile("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

// ReadFindings reads one page or one detail through the running console's scoped API.
func (c *Client) ReadFindings(ctx context.Context, id string, filters url.Values, out io.Writer) error {
	path := "/api/v1/findings"
	if id != "" {
		if !findingID.MatchString(id) || len(filters) > 0 {
			return errors.New("詳細取得には一覧条件を外し、Finding IDをUUIDで指定してください")
		}
		path += "/" + id
	} else if len(filters) > 0 {
		path += "?" + filters.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return errors.New("取得先URLが不正です")
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return errors.New("指摘を取得できません。本体の起動と接続先を確認してください")
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusBadRequest:
		return errors.New("一覧条件が不正です。findings --help を確認してください")
	case http.StatusNotFound:
		return errors.New("指定した指摘またはAPIが見つかりません")
	default:
		return fmt.Errorf("指摘の取得に失敗しました（HTTP %d）", res.StatusCode)
	}
	const maxBytes = 32 << 20
	invalid := errors.New("指摘APIの応答が不正です")
	kind, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		return invalid
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return errors.New("応答を読み取れないか32MiBを超えています。一覧は --limit を小さくしてください")
	}
	enc := json.NewEncoder(out)
	if id != "" {
		var detail store.FindingDetail
		if json.Unmarshal(data, &detail) != nil || !strings.EqualFold(detail.Finding.ID, id) || detail.Asset.ID == "" || detail.Asset.ID != detail.Finding.AssetID {
			return invalid
		}
		return enc.Encode(detail)
	}
	var page store.FindingPage
	if json.Unmarshal(data, &page) != nil || page.Items == nil || page.Total < len(page.Items) || page.Limit < 1 || len(page.Items) > page.Limit {
		return invalid
	}
	return enc.Encode(page)
}
