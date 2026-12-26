package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net/url"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/tui"
)

func runFindingsCLI(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("findings", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	base := flags.String("url", config.Defaults().Web.BrowserURL(), "稼働中のアプリのローカルURL")
	id := flags.String("id", "", "1件の詳細を表示するFinding ID（一覧条件と併用不可）")
	flags.String("q", "", "検索語")
	flags.String("source", "", "検出元（例 dependabot）")
	flags.String("severity", "", "critical / high / medium / low / unknown")
	flags.String("source-status", "", "active / resolved / suppressed / unknown")
	flags.String("asset-id", "", "資産ID")
	flags.String("cve", "", "CVE番号")
	flags.Uint("limit", 50, "1ページの件数（1～200）")
	flags.Uint("offset", 0, "先頭から読み飛ばす件数（最大1000000）")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		var help strings.Builder
		help.WriteString("dependabot-alert-notice findings [一覧条件 | --id ID] [--url URL]\n保存済みの指摘をJSONで取得します。\n")
		flags.SetOutput(&help)
		flags.PrintDefaults()
		_, err := io.WriteString(out, help.String())
		return err
	} else if err != nil || flags.NArg() != 0 {
		return errors.New("引数が不正です。findings --help を確認してください")
	}
	q := url.Values{}
	flags.Visit(func(f *flag.Flag) {
		if f.Name != "url" {
			q.Set(strings.ReplaceAll(f.Name, "-", "_"), f.Value.String())
		}
	})
	if q.Has("id") && *id == "" {
		return errors.New("指摘のIDが空です")
	}
	q.Del("id")
	client, err := tui.NewClient(*base)
	if err != nil {
		return errors.New("接続先は http://127.0.0.1:ポート 等のローカルURLを指定してください")
	}
	return client.ReadFindings(ctx, *id, q, out)
}
