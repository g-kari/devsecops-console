// Command preview-waf previews synthetic Cloudflare WAF aggregates from stdin.
// It has no application configuration, database, network or wall-clock dependency.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
)

//go:embed report.html
var reportHTML string

var report = template.Must(template.New("report").Funcs(template.FuncMap{
	"minutes": func(n int) int { return n * 15 },
	"isZero":  func(n int64) bool { return n == 0 },
	"percent": func(n *float64) string { return fmt.Sprintf("%+.1f%%", *n) },
	"status": func(s string) string {
		return map[string]string{"partial": "部分取得", "missing": "欠落", "waiting": "到着待ち", "expired": "保持期限切れ", "failed": "取得失敗", "conflict": "補正値の競合"}[s]
	},
}).Parse(reportHTML))

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(message string, code int) int {
		if _, err := fmt.Fprintln(stderr, "preview-waf:", message); err != nil {
			return 1
		}
		return code
	}
	if len(args) > 1 || len(args) == 1 && args[0] != "--html" {
		return fail("usage: preview-waf [--html] < synthetic.json", 2)
	}
	result, err := adapter.PreviewCloudflareWAF(stdin)
	if err != nil {
		return fail(err.Error(), 1)
	}
	var out bytes.Buffer
	if len(args) == 1 {
		err = report.Execute(&out, result)
	} else {
		err = json.NewEncoder(&out).Encode(result)
	}
	if err != nil {
		return fail("cannot render report", 1)
	}
	if _, err = out.WriteTo(stdout); err != nil {
		return fail("cannot write report", 1)
	}
	return 0
}
