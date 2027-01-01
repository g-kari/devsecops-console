package summary

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const usage = `ai models --provider saved|managed-1...managed-8|hermes|compatible|compatible-2...compatible-8
ai generate --provider saved|managed-1...managed-8|hermes|compatible|compatible-2...compatible-8 --model <id> --public < public.json
saved と managed-1...managed-8 はそれぞれの端末保存モデルを使用します（--model 省略可）。公開情報のみを対象とし、出典の URL はローカルに保持します。手順は docs/ai-summary.md を参照してください。`

// Run executes only the requested operation. Neither command persists any
// settings, and generation requires an explicit declaration of public input.
func Run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	return run(ctx, args, in, out, os.Getenv, newHTTPClient())
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer, getenv func(string) string, httpClient requester) error {
	return runWithVault(ctx, args, in, out, getenv, httpClient, SystemVault())
}

func runWithVault(ctx context.Context, args []string, in io.Reader, out io.Writer, getenv func(string) string, httpClient requester, v Vault) error {
	return runWithVaultAndManaged(ctx, args, in, out, getenv, httpClient, v, newManagedVault(v, httpClient))
}

func runWithVaultAndManaged(ctx context.Context, args []string, in io.Reader, out io.Writer, getenv func(string) string, httpClient requester, v Vault, managed *ManagedVault) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(out, usage)
		return err
	}
	if args[0] != "models" && args[0] != "generate" {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("ai", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	provider := fs.String("provider", "", "接続先")
	model := fs.String("model", "", "生成モデル")
	public := fs.Bool("public", false, "公開原文の送信を確認")
	asJSON := fs.Bool("json", false, "JSON 形式で出力")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return errors.New(usage)
	}
	var c client
	var err error
	if *provider == "saved" {
		var info SavedInfo
		info, c, err = v.load(httpClient)
		if args[0] == "generate" && *model == "" {
			*model = info.Model
		}
	} else if validManagedID(*provider) {
		if args[0] == "generate" && !*public {
			return errors.New("公開情報だけを送ることを確認して --public を指定してください")
		}
		if args[0] == "models" && (*public || *model != "") {
			return errors.New(usage)
		}
		var info SavedInfo
		info, c, err = managed.loadForCLI(*provider, httpClient)
		if args[0] == "generate" && *model == "" {
			*model = info.Model
		}
	} else {
		c, err = connection(*provider, getenv, httpClient)
	}
	if err != nil {
		return err
	}
	if args[0] == "models" {
		if *public || *model != "" {
			return errors.New(usage)
		}
		ids, err := c.models(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(out).Encode(ids)
		}
		_, err = fmt.Fprintln(out, strings.Join(ids, "\n"))
		return err
	}
	if !*public || !modelID.MatchString(*model) {
		return errors.New("公開情報だけを送ることを確認して --public と --model を指定してください")
	}
	doc, err := readDocument(in)
	if err != nil {
		return err
	}
	if c.containsKey(doc.Original) || c.containsKey(doc.Version) || c.containsKey(doc.Source) || c.containsKey(doc.Identifier) {
		return errors.New("入力に接続用キーが含まれています")
	}
	ids, err := c.models(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(ids, *model) {
		return errors.New("選択したモデルが一覧にありません。生成は行いません")
	}
	response, used, err := c.generate(ctx, *model, doc.publicText)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if *asJSON {
		return json.NewEncoder(out).Encode(map[string]any{
			"aiGenerated": true, "generatedAt": now, "provider": *provider, "model": used,
			"original": doc.Original, "source": doc.Source, "identifier": doc.Identifier, "version": doc.Version,
			"translation": response.Translation, "summary": response.Summary,
		})
	}
	_, err = fmt.Fprintf(out, "出典  %s\n識別子  %s  版  %s\n原文\n%s\n\nAI生成  %s  %s  %s\n和訳\n%s\n\n要約\n%s\n\n対象範囲と否定表現は必ず原文と照合してください。\n",
		doc.Source, doc.Identifier, doc.Version, doc.Original, *provider, used, now, response.Translation, response.Summary)
	return err
}

type publicText struct {
	Original   string `json:"original"`
	Identifier string `json:"identifier,omitempty"`
	Version    string `json:"version,omitempty"`
}

type document struct {
	publicText
	Source string `json:"source"`
}

type answer struct {
	Translation string `json:"translation"`
	Summary     string `json:"summary"`
}

var (
	advisoryID = regexp.MustCompile(`^(?:CVE-[0-9]{4}-[0-9]{4,19}|GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4})$`)
	versionID  = regexp.MustCompile(`^[vV]?[0-9][0-9A-Za-z._+-]{0,79}$`)
	sensitive  = regexp.MustCompile(`(?i)authorization\s*:|bearer\s+\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:password|token|api[_-]?key)\s*[:=]|\b(?:sk-|ghp_|github_pat_|xox[baprs]-)[a-z0-9_-]{12,}`)
)

func plain(s string) bool {
	return strings.TrimSpace(s) != "" && !sensitive.MatchString(s) && strings.IndexFunc(s, func(r rune) bool {
		return (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.Is(unicode.Cf, r)
	}) < 0
}

func readDocument(in io.Reader) (document, error) {
	const maxInput = 16 << 10
	data, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil || len(data) > maxInput || !utf8.Valid(data) {
		return document{}, errors.New("公開資料は UTF-8 の JSON で 16 KiB 以下にしてください")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc document
	if dec.Decode(&doc) != nil || dec.Decode(&struct{}{}) != io.EOF || !plain(doc.Original) ||
		(doc.Identifier != "" && !advisoryID.MatchString(doc.Identifier)) ||
		(doc.Version != "" && !versionID.MatchString(doc.Version)) {
		return document{}, errors.New("公開原文・出典と任意の CVE/GHSA 番号・版だけを指定してください。ログや認証情報は入力できません")
	}
	u, err := url.Parse(doc.Source)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(doc.Source, "?#\n\t") || !plain(doc.Source) {
		return document{}, errors.New("出典には認証情報やクエリを含まない公開 HTTPS URL が必要です")
	}
	return doc, nil
}

var (
	reference = regexp.MustCompile(`(?i)CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|v?[0-9]+(?:\.[0-9]+)+(?:[-+][0-9a-z]+(?:[.-][0-9a-z]+)*)?`)
	uncertain = regexp.MustCompile(`(?i)\b(?:unknown|unclear|unconfirmed|unverified|uncertain|undetermined|not (?:yet )?(?:confirmed|known|verified|determined))\b|不明|未確認|未検証|未確定|確認できていない|確認されていません|確認されていない|判明していない`)
	negative  = regexp.MustCompile(`(?i)\b(?:no|not|never|without|cannot|unaffected)\b|n['’]t\b|ない|なく|なし|無し|ません|対象外|影響せず|含まれず|該当せず|非該当`)
)

func references(s string) map[string]bool {
	ids := make(map[string]bool)
	for _, id := range reference.FindAllString(s, -1) {
		ids[id] = true
	}
	return ids
}

// consistent catches common omissions and identifier changes. Presence checks
// cannot prove that a qualifier still applies to the same clause.
func (p publicText) consistent(text string) bool {
	if !plain(text) || !strings.Contains(text, p.Identifier) || !strings.Contains(text, p.Version) ||
		!maps.Equal(references(p.Original+" "+p.Identifier+" "+p.Version), references(text)) {
		return false
	}
	if uncertain.MatchString(p.Original) != uncertain.MatchString(text) {
		return false
	}
	return negative.MatchString(uncertain.ReplaceAllString(p.Original, "")) ==
		negative.MatchString(uncertain.ReplaceAllString(text, ""))
}
