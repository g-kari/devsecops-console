package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/ghcommand"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// SkipError はDependabot未有効・権限なし等でアラート取得をスキップする場合のエラー型
type SkipError struct {
	Owner  string
	Repo   string
	Reason string
}

func (e *SkipError) Error() string {
	return fmt.Sprintf("Dependabotアラートスキップ (%s/%s): %s", e.Owner, e.Repo, e.Reason)
}

type Client interface {
	FetchAlerts(ctx context.Context, target config.Target) ([]model.Alert, error)
	FindDependabotPR(ctx context.Context, owner, repo, pkgName string) (int, error)
}

// FetchResult carries completeness information so callers never infer
// resolution from a filtered or partial response.
type FetchResult struct {
	Alerts        []model.Alert
	CompleteRepos []string
	SkippedRepos  []string
}

// ResultClient is an optional richer fetch contract kept separate from the
// legacy Client interface for compatibility with existing fakes.
type ResultClient interface {
	FetchAlertsResult(context.Context, config.Target) (FetchResult, error)
}

// ConfigClient binds one detached configuration generation to an operation.
type ConfigClient interface {
	WithConfig(config.Config) (Client, error)
}

// WithConfig returns a client bound to the supplied frozen configuration.
func (c *ghClient) WithConfig(cfg config.Config) (Client, error) {
	clone, err := config.Clone(cfg)
	if err != nil {
		return nil, fmt.Errorf("GitHub取得設定複製失敗: %w", err)
	}
	bound := New(&clone).(*ghClient)
	if bound.runnerErr != nil {
		return nil, bound.runnerErr
	}
	return bound, nil
}

type ghClient struct {
	cfg        *config.Config
	runner     ghcommand.Runner
	runnerErr  error
	runnerOnce sync.Once
}

func New(cfg *config.Config) Client {
	c := &ghClient{cfg: cfg}
	c.initRunner()
	return c
}

// CommandClient exposes the same frozen context for a lookup and its subsequent merge.
type CommandClient interface {
	GitHubRunner() (ghcommand.Runner, error)
}

func (c *ghClient) initRunner() {
	c.runnerOnce.Do(func() {
		if c.runner == nil {
			c.runner, c.runnerErr = ghcommand.New(c.cfg.GhPath, c.cfg.GitHubAuth)
		}
	})
}

// GitHubRunner returns the operation's authentication context without exposing secrets.
func (c *ghClient) GitHubRunner() (ghcommand.Runner, error) {
	c.initRunner()
	return c.runner, c.runnerErr
}

func (c *ghClient) command(ctx context.Context, args ...string) ([]byte, error) {
	runner, err := c.GitHubRunner()
	if err != nil {
		return nil, err
	}
	return runner.Output(ctx, args...)
}

// buildSeverityParam は最低重要度から GitHub API の severity クエリパラメータ文字列を生成する。
// 空文字列を返した場合はパラメータなし（全件取得）を意味する。
func buildSeverityParam(minSeverity string) string {
	switch strings.ToLower(minSeverity) {
	case "critical":
		return "critical"
	case "high":
		return "critical,high"
	case "medium":
		return "critical,high,medium"
	default: // low・空・不明 → フィルタなし
		return ""
	}
}

// isRateLimitMessage は gh コマンドのエラー出力（小文字化済み）がレート制限かを判定する
func isRateLimitMessage(msg string) bool {
	return strings.Contains(msg, "rate limit") || strings.Contains(msg, "secondary rate")
}

// parseContributorLogins はGitHub contributors APIレスポンスからloginリストを抽出する。
// exec.Command から分離することでユニットテストを可能にしている。
func parseContributorLogins(data []byte) []string {
	var items []struct {
		Login string `json:"login"`
	}
	if err := json.Unmarshal(data, &items); err != nil {
		return nil
	}
	logins := make([]string, 0, len(items))
	for _, item := range items {
		if item.Login != "" {
			logins = append(logins, item.Login)
		}
	}
	return logins
}

// fetchContributors はリポジトリのコントリビューターlogin一覧を最大100件返す（貢献数降順）。
// 取得失敗時は nil を返す（致命的エラーとして扱わない）。
func (c *ghClient) fetchContributors(ctx context.Context, owner, repo string) []string {
	out, err := c.command(ctx, "api",
		fmt.Sprintf("repos/%s/%s/contributors?per_page=100", owner, repo),
	)
	if err != nil {
		slog.Warn("コントリビューター取得失敗", "owner", owner, "repo", repo, "error", err)
		return nil
	}
	return parseContributorLogins(out)
}

// fetchContributorsMap はリポジトリセットに対してコントリビューター一覧を並列取得し、
// repo名→loginスライスのマップを返す。
func (c *ghClient) fetchContributorsMap(ctx context.Context, owner string, repoSet map[string]struct{}) map[string][]string {
	const concurrency = 5
	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	result := make(map[string][]string, len(repoSet))
	var wg sync.WaitGroup
	for repo := range repoSet {
		wg.Add(1)
		go func(r string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cs := c.fetchContributors(ctx, owner, r)
			mu.Lock()
			result[r] = cs
			mu.Unlock()
		}(repo)
	}
	wg.Wait()
	return result
}

// isRepoActive はリポジトリが指定された月数以内にpushがあったかを返す
func isRepoActive(pushedAt time.Time, activeMonths int) bool {
	return isRepoActiveAt(pushedAt, activeMonths, time.Now())
}

func isRepoActiveAt(pushedAt time.Time, activeMonths int, now time.Time) bool {
	if activeMonths <= 0 {
		return true // フィルタ無効
	}
	if pushedAt.IsZero() {
		return false // pushedAt不明はスキップ
	}

	// GitHub supplies RFC3339 timestamps. Work in the calendar used by
	// AddDate: if the nominal cutoff month is at least two months before
	// the push month, even month-end normalization cannot reach the push.
	// Otherwise the window is bounded by the calendar distance, so an
	// extremely large configured month count never reaches AddDate.
	localPush := pushedAt.In(now.Location())
	monthsSincePush := (int64(now.Year())-int64(localPush.Year()))*12 + int64(now.Month()) - int64(localPush.Month())
	if int64(activeMonths) > monthsSincePush+1 {
		return true
	}
	cutoff := now.AddDate(0, -activeMonths, 0)
	return pushedAt.After(cutoff)
}

type ghAlert struct {
	Number    int    `json:"number"`
	State     string `json:"state"`
	HTMLURL   string `json:"html_url"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`

	Repository struct {
		Name          string `json:"name"`
		Archived      bool   `json:"archived"`
		DefaultBranch string `json:"default_branch"`
		Homepage      string `json:"homepage"`
	} `json:"repository"`

	Dependency struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		ManifestPath string `json:"manifest_path"`
		Scope        string `json:"scope"`
		Relationship string `json:"relationship"`
	} `json:"dependency"`

	SecurityAdvisory struct {
		GHSAID      string `json:"ghsa_id"`
		CVEID       string `json:"cve_id"`
		Summary     string `json:"summary"`
		Description string `json:"description"`
		Severity    string `json:"severity"`

		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`

		References []struct {
			URL string `json:"url"`
		} `json:"references"`

		CWEs []struct {
			CWEID string `json:"cwe_id"`
			Name  string `json:"name"`
		} `json:"cwes"`

		PublishedAt string `json:"published_at"`
		UpdatedAt   string `json:"updated_at"`

		CVSS struct {
			Score        float64 `json:"score"`
			VectorString string  `json:"vector_string"`
		} `json:"cvss"`

		CVSSSeverities struct {
			V3 struct {
				Score        float64 `json:"score"`
				VectorString string  `json:"vector_string"`
			} `json:"cvss_v3"`
			V4 struct {
				Score        float64 `json:"score"`
				VectorString string  `json:"vector_string"`
			} `json:"cvss_v4"`
		} `json:"cvss_severities"`

		EPSS *struct {
			Percentage float64 `json:"percentage"`
			Percentile float64 `json:"percentile"`
		} `json:"epss"`
	} `json:"security_advisory"`

	SecurityVulnerability struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Severity               string `json:"severity"`
		VulnerableVersionRange string `json:"vulnerable_version_range"`
		FirstPatchedVersion    struct {
			Identifier string `json:"identifier"`
		} `json:"first_patched_version"`
	} `json:"security_vulnerability"`
}

// RateLimitError はGitHub APIのレート制限に達した場合のエラー型
type RateLimitError struct {
	Remaining int
	ResetAt   time.Time
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("GitHub APIレート制限残り %d（リセット: %s）— ポーリングをスキップします",
		e.Remaining, e.ResetAt.Format("15:04:05"))
}

type rateLimitInfo struct {
	Remaining int
	ResetAt   time.Time
}

// checkRateLimit はREST APIの残りリクエスト数とリセット時刻を返す
func (c *ghClient) checkRateLimit(ctx context.Context) (rateLimitInfo, error) {
	out, err := c.command(ctx, "api", "rate_limit", "--jq", "[.rate.remaining, .rate.reset] | @tsv")
	if err != nil {
		if c.cfg.GitHubAuth.Mode == ghcommand.GitHubAppMode {
			return rateLimitInfo{}, err
		}
		return rateLimitInfo{Remaining: 5000}, nil // 取得失敗時は続行
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "\t")
	var remaining, resetUnix int
	_, _ = fmt.Sscanf(parts[0], "%d", &remaining)
	if len(parts) > 1 {
		_, _ = fmt.Sscanf(parts[1], "%d", &resetUnix)
	}
	return rateLimitInfo{
		Remaining: remaining,
		ResetAt:   time.Unix(int64(resetUnix), 0),
	}, nil
}

// fetchHomepage はリポジトリに設定されている公開URL（Settings > Website）を返す。取得失敗時は空文字列。
func (c *ghClient) fetchHomepage(ctx context.Context, owner, repo string) string {
	out, err := c.command(ctx, "repo", "view",
		fmt.Sprintf("%s/%s", owner, repo),
		"--json", "homepageUrl",
		"--jq", ".homepageUrl",
	)
	if err != nil {
		slog.Debug("公開URL取得失敗", "owner", owner, "repo", repo, "error", err)
		return ""
	}
	return strings.TrimSpace(string(out))
}

// fetchDefaultBranch はリポジトリのデフォルトブランチ名を返す。取得失敗時は空文字列。
func (c *ghClient) fetchDefaultBranch(ctx context.Context, owner, repo string) string {
	out, err := c.command(ctx, "repo", "view",
		fmt.Sprintf("%s/%s", owner, repo),
		"--json", "defaultBranchRef",
		"--jq", ".defaultBranchRef.name",
	)
	if err != nil {
		slog.Debug("デフォルトブランチ取得失敗", "owner", owner, "repo", repo, "error", err)
		return ""
	}
	return strings.TrimSpace(string(out))
}

// supplementMetadata は org API で空になった DefaultBranch/Homepage を repoList から補完する。
// 既に値がある場合は上書きしない。
func supplementMetadata(alerts []model.Alert, repoList []repoListItem) {
	branchMap := make(map[string]string, len(repoList))
	homepageMap := make(map[string]string, len(repoList))
	for _, item := range repoList {
		branchMap[item.Name] = item.DefaultBranchRef.Name
		homepageMap[item.Name] = item.HomepageUrl
	}
	for i := range alerts {
		if alerts[i].DefaultBranch == "" {
			alerts[i].DefaultBranch = branchMap[alerts[i].Repo]
		}
		if alerts[i].Homepage == "" {
			alerts[i].Homepage = homepageMap[alerts[i].Repo]
		}
	}
}

// isRepoArchived はリポジトリがアーカイブ済みかを返す。取得失敗時は false（続行）。
func (c *ghClient) isRepoArchived(ctx context.Context, owner, repo string) (bool, error) {
	out, err := c.command(ctx, "repo", "view",
		fmt.Sprintf("%s/%s", owner, repo),
		"--json", "isArchived",
		"--jq", ".isArchived",
	)
	if err != nil && c.cfg.GitHubAuth.Mode == ghcommand.GitHubAppMode {
		return false, err
	}
	return err == nil && strings.TrimSpace(string(out)) == "true", nil
}

// repoMetadata はシングルリポジトリ取得パスで並列取得するメタデータをまとめる構造体
type repoMetadata struct {
	branch       string
	homepage     string
	contributors []string
}

// fetchRepoMetadata はデフォルトブランチ・公開URL・コントリビューターを並列取得して返す。
// 各フィールドの取得失敗時はゼロ値を返す（フィールドごとに独立したgoroutineで実行）。
func (c *ghClient) fetchRepoMetadata(ctx context.Context, owner, repo string) repoMetadata {
	var wg sync.WaitGroup
	var meta repoMetadata
	wg.Add(3)
	go func() { defer wg.Done(); meta.branch = c.fetchDefaultBranch(ctx, owner, repo) }()
	go func() { defer wg.Done(); meta.homepage = c.fetchHomepage(ctx, owner, repo) }()
	go func() { defer wg.Done(); meta.contributors = c.fetchContributors(ctx, owner, repo) }()
	wg.Wait()
	return meta
}

func (c *ghClient) FetchAlerts(ctx context.Context, target config.Target) ([]model.Alert, error) {
	result, err := c.FetchAlertsResult(ctx, target)
	return result.Alerts, err
}

// FetchAlertsResult distinguishes skipped repositories from complete empty
// responses so skipped or filtered reads cannot imply resolution.
func (c *ghClient) FetchAlertsResult(ctx context.Context, target config.Target) (FetchResult, error) {
	if c.cfg.GitHubAuth.Mode == ghcommand.GitHubAppMode {
		if target.Repo == "" {
			return FetchResult{}, ghcommand.ErrAppReadOnly
		}
		if target.IsExcluded(target.Repo) {
			return FetchResult{SkippedRepos: []string{target.Owner + "/" + target.Repo}}, nil
		}
		runner, err := c.GitHubRunner()
		if err != nil {
			return FetchResult{}, err
		}
		app, ok := runner.(ghcommand.AppBinder)
		if !ok {
			return FetchResult{}, ghcommand.ErrAppReadOnly
		}
		bound, err := app.AppRepository(target.Owner, target.Repo)
		if err != nil {
			return FetchResult{}, err
		}
		c = &ghClient{cfg: c.cfg, runner: bound}
	}
	// レート制限チェック（残り200未満はスキップ）
	info, err := c.checkRateLimit(ctx)
	if err != nil {
		return FetchResult{}, err
	}
	slog.Debug("レート制限確認", "remaining", info.Remaining, "resetAt", info.ResetAt.Format("15:04:05"))
	if info.Remaining < 200 {
		return FetchResult{}, &RateLimitError{Remaining: info.Remaining, ResetAt: info.ResetAt}
	}

	// リポジトリ指定あり → 直接取得（exclude対象・アーカイブ済みの場合は空を返す）
	if target.Repo != "" {
		scope := target.Owner + "/" + target.Repo
		slog.Info("アラート取得開始（リポジトリ指定）", "owner", target.Owner, "repo", target.Repo)
		if target.IsExcluded(target.Repo) {
			slog.Debug("リポジトリ除外スキップ", "owner", target.Owner, "repo", target.Repo)
			return FetchResult{SkippedRepos: []string{scope}}, nil
		}
		archived, err := c.isRepoArchived(ctx, target.Owner, target.Repo)
		if err != nil {
			return FetchResult{}, err
		}
		if archived {
			slog.Debug("アーカイブリポジトリをスキップ", "owner", target.Owner, "repo", target.Repo)
			return FetchResult{SkippedRepos: []string{scope}}, nil
		}
		alerts, err := c.fetchRepoAlerts(ctx, target.Owner, target.Repo)
		if err != nil {
			return FetchResult{}, err
		}
		if len(alerts) > 0 {
			meta := c.fetchRepoMetadata(ctx, target.Owner, target.Repo)
			for i := range alerts {
				alerts[i].DefaultBranch = meta.branch
				alerts[i].Homepage = meta.homepage
				alerts[i].Contributors = meta.contributors
			}
		}
		result := FetchResult{Alerts: alerts}
		if buildSeverityParam(c.cfg.FetchMinSeverity) == "" {
			result.CompleteRepos = []string{scope}
		}
		return result, nil
	}

	// リポジトリ指定なし → org API を試してダメなら全repoにフォールバック
	slog.Info("アラート取得開始（org全体）", "owner", target.Owner)
	alerts, err := c.fetchOrgAlerts(ctx, target.Owner, target.Excludes)
	if err != nil {
		slog.Debug("org APIが失敗、ユーザーリポジトリにフォールバック", "owner", target.Owner, "error", err)
		alerts, err = c.fetchUserRepoAlerts(ctx, target.Owner, target.Excludes)
	}
	// Owner-scoped reads cannot prove an exhaustive repository inventory.
	return FetchResult{Alerts: alerts}, err
}

func (c *ghClient) fetchOrgAlerts(ctx context.Context, owner string, excludes []string) ([]model.Alert, error) {
	endpoint := fmt.Sprintf("/orgs/%s/dependabot/alerts?state=open&per_page=100", owner)
	if sev := buildSeverityParam(c.cfg.FetchMinSeverity); sev != "" {
		endpoint += "&severity=" + sev
	}
	slog.Info("org APIアラート取得開始", "owner", owner, "fetchMinSeverity", c.cfg.FetchMinSeverity)

	out, err := c.command(ctx, "api", endpoint, "--paginate")
	if err != nil {
		return nil, fmt.Errorf("org API取得失敗: %w", err)
	}

	alerts, err := c.parseAlerts(out, owner, "", excludes)
	if err != nil {
		return nil, err
	}
	slog.Info("org APIアラートパース完了", "owner", owner, "count", len(alerts))

	// リポ一覧を取得してフィルタとメタデータ補完に使用
	// org APIは repository.default_branch / homepage を返すが、空になるケースがあるため repoList でフォールバック補完する
	if len(alerts) > 0 {
		repoList, repoListErr := c.fetchRepoList(ctx, owner)
		if repoListErr != nil {
			slog.Warn("リポ一覧取得失敗（フィルタ・メタデータ補完スキップ）", "owner", owner, "error", repoListErr)
		} else {
			if c.cfg.ActiveMonths > 0 {
				before := len(alerts)
				alerts = filterAlertsByActiveRepos(alerts, repoList, c.cfg.ActiveMonths)
				slog.Info("直近活動フィルタ適用（org）", "owner", owner, "before", before, "after", len(alerts), "activeMonths", c.cfg.ActiveMonths)
			}
			supplementMetadata(alerts, repoList)
		}
	}

	// repoSet を先に構築（enrichUpdateErrors と fetchContributorsMap の両方で使用）
	repoSet := make(map[string]struct{})
	for _, a := range alerts {
		repoSet[a.Repo] = struct{}{}
	}

	// GraphQL補完（UpdateError/PRNumber）とコントリビューター取得を並列実行
	// enrichUpdateErrors は UpdateError/PRNumber フィールドのみ書き込み、
	// fetchContributorsMap は独立した map を返すため data race なし
	var (
		wg         sync.WaitGroup
		contribMap map[string][]string
	)
	wg.Add(2)
	go func() { defer wg.Done(); c.enrichUpdateErrors(ctx, owner, alerts) }()
	go func() { defer wg.Done(); contribMap = c.fetchContributorsMap(ctx, owner, repoSet) }()
	wg.Wait()

	for i := range alerts {
		if cs, ok := contribMap[alerts[i].Repo]; ok {
			alerts[i].Contributors = cs
		}
	}

	slog.Info("org APIアラート取得完了", "owner", owner, "count", len(alerts), "repos", len(repoSet))

	return alerts, nil
}

// fetchRepoList は gh repo list でリポジトリ一覧（名前・アーカイブ状態・pushedAt）を取得する
func (c *ghClient) fetchRepoList(ctx context.Context, owner string) ([]repoListItem, error) {
	out, err := c.command(ctx, "repo", "list", owner,
		"--json", "name,isArchived,pushedAt,defaultBranchRef,homepageUrl",
		"--limit", "1000",
	)
	if err != nil {
		return nil, fmt.Errorf("リポジトリ一覧取得失敗: %w", err)
	}
	var items []repoListItem
	if err := json.Unmarshal(out, &items); err != nil {
		return nil, fmt.Errorf("リポジトリ一覧JSONパース失敗: %w", err)
	}
	slog.Debug("リポジトリ一覧取得", "owner", owner, "count", len(items))
	return items, nil
}

// filterAlertsByActiveRepos は非活動リポジトリ（アーカイブ・pushedAt古い・リポ一覧にない）のアラートを除外する。
// activeMonths=0 のときはフィルタなしで全件返す。
func filterAlertsByActiveRepos(alerts []model.Alert, repoList []repoListItem, activeMonths int) []model.Alert {
	if activeMonths <= 0 {
		return alerts
	}
	activeSet := make(map[string]struct{}, len(repoList))
	for _, r := range repoList {
		if !r.IsArchived && isRepoActive(r.PushedAt, activeMonths) {
			activeSet[r.Name] = struct{}{}
		}
	}
	result := alerts[:0]
	for _, a := range alerts {
		if _, ok := activeSet[a.Repo]; ok {
			result = append(result, a)
		}
	}
	return result
}

// enrichUpdateErrors はアラートをリポジトリ別にグループ化し、各リポジトリのdependabotUpdate情報（エラー + PR番号）を補完する
func (c *ghClient) enrichUpdateErrors(ctx context.Context, owner string, alerts []model.Alert) {
	repoSet := make(map[string]struct{})
	for _, a := range alerts {
		repoSet[a.Repo] = struct{}{}
	}
	if len(repoSet) == 0 {
		return
	}
	slog.Info("GraphQL補完開始（PR番号・エラー情報）", "owner", owner, "repos", len(repoSet))

	done := 0
	for repo := range repoSet {
		info := c.fetchGraphQLUpdates(ctx, owner, repo)
		for i := range alerts {
			if alerts[i].Repo == repo {
				if e, ok := info.Errors[alerts[i].Number]; ok {
					alerts[i].UpdateError = e
				}
				if pr, ok := info.PRNumbers[alerts[i].Number]; ok {
					alerts[i].PRNumber = pr
				}
			}
		}
		done++
		if done%10 == 0 || done == len(repoSet) {
			slog.Info("GraphQL補完進捗", "owner", owner, "done", done, "total", len(repoSet))
		}
	}
	slog.Info("GraphQL補完完了", "owner", owner, "repos", len(repoSet))
}

// repoListItem は `gh repo list --json name,isArchived,pushedAt,defaultBranchRef` の各要素
type repoListItem struct {
	Name             string    `json:"name"`
	IsArchived       bool      `json:"isArchived"`
	PushedAt         time.Time `json:"pushedAt"`
	HomepageUrl      string    `json:"homepageUrl"`
	DefaultBranchRef struct {
		Name string `json:"name"`
	} `json:"defaultBranchRef"`
}

// fetchUserRepoAlerts はユーザーの全リポジトリを列挙して各リポジトリのアラートを取得する
func (c *ghClient) fetchUserRepoAlerts(ctx context.Context, owner string, excludes []string) ([]model.Alert, error) {
	repoItems, err := c.fetchRepoList(ctx, owner)
	if err != nil {
		return nil, err
	}

	excludeSet := make(map[string]struct{}, len(excludes))
	for _, ex := range excludes {
		excludeSet[ex] = struct{}{}
	}

	// リポジトリ名 → デフォルトブランチ名 / 公開URL のマップを作成
	branchMap := make(map[string]string, len(repoItems))
	homepageMap := make(map[string]string, len(repoItems))
	for _, item := range repoItems {
		branchMap[item.Name] = item.DefaultBranchRef.Name
		homepageMap[item.Name] = item.HomepageUrl
	}

	var repos []string
	skippedInactive := 0
	for _, item := range repoItems {
		if item.IsArchived {
			continue
		}
		if _, skip := excludeSet[item.Name]; skip {
			slog.Debug("リポジトリ除外", "owner", owner, "repo", item.Name)
			continue
		}
		if !isRepoActive(item.PushedAt, c.cfg.ActiveMonths) {
			slog.Debug("直近活動なしリポジトリをスキップ",
				"owner", owner, "repo", item.Name, "pushedAt", item.PushedAt, "activeMonths", c.cfg.ActiveMonths)
			skippedInactive++
			continue
		}
		repos = append(repos, item.Name)
	}

	if skippedInactive > 0 {
		slog.Info("直近活動なしリポジトリをスキップ", "owner", owner, "skipped", skippedInactive, "activeMonths", c.cfg.ActiveMonths)
	}
	slog.Info("リポジトリ別アラート取得開始", "owner", owner, "repos", len(repos))

	// GitHub secondary rate limit: 最大100並列。余裕を持って10に制限
	const concurrency = 10
	sem := make(chan struct{}, concurrency)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu           sync.Mutex
		all          []model.Alert
		wg           sync.WaitGroup
		completed    int
		rateLimitErr *RateLimitError
	)
	total := len(repos)
	for _, repo := range repos {
		wg.Add(1)
		go func(repo string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			alerts, err := c.fetchRepoAlerts(ctx, owner, repo)

			// コントリビューター取得（Mutex外で実行してロック競合を最小化）
			var contributors []string
			if err == nil && len(alerts) > 0 {
				contributors = c.fetchContributors(ctx, owner, repo)
			}

			mu.Lock()
			completed++
			done := completed
			if err == nil {
				// per-repo APIはdefault_branch/homepageを返さないのでrepoListItemから補完
				branch := branchMap[repo]
				homepage := homepageMap[repo]
				for i := range alerts {
					if alerts[i].DefaultBranch == "" {
						alerts[i].DefaultBranch = branch
					}
					alerts[i].Homepage = homepage
					alerts[i].Contributors = contributors
				}
				all = append(all, alerts...)
			} else {
				var skipErr *SkipError
				var rlErr *RateLimitError
				if errors.As(err, &rlErr) {
					if rateLimitErr == nil {
						rateLimitErr = rlErr
					}
					cancel() // 残りのgoroutineをキャンセル
				} else if !errors.As(err, &skipErr) {
					slog.Debug("リポジトリのアラート取得スキップ", "repo", repo, "error", err)
				}
			}
			mu.Unlock()

			// 10件ごと、または最後の1件で進捗をログ
			if done%10 == 0 || done == total {
				slog.Info("リポジトリ別アラート取得進捗", "owner", owner, "done", done, "total", total)
			}
		}(repo)
	}
	wg.Wait()

	if rateLimitErr != nil {
		slog.Warn("レート制限によりリポジトリ別取得を中断", "owner", owner, "completed", rateLimitErr.Remaining)
		return nil, rateLimitErr
	}

	slog.Info("アラート取得完了（全リポジトリ）", "owner", owner, "repos", total, "alerts", len(all))
	return all, nil
}

func (c *ghClient) fetchRepoAlerts(ctx context.Context, owner, repo string) ([]model.Alert, error) {
	endpoint := fmt.Sprintf("/repos/%s/%s/dependabot/alerts?state=open&per_page=100", owner, repo)
	if sev := buildSeverityParam(c.cfg.FetchMinSeverity); sev != "" {
		endpoint += "&severity=" + sev
	}
	slog.Debug("GitHub API実行（リポジトリ）", "endpoint", endpoint)
	out, err := c.command(ctx, "api", endpoint, "--paginate")
	if err != nil {
		msg := strings.ToLower(strings.TrimSpace(string(out)))
		// レート制限は403で返るが権限エラーと区別する（先にチェック）
		if isRateLimitMessage(msg) {
			info, _ := c.checkRateLimit(ctx)
			slog.Warn("レート制限検出（リポジトリ取得中）", "owner", owner, "repo", repo, "remaining", info.Remaining)
			return nil, &RateLimitError{Remaining: info.Remaining, ResetAt: info.ResetAt}
		}
		// Dependabot未有効・権限なし・リポジトリ不存在はスキップ
		if strings.Contains(msg, "not found") ||
			strings.Contains(msg, "not enabled") ||
			strings.Contains(msg, "403") ||
			strings.Contains(msg, "404") ||
			strings.Contains(msg, "dependabot alerts are disabled") {
			return nil, &SkipError{Owner: owner, Repo: repo, Reason: strings.TrimSpace(string(out))}
		}
		return nil, fmt.Errorf("GitHub API 実行失敗: %w", err)
	}
	alerts, err := c.parseAlerts(out, owner, repo, nil)
	if err != nil {
		return nil, err
	}

	// GraphQL APIでdependabotUpdate情報（エラー + PR番号）を補完
	if len(alerts) > 0 {
		info := c.fetchGraphQLUpdates(ctx, owner, repo)
		for i := range alerts {
			if e, ok := info.Errors[alerts[i].Number]; ok {
				alerts[i].UpdateError = e
			}
			if pr, ok := info.PRNumbers[alerts[i].Number]; ok {
				alerts[i].PRNumber = pr
			}
		}
	}

	slog.Info("アラート取得完了", "target", fmt.Sprintf("%s/%s", owner, repo), "count", len(alerts))
	return alerts, nil
}

func (c *ghClient) parseAlerts(out []byte, owner, repo string, excludes []string) ([]model.Alert, error) {
	var raw []ghAlert
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("JSONパース失敗: %w", err)
	}

	excludeSet := make(map[string]struct{}, len(excludes))
	for _, ex := range excludes {
		excludeSet[ex] = struct{}{}
	}

	alerts := make([]model.Alert, 0, len(raw))
	excluded, archived := 0, 0
	for _, r := range raw {
		// org API ではレスポンスにリポジトリ名が含まれる。除外リストをチェック
		repoName := repo
		if repoName == "" {
			repoName = r.Repository.Name
		}
		if _, skip := excludeSet[repoName]; skip {
			excluded++
			continue
		}
		// アーカイブ済みリポジトリはスキップ
		if r.Repository.Archived {
			slog.Debug("アーカイブリポジトリをスキップ", "repo", repoName)
			archived++
			continue
		}

		createdAt, _ := time.Parse(time.RFC3339, r.CreatedAt)
		updatedAt, _ := time.Parse(time.RFC3339, r.UpdatedAt)
		publishedAt, _ := time.Parse(time.RFC3339, r.SecurityAdvisory.PublishedAt)

		// CVSS: v4 > v3 > legacy の優先順位で取得
		cvss := r.SecurityAdvisory.CVSS.Score
		cvssVector := r.SecurityAdvisory.CVSS.VectorString
		if r.SecurityAdvisory.CVSSSeverities.V4.Score > 0 {
			cvss = r.SecurityAdvisory.CVSSSeverities.V4.Score
			cvssVector = r.SecurityAdvisory.CVSSSeverities.V4.VectorString
		} else if r.SecurityAdvisory.CVSSSeverities.V3.Score > 0 {
			cvss = r.SecurityAdvisory.CVSSSeverities.V3.Score
			cvssVector = r.SecurityAdvisory.CVSSSeverities.V3.VectorString
		}

		// CVE ID: top-level cve_id を優先し、なければ identifiers 配列から取得
		cveID := r.SecurityAdvisory.CVEID
		if cveID == "" {
			for _, id := range r.SecurityAdvisory.Identifiers {
				if id.Type == "CVE" {
					cveID = id.Value
					break
				}
			}
		}

		// References
		refs := make([]string, 0, len(r.SecurityAdvisory.References))
		for _, ref := range r.SecurityAdvisory.References {
			refs = append(refs, ref.URL)
		}

		// CWEs
		cwes := make([]model.CWE, 0, len(r.SecurityAdvisory.CWEs))
		for _, cwe := range r.SecurityAdvisory.CWEs {
			cwes = append(cwes, model.CWE{ID: cwe.CWEID, Name: cwe.Name})
		}

		// EPSS
		var epss *model.EPSS
		if r.SecurityAdvisory.EPSS != nil {
			epss = &model.EPSS{
				Percentage: r.SecurityAdvisory.EPSS.Percentage,
				Percentile: r.SecurityAdvisory.EPSS.Percentile,
			}
		}

		alerts = append(alerts, model.Alert{
			Number:           r.Number,
			State:            r.State,
			Owner:            owner,
			Repo:             repoName,
			DefaultBranch:    r.Repository.DefaultBranch,
			Homepage:         r.Repository.Homepage,
			PackageName:      r.SecurityVulnerability.Package.Name,
			PackageEcosystem: r.SecurityVulnerability.Package.Ecosystem,
			Severity:         model.Severity(r.SecurityVulnerability.Severity),
			CVEID:            cveID,
			GHSAID:           r.SecurityAdvisory.GHSAID,
			CVSSScore:        cvss,
			CVSSVector:       cvssVector,
			Summary:          r.SecurityAdvisory.Summary,
			Description:      r.SecurityAdvisory.Description,
			FixedIn:          r.SecurityVulnerability.FirstPatchedVersion.Identifier,
			HTMLURL:          r.HTMLURL,
			CreatedAt:        createdAt,
			UpdatedAt:        updatedAt,
			PublishedAt:      publishedAt,

			VulnerableVersionRange: r.SecurityVulnerability.VulnerableVersionRange,
			ManifestPath:           r.Dependency.ManifestPath,
			DependencyScope:        r.Dependency.Scope,
			DependencyRelationship: r.Dependency.Relationship,
			EPSS:                   epss,
			CWEs:                   cwes,
			References:             refs,
		})
	}
	slog.Debug("アラートパース完了", "total", len(raw), "valid", len(alerts), "excluded", excluded, "archived", archived)
	return alerts, nil
}

// graphqlUpdateResponse はGraphQL APIのdependabotUpdate応答を表す
type graphqlUpdateResponse struct {
	Data struct {
		Repository struct {
			VulnerabilityAlerts struct {
				Nodes []struct {
					Number           int `json:"number"`
					DependabotUpdate *struct {
						Error *struct {
							ErrorType string `json:"errorType"`
							Title     string `json:"title"`
							Body      string `json:"body"`
						} `json:"error"`
						PullRequest *struct {
							Number int `json:"number"`
						} `json:"pullRequest"`
					} `json:"dependabotUpdate"`
				} `json:"nodes"`
			} `json:"vulnerabilityAlerts"`
		} `json:"repository"`
	} `json:"data"`
}

// graphqlUpdateInfo はGraphQL APIのdependabotUpdate応答から抽出した情報
type graphqlUpdateInfo struct {
	Errors    map[int]*model.DependabotUpdateError // アラート番号 → エラー情報
	PRNumbers map[int]int                          // アラート番号 → PR番号
}

// parseGraphQLUpdates はGraphQL応答からdependabotUpdateの全情報（エラー + PR番号）をパースする
func parseGraphQLUpdates(data []byte) graphqlUpdateInfo {
	info := graphqlUpdateInfo{
		Errors:    make(map[int]*model.DependabotUpdateError),
		PRNumbers: make(map[int]int),
	}
	var resp graphqlUpdateResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		slog.Debug("GraphQLレスポンスパース失敗", "error", err)
		return info
	}
	for _, node := range resp.Data.Repository.VulnerabilityAlerts.Nodes {
		if node.DependabotUpdate == nil {
			continue
		}
		if node.DependabotUpdate.Error != nil {
			e := node.DependabotUpdate.Error
			info.Errors[node.Number] = &model.DependabotUpdateError{
				ErrorType: e.ErrorType,
				Title:     e.Title,
				Body:      e.Body,
			}
		}
		if node.DependabotUpdate.PullRequest != nil && node.DependabotUpdate.PullRequest.Number > 0 {
			info.PRNumbers[node.Number] = node.DependabotUpdate.PullRequest.Number
		}
	}
	return info
}

// parseUpdateErrors はGraphQL応答からdependabotUpdateエラーをパースする（後方互換ラッパー）
func parseUpdateErrors(data []byte) map[int]*model.DependabotUpdateError {
	return parseGraphQLUpdates(data).Errors
}

// fetchGraphQLUpdates はGraphQL APIでdependabotUpdateの全情報（エラー + PR番号）を取得する
func (c *ghClient) fetchGraphQLUpdates(ctx context.Context, owner, repo string) graphqlUpdateInfo {
	query, err := ghcommand.DependabotUpdatesQuery(owner, repo)
	var out []byte
	if err == nil {
		out, err = c.command(ctx, "api", "graphql", "-f", "query="+query)
	}
	if err != nil {
		slog.Debug("GraphQL API失敗（dependabotUpdate取得）", "owner", owner, "repo", repo, "error", err)
		return graphqlUpdateInfo{
			Errors:    make(map[int]*model.DependabotUpdateError),
			PRNumbers: make(map[int]int),
		}
	}
	info := parseGraphQLUpdates(out)
	slog.Debug("GraphQL取得完了", "owner", owner, "repo", repo, "errors", len(info.Errors), "prs", len(info.PRNumbers))
	return info
}

func (c *ghClient) FindDependabotPR(ctx context.Context, owner, repo, pkgName string) (int, error) {
	// dependabot PRを検索
	out, err := c.command(ctx, "pr", "list",
		"--repo", fmt.Sprintf("%s/%s", owner, repo),
		"--author", "app/dependabot",
		"--state", "open",
		"--json", "number,title",
		"--limit", "100",
	)
	if err != nil {
		return 0, fmt.Errorf("gh pr list 実行失敗: %w", err)
	}

	var prs []struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
	}
	if err := json.Unmarshal(out, &prs); err != nil {
		return 0, fmt.Errorf("PRリストパース失敗: %w", err)
	}

	for _, pr := range prs {
		// dependabot PRのタイトルにはパッケージ名が含まれる
		if containsPackageName(pr.Title, pkgName) {
			return pr.Number, nil
		}
	}

	return 0, fmt.Errorf("パッケージ %s のDependabot PRが見つかりません", pkgName)
}

func containsPackageName(title, pkgName string) bool {
	return len(pkgName) > 0 && contains(title, pkgName)
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	if substr == "" {
		return true
	}
	n := len(substr)
	for i := 0; i <= len(s)-n; i++ {
		if equalFold(s[i:i+n], substr) {
			return true
		}
	}
	return false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// PRNumberToString はPR番号を文字列に変換する
func PRNumberToString(n int) string {
	return strconv.Itoa(n)
}
