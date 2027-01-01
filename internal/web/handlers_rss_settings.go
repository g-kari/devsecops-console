package web

import (
	"errors"
	"fmt"
	"hash/maphash"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

var errRSSConflict = errors.New("RSS設定が更新されています")
var errRSSInput = errors.New("RSS設定が不正です")

func acceptsConflictHTML(header http.Header) bool {
	for _, line := range header.Values("Accept") {
		// Commas inside quoted parameters do not start another media range.
		start, quoted := 0, false
		for i := 0; i <= len(line); i++ {
			if i < len(line) {
				switch {
				case quoted && line[i] == '\\':
					i++
					continue
				case line[i] == '"':
					quoted = !quoted
					continue
				case quoted || line[i] != ',':
					continue
				}
			}
			media, params, err := mime.ParseMediaType(line[start:i])
			start = i + 1
			if err != nil || media != "text/html" {
				continue
			}
			raw, ok := params["q"]
			if !ok {
				return true
			}
			if q, err := strconv.ParseFloat(raw, 64); err == nil && q > 0 && q <= 1 {
				return true
			}
		}
	}
	return false
}

// Keep the URL out of the fragment, and invalidate it even if a configuration
// reload reuses the same revision and row number for a different feed.
var rssResultSeed = maphash.MakeSeed()

func rssResultID(action string, revision uint64, index int, feed config.RSSFeed) string {
	key := struct {
		Action   string
		Revision uint64
		Index    int
		Feed     config.RSSFeed
	}{action, revision, index, feed}
	return fmt.Sprintf("rss-feeds-%x", maphash.Comparable(rssResultSeed, key))
}

func (s *Server) updateRSS(w http.ResponseWriter, r *http.Request, mutate func(*config.Config) error) {
	s.updateRSSWithResult(w, r, func(cfg *config.Config) (string, error) {
		return "rss-feeds", mutate(cfg)
	})
}

func (s *Server) updateRSSWithResult(w http.ResponseWriter, r *http.Request, mutate func(*config.Config) (string, error)) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "フォームパース失敗", http.StatusBadRequest)
		return
	}
	expected, err := strconv.ParseUint(r.FormValue("revision"), 10, 64)
	if err != nil {
		http.Error(w, "revisionが不正です", http.StatusBadRequest)
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if expected != s.cfg.ConfigRevision {
		if acceptsConflictHTML(r.Header) {
			s.renderNativeFindings(w, r, http.StatusConflict, "rss_conflict.html", struct{ Title string }{
				Title: "RSS設定の変更は保存されませんでした",
			})
			return
		}
		http.Error(w, errRSSConflict.Error(), http.StatusConflict)
		return
	}
	next, err := config.Clone(*s.cfg)
	if err != nil {
		http.Error(w, "設定の複製に失敗しました", http.StatusInternalServerError)
		return
	}
	fragment, err := mutate(&next)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errRSSConflict) {
			status = http.StatusConflict
		}
		http.Error(w, err.Error(), status)
		return
	}
	if err := next.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	next.ConfigRevision++
	if s.cfgPath != "" {
		if err := config.Save(s.cfgPath, &next); err != nil {
			http.Error(w, "設定保存失敗: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	*s.cfg = next
	s.settingsAppliedLocked(r.Context())
	select {
	case s.feedConfigChanged <- struct{}{}:
	default:
	}
	http.Redirect(w, r, "/settings#"+fragment, http.StatusSeeOther)
}

func (s *Server) handleRSSAdd(w http.ResponseWriter, r *http.Request) {
	s.updateRSSWithResult(w, r, func(cfg *config.Config) (string, error) {
		feed := config.RSSFeed{Enabled: true}
		if err := applyFeedFields(r, cfg, &feed); err != nil {
			return "", err
		}
		cfg.RSS.Feeds = append(cfg.RSS.Feeds, feed)
		cfg.RSS.Enabled = true
		return rssResultID("add", cfg.ConfigRevision+1, len(cfg.RSS.Feeds)-1, feed), nil
	})
}

func (s *Server) handleRSSEdit(w http.ResponseWriter, r *http.Request) {
	s.updateRSSWithResult(w, r, func(cfg *config.Config) (string, error) {
		i, err := s.rssIndex(r, cfg)
		if err != nil {
			return "", err
		}
		if err := applyFeedFields(r, cfg, &cfg.RSS.Feeds[i]); err != nil {
			return "", err
		}
		return rssResultID("edit", cfg.ConfigRevision+1, i, cfg.RSS.Feeds[i]), nil
	})
}

// Editing a feed must not restart a paused feed or the global schedule.
func applyFeedFields(r *http.Request, cfg *config.Config, feed *config.RSSFeed) error {
	name := strings.TrimSpace(r.FormValue("name"))
	feedURL := strings.TrimSpace(r.FormValue("url"))
	if name == "" || feedURL == "" {
		return fmt.Errorf("%w: 名前とURLを入力してください", errRSSInput)
	}
	for i := range cfg.RSS.Feeds {
		existing := &cfg.RSS.Feeds[i]
		if existing != feed && strings.EqualFold(existing.URL, feedURL) {
			return fmt.Errorf("%w: このURLは登録済みです", errRSSConflict)
		}
	}
	feed.Name, feed.URL = name, feedURL
	return nil
}

func (s *Server) handleRSSConfig(w http.ResponseWriter, r *http.Request) {
	s.updateRSS(w, r, func(cfg *config.Config) error {
		interval, err := time.ParseDuration(r.FormValue("refresh_interval"))
		if err != nil || interval < 15*time.Minute {
			return fmt.Errorf("%w: 更新間隔は15分以上で指定してください", errRSSInput)
		}
		maxItems, err := strconv.Atoi(r.FormValue("max_items_per_feed"))
		if err != nil || maxItems < 1 || maxItems > 1000 {
			return fmt.Errorf("%w: 1フィードの最大件数は1〜1000で指定してください", errRSSInput)
		}
		retention, err := strconv.Atoi(r.FormValue("retention_days"))
		if err != nil || retention < 1 || retention > 3650 {
			return fmt.Errorf("%w: 保存期間は1〜3650日で指定してください", errRSSInput)
		}
		// Older clients omit this field. Only an explicit form field changes the timeout.
		if values, present := r.PostForm["request_timeout"]; present {
			if len(values) != 1 {
				return fmt.Errorf("%w: 取得タイムアウトは1つ指定してください", errRSSInput)
			}
			timeout, err := time.ParseDuration(values[0])
			if err != nil || timeout <= 0 {
				return fmt.Errorf("%w: 取得タイムアウトは正の時間で指定してください（例: 10s、1m）", errRSSInput)
			}
			cfg.RSS.RequestTimeout = timeout
		}
		cfg.RSS.Enabled = r.FormValue("enabled") == "true"
		cfg.RSS.RefreshInterval = interval
		cfg.RSS.MaxItemsPerFeed = maxItems
		cfg.RSS.RetentionDays = retention
		return nil
	})
}

func (s *Server) rssIndex(r *http.Request, cfg *config.Config) (int, error) {
	i, err := strconv.Atoi(r.PathValue("i"))
	if err != nil || i < 0 || i >= len(cfg.RSS.Feeds) {
		return 0, fmt.Errorf("%w: フィードが見つかりません", errRSSInput)
	}
	return i, nil
}

func (s *Server) handleRSSToggle(w http.ResponseWriter, r *http.Request) {
	s.updateRSSWithResult(w, r, func(cfg *config.Config) (string, error) {
		i, err := s.rssIndex(r, cfg)
		if err != nil {
			return "", err
		}
		cfg.RSS.Feeds[i].Enabled = !cfg.RSS.Feeds[i].Enabled
		return rssResultID("toggle", cfg.ConfigRevision+1, i, cfg.RSS.Feeds[i]), nil
	})
}

// A deletion leaves a gap, not a saved row. Bind every possible gap to
// the ordered list so a reload cannot silently change its neighbours.
func rssDeleteIDs(revision uint64, feeds []config.RSSFeed) []string {
	var list maphash.Hash
	list.SetSeed(rssResultSeed)
	for _, feed := range feeds {
		maphash.WriteComparable(&list, feed)
	}
	action := fmt.Sprintf("delete-%x", list.Sum64())
	ids := make([]string, len(feeds)+1)
	for i := range ids {
		ids[i] = rssResultID(action, revision, i, config.RSSFeed{})
	}
	return ids
}

func (s *Server) handleRSSDelete(w http.ResponseWriter, r *http.Request) {
	s.updateRSSWithResult(w, r, func(cfg *config.Config) (string, error) {
		i, err := s.rssIndex(r, cfg)
		if err != nil {
			return "", err
		}
		cfg.RSS.Feeds = append(cfg.RSS.Feeds[:i], cfg.RSS.Feeds[i+1:]...)
		if len(cfg.RSS.Feeds) == 0 {
			cfg.RSS.Enabled = false
		}
		return rssDeleteIDs(cfg.ConfigRevision+1, cfg.RSS.Feeds)[i], nil
	})
}
