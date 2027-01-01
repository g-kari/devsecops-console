package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/threat"
)

type findingActionPage struct {
	Title           string
	Query           findingListState
	BackURL         string
	FirstURL        string
	PreviousURL     string
	NextURL         string
	Total           int
	Count           int
	Candidates      int
	TotalCandidates int
	TotalCards      int
	Groups          []findingActionGroup
	First           *store.ActionEvidence
}

type findingActionGroup struct {
	Heading   string
	Candidate bool
	Rows      []findingActionRow
}

type findingActionRow struct {
	store.ActionEvidence
	Context    deploymentView
	DetailURL  string
	CVEURL     string
	Notes      string
	Difference string
}

// ActionsURL keeps the validated filters and the user's return view intact.
func (p nativeFindingsPage) ActionsURL() string {
	v := p.Query.values()
	// An offset into the queue can be past the last card after grouping.
	if p.Query.Offset > 0 {
		v.Set("queue_offset", v.Get("offset"))
		v.Set("offset", "0")
	}
	return "/findings/actions?" + v.Encode()
}

func (s *Server) handleFindingActions(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	v, err := parseFindingsAPIValues(r.URL.RawQuery, "q", "source", "severity", "source_status", "asset_id", "cve", "limit", "offset", "view", "queue_offset")
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	queueOffset := v.Get("queue_offset")
	if v.Has("queue_offset") {
		_, offset, err := findingsAPIPagination(url.Values{"offset": {queueOffset}})
		if err != nil {
			s.nativeFindingsError(w, r, http.StatusBadRequest)
			return
		}
		queueOffset = strconv.Itoa(offset)
		v.Del("queue_offset")
	}
	state, err := parseFindingList(v.Encode())
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	query := state.FindingQuery
	if state.View == "focus" {
		query.Limit = 1
	}
	at := s.consoleTime()
	board, err := s.store.QueryActionBoard(r.Context(), query, at)
	if err != nil {
		s.nativeFindingReadError(w, r, "query_action_evidence", err)
		return
	}
	data := buildFindingActions(board, state, at)
	paging := state.values()
	if queueOffset != "" {
		back := state.values()
		back.Set("offset", queueOffset)
		data.BackURL = "/findings?" + back.Encode()
		paging.Set("queue_offset", queueOffset)
		// The existing deployment editor returns to this action card page.
		// Carry only the validated original queue position, never a return URL.
		for i := range data.Groups {
			for j := range data.Groups[i].Rows {
				row := &data.Groups[i].Rows[j]
				row.Context.EditURL += "&queue_offset=" + url.QueryEscape(queueOffset)
			}
		}
	}
	paging.Set("offset", "0")
	data.FirstURL = "/findings/actions?" + paging.Encode()
	data.PreviousURL, data.NextURL = nativeFindingPagination("/findings/actions", paging, board.Cards, query.Limit, state.Offset)
	s.renderNativeFindings(w, r, http.StatusOK, "finding_actions.html", data)
}

func buildFindingActions(board store.ActionBoard, state findingListState, at time.Time) findingActionPage {
	list := state.values().Encode()
	page := findingActionPage{
		Title: "修正候補", Query: state, Count: len(board.Items), BackURL: "/findings?" + list,
		Total: board.Records, TotalCandidates: board.Candidates, TotalCards: board.Cards, First: board.First,
	}
	if state.CVEID != "" {
		page.Title = "資産別の出典"
	}
	groups := make(map[store.ActionTarget]int)
	for _, item := range board.Items {
		// The queue counts findings, whereas this page counts cards.
		queue := state
		size := max(1, state.Limit)
		if state.View == "focus" {
			size = 1
		}
		if item.Position < state.Offset || item.Position >= state.Offset+size {
			queue.Offset = min(findingsAPIMaxOffset, item.Position/size*size)
		}
		row := findingActionRow{
			ActionEvidence: item,
			Context:        newDeploymentView(item.ID, item.AssetEnvironment, item.Contexts, list, "actions"),
			DetailURL:      "/findings/" + url.PathEscape(item.ID) + "?list=" + url.QueryEscape(queue.values().Encode()),
		}
		if board.First != nil {
			if item.ID == board.First.ID {
				row.Difference = "検索結果全体の基準記録"
			} else {
				row.Difference = "先頭との違い　" + actionDifferences(*board.First, item)
			}
		} else if item.Category == "vulnerability" && item.VulnerabilityID != "" {
			ids, err := threat.NormalizeOfflineCVEs([]string{item.VulnerabilityID})
			if err == nil && len(ids) == 1 && ids[0] == item.VulnerabilityID {
				row.CVEURL = "/findings/actions?cve=" + url.QueryEscape(item.VulnerabilityID)
			}
		}

		row.Notes = actionEvidenceNotes(item, at)
		heading := findingNextStep(item.Finding).Task
		idx := len(page.Groups)
		candidate := item.Candidate()
		if candidate {
			heading = item.PackageName + " → " + item.FixedVersion
			if key, ok := item.Target(at); ok {
				if prior, ok := groups[key]; ok {
					idx = prior
				} else {
					groups[key] = idx
				}
			}
			if idx == len(page.Groups) {
				page.Candidates++
			}
		}
		if idx == len(page.Groups) {
			page.Groups = append(page.Groups, findingActionGroup{Heading: heading, Candidate: candidate})
		}
		page.Groups[idx].Rows = append(page.Groups[idx].Rows, row)
	}
	return page
}

// RecordedPath reads the adapters' original four-part tuple for display.
// It cannot supply the missing evidence required for automatic grouping.
func (row findingActionRow) RecordedPath() string {
	return recordedActionPath(row.ActionEvidence)
}

func recordedActionPath(item store.ActionEvidence) string {
	if item.FilePath != "" || item.Category != "vulnerability" || (item.Source != "dependabot" && item.Source != "trivy") {
		return item.FilePath
	}
	var parts []string
	if json.Unmarshal([]byte(item.CanonicalKey), &parts) != nil || len(parts) != 4 ||
		item.VulnerabilityID == "" || !strings.EqualFold(parts[0], item.VulnerabilityID) ||
		!strings.EqualFold(parts[1], strings.TrimSpace(item.PackageEcosystem)) || parts[2] != item.PackageName {
		return ""
	}
	return parts[3]
}

func actionEvidenceNotes(e store.ActionEvidence, at time.Time) string {
	gaps := e.Gaps(at)
	notes := observationNotes(e, gaps)
	if gaps.MissingPackage {
		notes = append(notes, "パッケージ・版・パスの情報が不足")
	}
	if gaps.MissingFix {
		notes = append(notes, "修正版の記録なし")
	}
	return strings.Join(notes, " ／ ")
}

func observationNotes(e store.ActionEvidence, gaps store.ActionGaps) []string {
	var notes []string
	if gaps.MissingObservation {
		notes = append(notes, "観測記録なし・検査の有無は不明")
	}
	if gaps.InvalidTime {
		notes = append(notes, "収集時刻を確認できません")
	}
	if gaps.Stale {
		notes = append(notes, "古い観測（7日超）")
	}
	if gaps.Partial {
		notes = append(notes, "部分取得")
	} else if gaps.Incomplete {
		notes = append(notes, "完全取得を確認できません")
	}
	if e.Ambiguous {
		notes = append(notes, "同時刻の観測が複数あり、最新の記録を特定できません")
	} else if gaps.Unbound {
		notes = append(notes, "収集記録との対応が不明")
	}
	if e.ImageDigest == "" && (gaps.UnknownTarget || e.AssetType == "filesystem") {
		if e.CICommit == "" {
			notes = append(notes, "対象のリビジョンを特定できません")
		} else {
			notes = append(notes, "CI のコミットのみ。配備先のイメージは未確認")
		}
	}
	if gaps.UnknownEnvironment {
		notes = append(notes, "検出元の環境不明")
	}
	return notes
}

func actionDifferences(first, other store.ActionEvidence) string {
	var fields []string
	if first.Source != other.Source {
		fields = append(fields, "検出元")
	}
	if first.AssetID != other.AssetID || first.AssetNativeID != other.AssetNativeID || first.AssetType != other.AssetType {
		fields = append(fields, "資産")
	}
	if first.SourceStatus != other.SourceStatus {
		fields = append(fields, "検出元の状態")
	}
	if first.AssetEnvironment != other.AssetEnvironment {
		fields = append(fields, "環境")
	}
	if first.CIRepository != other.CIRepository || first.CICommit != other.CICommit || first.CITarget != other.CITarget {
		fields = append(fields, "CI の対象・コミット")
	}
	if first.PackageName != other.PackageName || first.PackageEcosystem != other.PackageEcosystem {
		fields = append(fields, "パッケージ")
	}
	if first.InstalledVersion != other.InstalledVersion {
		if first.InstalledVersion == "" || other.InstalledVersion == "" {
			fields = append(fields, "記録版（片方が不明）")
		} else {
			fields = append(fields, "記録版")
		}
	}
	if first.FixedVersion != other.FixedVersion {
		fields = append(fields, "修正版")
	}
	if recordedActionPath(first) != recordedActionPath(other) {
		fields = append(fields, "パス")
	}
	if !first.ObservedAt.Equal(other.ObservedAt) {
		fields = append(fields, "観測時刻")
	}
	if first.Scope != other.Scope {
		fields = append(fields, "収集範囲")
	}
	if first.Coverage != other.Coverage || first.Result != other.Result {
		fields = append(fields, "取得結果・完全性")
	}
	if len(fields) == 0 {
		return "対象・版・観測時刻・収集範囲に差なし（同一状態は未確認）"
	}
	return strings.Join(fields, "・")
}
