package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/threat"
)

const actionEvidenceWindow = 7 * 24 * time.Hour

var actionDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type findingActionPage struct {
	Title       string
	Query       findingListState
	BackURL     string
	PreviousURL string
	NextURL     string
	Total       int
	Count       int
	Candidates  int
	Groups      []findingActionGroup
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
	return "/findings/actions?" + p.Query.values().Encode()
}

func (s *Server) handleFindingActions(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	state, err := parseFindingList(r.URL.RawQuery)
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	query := state.FindingQuery
	if state.View == "focus" {
		query.Limit = 1
	}
	items, total, err := s.store.QueryActionEvidence(r.Context(), query)
	if err != nil {
		s.nativeFindingReadError(w, r, "query_action_evidence", err)
		return
	}
	data := buildFindingActions(items, state, time.Now().UTC())
	ids := make([]string, len(items))
	for i := range items {
		ids[i] = items[i].ID
	}
	contexts, err := s.store.FindingContexts(r.Context(), ids)
	if err != nil {
		s.nativeFindingReadError(w, r, "action_context", err)
		return
	}
	list := state.values().Encode()
	for _, group := range data.Groups {
		for i := range group.Rows {
			row := &group.Rows[i]
			row.Context = newDeploymentView(row.ID, row.AssetEnvironment, contexts[row.ID], list, "actions")
		}
	}
	data.Total = total
	data.PreviousURL, data.NextURL = nativeFindingPagination("/findings/actions", state.values(), total, query.Limit, state.Offset)
	s.renderNativeFindings(w, r, http.StatusOK, "finding_actions.html", data)
}

// Only identical, fully observed update targets may share a heading. Neither
// an advisory nor a repository name establishes an immutable deployment.
type findingActionKey struct {
	asset, target, environment, path string
	ecosystem, name, version, fixed  string
	source, run, scope               string
	observed                         time.Time
}

func buildFindingActions(items []store.ActionEvidence, state findingListState, at time.Time) findingActionPage {
	list := state.values().Encode()
	page := findingActionPage{
		Title: "修正候補", Query: state, Count: len(items), BackURL: "/findings?" + list,
	}
	if state.CVEID != "" {
		page.Title = "資産別の出典"
	}
	var other []findingActionGroup
	groups := make(map[findingActionKey]int)
	for i, item := range items {
		row := findingActionRow{
			ActionEvidence: item,
			DetailURL:      "/findings/" + url.PathEscape(item.ID) + "?list=" + url.QueryEscape(list),
		}
		if state.CVEID != "" {
			if i == 0 {
				row.Difference = "このページの基準記録"
			} else {
				row.Difference = actionDifferences(items[0], item)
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
		candidate := item.SourceStatus == model.SourceStatusActive && item.Category == "vulnerability" &&
			(item.TriageStatus == model.TriageStatusNew || item.TriageStatus == model.TriageStatusTriaged || item.TriageStatus == model.TriageStatusInProgress) &&
			!missingActionField(item.PackageName) && !missingActionField(item.FixedVersion) && strings.TrimSpace(item.FixedVersion) != strings.TrimSpace(item.InstalledVersion)
		if candidate {
			heading = item.PackageName + " → " + item.FixedVersion
			if row.Notes == "" {
				key := findingActionKey{
					item.AssetID, item.AssetNativeID, item.AssetEnvironment, item.FilePath,
					item.PackageEcosystem, item.PackageName, item.InstalledVersion, item.FixedVersion,
					item.Source, item.RunID, item.Scope, item.ObservedAt.UTC(),
				}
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
		if !candidate && state.CVEID == "" {
			other = append(other, findingActionGroup{Heading: heading, Rows: []findingActionRow{row}})
			continue
		}
		if idx == len(page.Groups) {
			page.Groups = append(page.Groups, findingActionGroup{Heading: heading, Candidate: candidate})
		}
		page.Groups[idx].Rows = append(page.Groups[idx].Rows, row)
	}
	page.Groups = append(page.Groups, other...)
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

func missingActionField(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || strings.EqualFold(value, "unknown")
}

func actionEvidenceNotes(e store.ActionEvidence, at time.Time) string {
	var notes []string
	if e.ObservedAt.IsZero() {
		notes = append(notes, "観測記録なし・検査の有無は不明")
	} else {
		if e.ObservedAt.After(at) || e.StartedAt.IsZero() || e.FinishedAt.IsZero() ||
			e.ObservedAt.Before(e.StartedAt) || e.ObservedAt.After(e.FinishedAt) || e.FinishedAt.After(at) {
			notes = append(notes, "収集時刻を確認できません")
		}
		if at.Sub(e.ObservedAt) > actionEvidenceWindow {
			notes = append(notes, "古い観測（7日超）")
		}
	}
	switch {
	case e.Result == model.IngestResultPartial || e.Coverage == model.IngestCoveragePartial:
		notes = append(notes, "部分取得")
	case e.Result != model.IngestResultSuccess || e.Coverage != model.IngestCoverageFull:
		notes = append(notes, "完全取得を確認できません")
	}
	if !e.Bound || missingActionField(e.Source) || missingActionField(e.SourceFindingID) ||
		missingActionField(e.RunID) || missingActionField(e.Scope) {
		notes = append(notes, "収集記録との対応が不明")
	}
	if missingActionField(e.AssetID) || !actionDigest.MatchString(e.AssetNativeID) {
		notes = append(notes, "対象のリビジョンを特定できません")
	}
	if missingActionField(e.AssetEnvironment) {
		notes = append(notes, "検出元の環境不明")
	}
	if e.Category == "vulnerability" && (missingActionField(e.PackageName) || missingActionField(e.PackageEcosystem) ||
		missingActionField(e.InstalledVersion) || missingActionField(e.FilePath)) {
		notes = append(notes, "パッケージ・版・パスの情報が不足")
	}
	return strings.Join(notes, " ／ ")
}

func actionDifferences(first, other store.ActionEvidence) string {
	var fields []string
	if first.AssetID != other.AssetID || first.AssetNativeID != other.AssetNativeID {
		fields = append(fields, "資産")
	}
	if first.AssetEnvironment != other.AssetEnvironment {
		fields = append(fields, "環境")
	}
	if first.PackageName != other.PackageName || first.PackageEcosystem != other.PackageEcosystem {
		fields = append(fields, "パッケージ")
	}
	if first.InstalledVersion != other.InstalledVersion || first.FixedVersion != other.FixedVersion {
		fields = append(fields, "版")
	}
	if recordedActionPath(first) != recordedActionPath(other) {
		fields = append(fields, "パス")
	}
	if !first.ObservedAt.Equal(other.ObservedAt) {
		fields = append(fields, "観測時刻")
	}
	if first.Scope != other.Scope || first.Coverage != other.Coverage {
		fields = append(fields, "収集範囲")
	}
	if len(fields) == 0 {
		return "先頭と対象・版・時刻・範囲の差なし（同一状態は未確認）"
	}
	return "先頭との違い　" + strings.Join(fields, "・")
}
