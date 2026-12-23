package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// ProofSet is a read-only offline snapshot. It grants no access to the
// remediation ledger and never changes the status of a finding.
type ProofSet struct{ entries map[string]proofInput }

type proofInput struct {
	FindingID, ObservationID, MergeSHA string
	MergedAt                           time.Time
	Receipt                            RemediationReceipt
	CI                                 struct {
		Repository, Commit, Digest, Result string
		RunID                              int64
		FinishedAt                         time.Time
	}
	Deployment struct {
		AssetID, Environment, Target, Digest, Commit, Result string
		At                                                   time.Time
	}
	Checks []RemediationCheck
}

// ResolutionProof contains only evidence bound to the selected observation.
type ResolutionProof struct {
	Summary, PR, CI, Deployment, Scan string
	History                           []string
}

var proofSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// LoadProofSet reads one explicitly selected fixture, never a request path.
func LoadProofSet(path string) (*ProofSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open evidence: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected regular evidence file")
	}
	return readProofSet(f)
}

func readProofSet(r io.Reader) (*ProofSet, error) {
	const limit = 4 << 20
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(body) > limit {
		return nil, errors.New("invalid evidence size")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	var inputs []proofInput
	if d.Decode(&inputs) != nil || len(inputs) == 0 || len(inputs) > 1000 || d.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid evidence list")
	}
	set := &ProofSet{entries: make(map[string]proofInput)}
	for _, in := range inputs {
		if _, exists := set.entries[in.FindingID]; exists || !securityUUID(in.FindingID) || len(in.Checks) > 100 {
			return nil, errors.New("invalid or repeated evidence target")
		}
		set.entries[in.FindingID] = in
	}
	return set, nil
}

// Resolve checks one GitHub → production container → Trivy chain. The
// original CI commit identifies the base, not the SHA built after merge.
func (s *ProofSet) Resolve(e ActionEvidence, now time.Time) ResolutionProof {
	p := ResolutionProof{Summary: "証拠不足", PR: "未確認", CI: "未確認", Deployment: "未確認", Scan: "未確認"}
	if e.AssetEnvironment == "" {
		p.Deployment = "元の観測に環境の記録なし"
	}
	if e.CIRepository == "" {
		p.CI = "元の CI 来歴なし"
	}
	if s == nil {
		return p
	}
	in, found := s.entries[e.ID]
	if !found {
		return p
	}
	r := in.Receipt
	if e.Source != "trivy" || !e.Bound || e.Ambiguous || e.ObservationID == "" || e.ObservationID != in.ObservationID ||
		e.CIRepository == "" || e.CITarget == "" || e.CICommit == "" || !actionDigest.MatchString(e.ImageDigest) ||
		!securityUUID(r.ID) || !securityUUID(r.Key.ID) || !actionDigest.MatchString(r.Key.Digest) ||
		r.Repository != e.CIRepository || r.Commit != e.CICommit || r.PRNumber <= 0 || r.Result != "succeeded" ||
		!actionDigest.MatchString(r.Replacement) || r.Replacement == e.ImageDigest {
		p.Summary = "修正対象を照合できません"
		return p
	}
	p.PR = fmt.Sprintf("%s #%d", r.Repository, r.PRNumber)
	if !r.Merged {
		p.PR += " · 統合未確認"
		return p
	}
	if !proofSHA.MatchString(in.MergeSHA) || in.MergeSHA == strings.Repeat("0", 40) || in.MergeSHA == r.Commit ||
		!in.MergedAt.After(e.FinishedAt) || in.MergedAt.After(now) {
		p.PR += " · 統合SHAまたは時刻が不明"
		return p
	}
	p.PR += " · 統合済み " + in.MergeSHA + " · " + proofTime(in.MergedAt)
	ci := in.CI
	if ci.Repository != r.Repository || ci.Commit != in.MergeSHA || ci.RunID <= 0 || ci.FinishedAt.Before(in.MergedAt) || ci.FinishedAt.After(now) {
		p.CI = "対象SHAの結果なし"
		return p
	}
	p.CI = fmt.Sprintf("run %d · %s", ci.RunID, proofTime(ci.FinishedAt))
	if ci.Result != "success" || ci.Digest != r.Replacement {
		p.CI += " · 成功または成果物の一致を確認できません"
		return p
	}
	p.CI += " · 統合SHAで成功 · " + ci.Digest
	d := in.Deployment
	p.Summary = "配備待ち"
	if d.AssetID != e.AssetID || d.Environment != "production" || e.AssetEnvironment != d.Environment || d.Target != e.CITarget {
		p.Deployment = "同じ資産・本番環境・配備先の記録なし"
		return p
	}
	if d.Result != "success" || !actionDigest.MatchString(d.Digest) || d.At.IsZero() || d.At.After(now) {
		p.Deployment = "配備成功を確認できません"
		return p
	}
	p.Deployment = "production · " + d.Target + " · " + d.Digest + " · " + proofTime(d.At)
	if d.Digest != ci.Digest || d.Commit != ci.Commit || d.At.Before(ci.FinishedAt) {
		p.Deployment += " · 旧版または対象不一致"
		return p
	}
	p.Summary = "再検査待ち"
	gaps := e.Gaps(now)
	oldOrigin := gaps.Stale
	gaps.Stale = false
	if gaps != (ActionGaps{}) || missingActionField(e.FixedVersion) || e.FixedVersion == e.InstalledVersion {
		p.Scan = "元の観測の範囲・鮮度・修正版を確認してください"
		return p
	}
	seen := map[string]bool{e.RunID: true}
	last := d.At
	verified := false
	for _, c := range in.Checks {
		if !securityUUID(c.RunID) || seen[c.RunID] || c.Key != r.Key || c.Source != "trivy" || c.Scope != e.Scope ||
			c.SourceFindingID != e.SourceFindingID || c.CITarget != d.Target || c.AssetID != d.AssetID || c.Environment != d.Environment ||
			c.Resource != d.Digest || c.Version != e.FixedVersion || !c.StartedAt.After(last) || c.FinishedAt.Before(c.StartedAt) || c.FinishedAt.After(now) {
			p.Summary = "再検査を照合できません"
			p.Scan = "対象・版・時刻・記録順を確認してください"
			return p
		}
		last = c.FinishedAt
		seen[c.RunID] = true
		switch {
		case c.Result == model.IngestResultFailed:
			p.Summary = "再検査失敗"
		case c.Result != model.IngestResultSuccess || c.Coverage != model.IngestCoverageFull:
			p.Summary = "再検査の範囲が不明または部分的"
		case c.Observation == "active":
			p.Summary = "検出継続"
			if verified {
				p.Summary = "再発"
			}
		case c.Observation == "absent" || c.Observation == "resolved":
			verified = true
			p.Summary = "解消の証拠あり"
			if oldOrigin {
				p.Summary = "元の観測の再確認が必要"
			}
			if now.Sub(last) > actionObservationWindow {
				p.Summary = "過去の未検出（期限切れ）"
			}
		default:
			p.Summary = "再検査の結果不明"
		}
		p.Scan = proofTime(last) + " · " + p.Summary + " · " + c.Version + " · " + c.RunID
		p.History = append(p.History, p.Scan)
	}
	if len(in.Checks) > 0 && now.Sub(last) > actionObservationWindow {
		p.Summary = "再検査の期限切れ"
	}
	return p
}

func proofTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }
