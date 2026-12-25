package store

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestResolutionProofRequiresSameDeploymentAndRescan(t *testing.T) {
	f := remediationFixtureForEnvironment(t, "production")
	r := f.approve(t)
	r, err := f.w.Execute(t.Context(), f.author, r.Key)
	if err != nil {
		t.Fatal(err)
	}
	work, err := f.s.GetFindingWorkDetail(t.Context(), r.Preview.Target.FindingID, 10, 0, f.now)
	if err != nil {
		t.Fatal(err)
	}
	e := work.Evidence[r.Preview.Target.FindingID]
	in := proofInput{FindingID: e.ID, ObservationID: e.ObservationID, Receipt: r.Receipt, MergeSHA: strings.Repeat("2", 40), MergedAt: f.now.Add(time.Second)}
	in.CI.Repository, in.CI.Commit, in.CI.Digest, in.CI.Result, in.CI.RunID, in.CI.FinishedAt = e.CIRepository, in.MergeSHA, r.Receipt.Replacement, "success", 42, f.now.Add(2*time.Second)
	d := &in.Deployment
	d.Environment, d.AssetID, d.Target, d.Digest, d.Commit, d.Result, d.At = e.AssetEnvironment, e.AssetID, e.CITarget, in.CI.Digest, in.MergeSHA, "success", f.now.Add(3*time.Second)
	c := f.evidence(r, 1)
	in.Checks = []RemediationCheck{c}
	check := func(v proofInput, want string) {
		t.Helper()
		data, err := json.Marshal([]proofInput{v})
		if err != nil {
			t.Fatal(err)
		}
		set, err := readProofSet(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		got := set.Resolve(e, f.now)
		if got.Summary != want {
			t.Fatalf("want %s got %+v", want, got)
		}
		if want == "再発" && (len(got.History) != 2 || !strings.Contains(got.History[0], "解消の証拠あり")) {
			t.Fatal("history lost")
		}
	}
	check(in, "解消の証拠あり")
	v := in
	v.Deployment.Digest = e.ImageDigest
	check(v, "配備待ち")
	v = in
	v.CI.Commit = e.CICommit
	check(v, "証拠不足")
	v = in
	v.Receipt.Merged = false
	check(v, "証拠不足")
	v = in
	v.Checks = nil
	check(v, "再検査待ち")
	for _, tc := range []struct {
		change func(*RemediationCheck)
		want   string
	}{
		{func(c *RemediationCheck) { c.AssetID = f.other.Asset.ID }, "再検査を照合できません"},
		{func(c *RemediationCheck) { c.Environment = "staging" }, "再検査を照合できません"},
		{func(c *RemediationCheck) { c.Resource = e.ImageDigest }, "再検査を照合できません"},
		{func(c *RemediationCheck) { c.StartedAt = d.At }, "再検査を照合できません"},
		{func(c *RemediationCheck) { c.Result = "failed" }, "再検査失敗"},
		{func(c *RemediationCheck) { c.Coverage = "partial" }, "再検査の範囲が不明または部分的"},
	} {
		v = in
		v.Checks = []RemediationCheck{c}
		tc.change(&v.Checks[0])
		check(v, tc.want)
	}
	again := f.evidence(r, 2)
	again.Observation = "active"
	in.Checks = append(in.Checks, again)
	check(in, "再発")
	v = in
	v.Checks = []RemediationCheck{c, c}
	check(v, "再検査を照合できません")
	v = in
	v.Checks = []RemediationCheck{c}
	f.now = c.FinishedAt.Add(actionObservationWindow + time.Nanosecond)
	check(v, "再検査の期限切れ")
	f.now = c.FinishedAt
	e.Coverage = "partial"
	check(v, "再検査待ち")
	if _, err := readProofSet(strings.NewReader("[{},{}]")); err == nil {
		t.Fatal("bad identity accepted")
	}
}
