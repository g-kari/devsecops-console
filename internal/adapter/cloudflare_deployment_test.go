package adapter

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const cfVersionA = "11111111-1111-4111-8111-111111111111"
const cfVersionB = "22222222-2222-4222-8222-222222222222"
const cfDeployA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const cfBuildA = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
const cfWorkerTag = "11112222333344445555666677778888"
const cfFixtureSHA = "9f8e7d6c5b4a3210fedcba9876543210abcdef12"
const cfCanary = "fixture-private-value-should-never-be-returned"

var cfObservationTime = time.Date(2026, 12, 25, 7, 0, 0, 0, time.UTC)
var cfFixtureBinding = model.DeploymentIdentity{AssetID: "asset-1", Repository: "owner/project", Environment: "prod", Provider: "cloudflare", Account: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "worker-one"}

func cfListFixture(versions string) string {
	return `{"success":true,"errors":[],"result":{"deployments":[{"id":"` + cfDeployA + `","created_on":"2026-12-25T06:00:00Z","strategy":"percentage","versions":[` + versions + `],"annotations":{"workers/message":"` + cfCanary + `"}},{"id":"older-ignored"}]}}`
}
func cfVersionFixture(id, pct string) string {
	return `{"version_id":"` + id + `","percentage":` + pct + `}`
}
func cfActiveFixture(t *testing.T) *model.DeploymentSnapshot {
	t.Helper()
	s, err := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(cfListFixture(cfVersionFixture(cfVersionA, "90")+","+cfVersionFixture(cfVersionB, "10"))), cfObservationTime)
	if err != nil || s == nil {
		t.Fatalf("active deployment: %v", err)
	}
	return s
}
func TestCloudflareDeploymentDecode(t *testing.T) {
	t.Run("first active deployment and exact fractional traffic", func(t *testing.T) {
		s, err := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(cfListFixture(cfVersionFixture(cfVersionA, "90.01")+","+cfVersionFixture(cfVersionB, "9.9900"))), cfObservationTime)
		if err != nil || s == nil {
			t.Fatalf("decode: %v", err)
		}
		if s.DeploymentID != cfDeployA || s.EvidenceID != cfDeployA || !s.ObservedAt.Equal(cfObservationTime) || len(s.Versions) != 2 || *s.Versions[0].TrafficBasisPoints != 9001 || *s.Versions[1].TrafficBasisPoints != 999 {
			t.Fatal("incorrect active deployment projection")
		}
		b, _ := json.Marshal(s)
		if strings.Contains(string(b), cfCanary) {
			t.Fatal("irrelevant provider data retained")
		}
	})
	t.Run("genuinely empty and incomplete results differ", func(t *testing.T) {
		s, err := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(`{"success":true,"errors":[],"result":{"deployments":[]}}`), cfObservationTime)
		if err != nil || s != nil {
			t.Fatalf("empty: %v", err)
		}
		for _, bad := range []string{`{"success":true,"result":{}}`, `{"success":true,"result":{"deployments":null}}`, `{"success":false,"errors":[{"message":"` + cfCanary + `"}]}`, `{"success":true,"result":{"deployments":[]},"result_info":{"page":2}}`} {
			if s, e := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(bad), cfObservationTime); e == nil || s != nil || strings.Contains(e.Error(), cfCanary) {
				t.Fatal("missing or rejected response accepted or leaked")
			}
		}
	})
	for _, tc := range []struct{ name, versions string }{
		{"sub-basis-point", cfVersionFixture(cfVersionA, "99.999") + "," + cfVersionFixture(cfVersionB, "0.001")},
		{"underallocated", cfVersionFixture(cfVersionA, "99")},
		{"overallocated", cfVersionFixture(cfVersionA, "100") + "," + cfVersionFixture(cfVersionB, "1")},
		{"duplicate version", cfVersionFixture(cfVersionA, "90") + "," + cfVersionFixture(cfVersionA, "10")},
		{"missing percentage", `{"version_id":"` + cfVersionA + `"}`},
		{"string percentage", cfVersionFixture(cfVersionA, `"100"`)},
		{"negative", cfVersionFixture(cfVersionA, "-1")},
		{"bad version ID", cfVersionFixture("wrong", "100")},
		{"empty deployment", ""},
		{"null percentage", cfVersionFixture(cfVersionA, "null")},
		{"duplicate JSON percentage", `{"version_id":"` + cfVersionA + `","percentage":10,"percentage":100}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, e := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(cfListFixture(tc.versions)), cfObservationTime)
			if s != nil || e == nil {
				t.Fatal("invalid allocation accepted")
			}
		})
	}
	t.Run("wrong source binding", func(t *testing.T) {
		other := cfFixtureBinding
		other.Target = "other"
		s, e := DecodeCloudflareActiveDeployment(cfFixtureBinding, other, []byte(cfListFixture(cfVersionFixture(cfVersionA, "100"))), cfObservationTime)
		if s != nil || e == nil {
			t.Fatal("wrong target accepted")
		}
	})
	t.Run("invalid active never falls back", func(t *testing.T) {
		raw := strings.Replace(cfListFixture(cfVersionFixture(cfVersionA, "100")), `"strategy":"percentage"`, `"strategy":"unknown"`, 1)
		if s, e := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(raw), cfObservationTime); s != nil || e == nil {
			t.Fatal("unknown strategy accepted")
		}
	})
	t.Run("future deployment", func(t *testing.T) {
		raw := strings.Replace(cfListFixture(cfVersionFixture(cfVersionA, "100")), "2026-12-25T06:00:00Z", "2026-12-25T08:00:00Z", 1)
		if s, e := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(raw), cfObservationTime); s != nil || e == nil {
			t.Fatal("future deployment accepted")
		}
	})
	t.Run("oversized response", func(t *testing.T) {
		if s, e := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(strings.Repeat(" ", 4*1024*1024+1)), cfObservationTime); s != nil || e == nil {
			t.Fatal("oversized response accepted")
		}
	})
}

func cfBuildFixture(owner, repo, worker, hash, outcome string) string {
	return `{"build_uuid":"` + cfBuildA + `","build_outcome":"` + outcome + `","build_trigger_metadata":{"provider_account_name":"` + owner + `","repo_name":"` + repo + `","provider_type":"github","commit_hash":"` + hash + `","environment_variables":{"PRIVATE":"` + cfCanary + `"}},"trigger":{"external_script_id":"` + worker + `","repo_connection":{"provider_account_name":"` + owner + `","repo_name":"` + repo + `","provider_type":"github"}}}`
}
func cfBuildEnvelope(key, body string) string {
	return `{"success":true,"errors":[],"result":{"builds":{"` + key + `":` + body + `}}}`
}

func TestCloudflareInconsistentPagination(t *testing.T) {
	empty := `{"success":true,"result":{"deployments":[]},"result_info":`
	for _, info := range []string{`{"page":1,"total_pages":2}`, `{"page":1,"total_count":1}`, `{"total_pages":-1}`, `{"count":1}`} {
		if s, e := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(empty+info+"}"), cfObservationTime); s != nil || e == nil {
			t.Errorf("inconsistent empty response accepted: %s", info)
		}
	}
	active := strings.TrimSuffix(cfListFixture(cfVersionFixture(cfVersionA, "100")), "}")
	for _, info := range []string{`{"total_pages":0}`, `{"count":1}`, `{"total_count":1}`} {
		if s, e := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(active+`,"result_info":`+info+"}"), cfObservationTime); s != nil || e == nil {
			t.Errorf("inconsistent active response accepted: %s", info)
		}
	}
	// Only the first page is needed when its actual records and metadata
	// agree. Do not reject a legitimate paginated historical deployment list.
	if result, err := DecodeCloudflareActiveDeployment(cfFixtureBinding, cfFixtureBinding, []byte(active+`,"result_info":{"page":1,"total_pages":2,"count":2,"total_count":3}}`), cfObservationTime); err != nil || result == nil || result.DeploymentID != cfDeployA {
		t.Fatalf("valid first page discarded: %v", err)
	}
	s := cfActiveFixture(t)
	if l, err := DecodeCloudflareVersionBuilds(cfFixtureBinding, cfFixtureBinding, cfWorkerTag, s, []string{cfVersionA, cfVersionB}, []byte(`{"success":true,"result":{"builds":{}},"result_info":{"page":1,"count":0,"total_count":0,"total_pages":0}}`), cfObservationTime); err != nil || l == nil || len(l.Records) != 0 {
		t.Fatalf("confirmed empty page discarded: %v", err)
	}
	for _, info := range []string{`{"total_pages":-1}`, `{"count":1}`, `{"total_count":1}`} {
		raw := `{"success":true,"result":{"builds":{}},"result_info":` + info + "}"
		if l, e := DecodeCloudflareVersionBuilds(cfFixtureBinding, cfFixtureBinding, cfWorkerTag, s, []string{cfVersionA, cfVersionB}, []byte(raw), cfObservationTime); l != nil || e == nil {
			t.Errorf("inconsistent builds accepted: %s", info)
		}
	}
}
func TestCloudflareMalformedSHADoesNotEraseBuild(t *testing.T) {
	s := cfActiveFixture(t)
	for _, value := range []string{"null", "42", `{"unexpected":"private-placeholder"}`, `["invalid"]`} {
		raw := strings.Replace(cfBuildFixture("owner", "project", cfWorkerTag, cfFixtureSHA, "success"), `"commit_hash":"`+cfFixtureSHA+`"`, `"commit_hash":`+value, 1)
		l, e := DecodeCloudflareVersionBuilds(cfFixtureBinding, cfFixtureBinding, cfWorkerTag, s, []string{cfVersionA, cfVersionB}, []byte(cfBuildEnvelope(cfVersionA, raw)), cfObservationTime)
		if e != nil || l == nil {
			t.Fatalf("decode: %v", e)
		}
		record := l.Records[cfVersionA]
		if record.BuildID != cfBuildA || record.Outcome != model.CloudflareBuildOutcomeSuccess {
			t.Errorf("build erased for %s", value)
		}
		if value == "null" && record.SHA != "" {
			t.Error("null SHA not missing")
		}
		if value != "null" && record.SHA != "invalid" {
			t.Error("bad SHA not rejected/redacted")
		}
	}
}
func TestCloudflareBuildLookupDecode(t *testing.T) {
	ids := []string{cfVersionA, cfVersionB}
	snapshot := cfActiveFixture(t)
	observed := cfObservationTime.Add(time.Minute)
	decode := func(raw string) (*model.CloudflareBuildLookup, error) {
		return DecodeCloudflareVersionBuilds(cfFixtureBinding, cfFixtureBinding, cfWorkerTag, snapshot, ids, []byte(raw), observed)
	}
	t.Run("split and unmatched build", func(t *testing.T) {
		l, e := decode(cfBuildEnvelope(cfVersionA, cfBuildFixture("owner", "project", cfWorkerTag, cfFixtureSHA, "success")))
		if e != nil || l == nil {
			t.Fatalf("decode: %v", e)
		}
		if l.State != model.CloudflareBuildLookupSuccess || len(l.Records) != 1 || l.Records[cfVersionA].SHA != cfFixtureSHA || l.Records[cfVersionA].Outcome != model.CloudflareBuildOutcomeSuccess {
			t.Fatal("wrong build result")
		}
		fetch := model.DeploymentFetch{Identity: cfFixtureBinding, FinishedAt: cfObservationTime, Result: model.DeploymentFetchSuccess}
		c, e := model.ComposeCloudflareDeployment(cfFixtureBinding, true, snapshot, &fetch, nil, nil, l, observed, time.Hour)
		if e != nil || c.BuildLinks[cfVersionA].State != model.DeploymentEnrichmentVerified || c.BuildLinks[cfVersionB].State != model.DeploymentEnrichmentMissing {
			t.Fatalf("composition mismatch: %v", e)
		}
		b, _ := json.Marshal(l)
		if strings.Contains(string(b), cfCanary) {
			t.Fatal("private build metadata retained")
		}
	})
	t.Run("wrong repository or worker rejected without copying metadata", func(t *testing.T) {
		for _, f := range []string{cfBuildFixture("other", "project", cfWorkerTag, cfFixtureSHA, "success"), cfBuildFixture("owner", "project", "bad-tag", cfFixtureSHA, "success"), strings.Replace(cfBuildFixture("owner", "project", cfWorkerTag, cfFixtureSHA, "success"), `"repo_connection":{"provider_account_name":"owner"`, `"repo_connection":{"provider_account_name":"other"`, 1)} {
			l, e := decode(cfBuildEnvelope(cfVersionA, f))
			if e != nil || l == nil {
				t.Fatalf("decode: %v", e)
			}
			r, ok := l.Records[cfVersionA]
			if !ok || r.BuildID != "" || r.SHA != "" {
				t.Fatal("mismatched build promoted")
			}
		}
	})
	t.Run("malformed SHA redacted but build still known", func(t *testing.T) {
		l, e := decode(cfBuildEnvelope(cfVersionA, cfBuildFixture("owner", "project", cfWorkerTag, cfCanary, "fail")))
		if e != nil || l == nil {
			t.Fatalf("decode: %v", e)
		}
		r := l.Records[cfVersionA]
		if r.BuildID != cfBuildA || r.SHA == "" || r.SHA == cfCanary || r.Outcome != model.CloudflareBuildOutcomeNonSuccess {
			t.Fatal("malformed SHA or build outcome misrepresented")
		}
	})
	t.Run("empty successful lookup and unknown outcome", func(t *testing.T) {
		l, e := decode(`{"success":true,"result":{"builds":{}}}`)
		if e != nil || l == nil || len(l.Records) != 0 || l.State != model.CloudflareBuildLookupSuccess {
			t.Fatal("empty lookup misrepresented")
		}
		l, e = decode(cfBuildEnvelope(cfVersionA, cfBuildFixture("owner", "project", cfWorkerTag, "", "future")))
		if e != nil || l.Records[cfVersionA].Outcome != model.CloudflareBuildOutcomeUnknown {
			t.Fatal("unknown outcome assumed")
		}
	})
	t.Run("query and response mismatch", func(t *testing.T) {
		for _, q := range [][]string{{cfVersionA}, {cfVersionA, cfVersionA}} {
			if l, e := DecodeCloudflareVersionBuilds(cfFixtureBinding, cfFixtureBinding, cfWorkerTag, snapshot, q, []byte(`{"success":true,"result":{"builds":{}}}`), observed); e == nil || l != nil {
				t.Fatal("incomplete query accepted")
			}
		}
		for _, raw := range []string{cfBuildEnvelope("33333333-3333-4333-8333-333333333333", cfBuildFixture("owner", "project", cfWorkerTag, cfFixtureSHA, "success")), `{"success":true,"result":{}}`, `{"success":false,"errors":[{"message":"` + cfCanary + `"}]}`, `{"success":true,"result":{"builds":{}},"result_info":{"total_pages":2}}`} {
			if l, e := decode(raw); e == nil || l != nil || strings.Contains(e.Error(), cfCanary) {
				t.Fatal("unexpected response accepted or leaked")
			}
		}
	})
}
