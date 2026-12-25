package deploymentcollect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const (
	workerTag     = "11112222333344445555666677778888"
	versionA      = "11111111-1111-4111-8111-111111111111"
	versionB      = "22222222-2222-4222-8222-222222222222"
	deployA       = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	deployB       = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	buildID       = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	fixtureSHA    = "9f8e7d6c5b4a3210fedcba9876543210abcdef12"
	privateCanary = "fixture-private-value-must-not-escape"
)

var observed = time.Now().UTC().Add(2 * time.Hour)

type fixtureReader struct {
	active func(context.Context, CloudflareBinding) (CloudflareResponse, error)
	builds func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error)
}

func (f fixtureReader) ActiveDeployment(ctx context.Context, binding CloudflareBinding) (CloudflareResponse, error) {
	return f.active(ctx, binding)
}

func (f fixtureReader) VersionBuilds(ctx context.Context, binding CloudflareBinding, ids []string) (CloudflareResponse, error) {
	if f.builds == nil {
		return CloudflareResponse{}, errors.New("unexpected lookup")
	}
	return f.builds(ctx, binding, ids)
}

func deploymentDoc(id string, a, b int) []byte {
	return fmt.Appendf(nil, `{"success":true,"result":{"deployments":[{"id":"%s","created_on":"2020-01-01T00:00:00Z","strategy":"percentage","versions":[{"version_id":"%s","percentage":%d},{"version_id":"%s","percentage":%d}],"notes":"%s"}]}}`, id, versionA, a, versionB, b, privateCanary)
}

func buildDoc(version string) []byte {
	return fmt.Appendf(nil, `{"success":true,"result":{"builds":{"%s":{"build_uuid":"%s","build_outcome":"success","build_trigger_metadata":{"provider_account_name":"owner","repo_name":"project","provider_type":"github","commit_hash":"%s","environment_variables":{"VALUE":"%s"}},"trigger":{"external_script_id":"%s","repo_connection":{"provider_account_name":"owner","repo_name":"project","provider_type":"github"}}}}}}`, version, buildID, fixtureSHA, privateCanary, workerTag)
}

func okResponse(binding CloudflareBinding, body []byte) CloudflareResponse {
	return CloudflareResponse{Identity: binding.Identity, Status: 200, Body: body}
}

func fixtureStore(t *testing.T) (*store.Store, CloudflareBinding) {
	t.Helper()
	s, err := store.NewWithPath(filepath.Join(t.TempDir(), "fixture.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	at := observed.Add(-time.Hour)
	asset := model.Asset{ID: "00000000-0000-8000-8000-000000000002", Type: "filesystem", Provider: "trivy", Account: "fixture", NativeID: "project"}
	run := model.IngestRun{ID: "00000000-0000-8000-8000-000000000001", Connector: "trivy", Scope: "fixture", StartedAt: at, FinishedAt: &at, Result: "success", Coverage: "partial", Cursor: "sha256:" + strings.Repeat("a", 64)}
	finding := model.Finding{ID: "00000000-0000-8000-8000-000000000003", AssetID: asset.ID, Category: "vulnerability", Title: "Synthetic fixture", VulnerabilityID: "CVE-2026-1234", PackageName: "example", InstalledVersion: "1.0.0", CanonicalKey: `["CVE-2026-1234","npm","example","package-lock.json"]`, Severity: model.SeverityHigh, TriageStatus: "new", SourceStatus: "active", FirstSeen: at, LastSeen: at}
	observation := model.Observation{ID: "00000000-0000-8000-8000-000000000004", Source: "trivy", Account: "fixture", SourceFindingID: "fixture-finding", FindingID: finding.ID, IngestRunID: run.ID, ObservedAt: at, Fingerprint: strings.Repeat("b", 64)}
	if _, err := s.ImportSecurityFindings(t.Context(), run, []model.SecurityFinding{{Asset: asset, Finding: finding, Observation: observation}}); err != nil {
		t.Fatal(err)
	}
	return s, CloudflareBinding{Identity: model.DeploymentIdentity{AssetID: asset.ID, Repository: "owner/project", Environment: "prod", Provider: "cloudflare", Account: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "worker-one"}, WorkerTag: workerTag}
}

func saveCollectorBinding(t *testing.T, s *store.Store, b CloudflareBinding) store.CloudflareDeploymentBinding {
	t.Helper()
	ctx := t.Context()
	current, err := s.GetCloudflareDeploymentBinding(ctx, b.Identity.AssetID, b.Identity.Environment)
	if err != nil {
		t.Fatal(err)
	}
	if current != nil && current.Enabled && current.Identity == b.Identity && current.WorkerTag == b.WorkerTag {
		return *current
	}
	candidate := store.CloudflareDeploymentBinding{Identity: b.Identity, WorkerTag: b.WorkerTag, Enabled: true}
	if current != nil {
		candidate.Revision = current.Revision
	}
	saved, err := s.SaveCloudflareDeploymentBinding(ctx, candidate, func(ctx context.Context, id model.DeploymentIdentity) error {
		if id != b.Identity {
			return errors.New("wrong fixture identity")
		}
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return saved
}

func collectorFixture(t *testing.T, s *store.Store, b CloudflareBinding, r fixtureReader, now func() time.Time) *CloudflareCollector {
	t.Helper()
	_ = saveCollectorBinding(t, s, b)
	c, err := NewCloudflareCollector(t.Context(), b.Identity.AssetID, b.Identity.Environment, r, s)
	if err != nil {
		t.Fatal(err)
	}
	c.now = now
	return c
}

func TestCloudflareCollectorPersistsExactBindingAndObservedTimes(t *testing.T) {
	s, b := fixtureStore(t)
	assetsBefore, err := s.QueryAssets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	findingsBefore, err := s.QueryFindings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	clock := observed.Add(-time.Minute)
	reader := fixtureReader{
		active: func(_ context.Context, got CloudflareBinding) (CloudflareResponse, error) {
			if got != b {
				t.Fatal("wrong active binding")
			}
			clock = observed
			return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
		},
		builds: func(_ context.Context, got CloudflareBinding, ids []string) (CloudflareResponse, error) {
			if got != b || !reflect.DeepEqual(ids, []string{versionA, versionB}) {
				t.Fatalf("incorrect exact active versions: %+v", ids)
			}
			clock = observed.Add(2 * time.Minute)
			return okResponse(b, buildDoc(versionA)), nil
		},
	}
	c := collectorFixture(t, s, b, reader, func() time.Time { return clock })
	res, err := c.Collect(t.Context())
	if err != nil || res.Fetch.Result != model.DeploymentFetchSuccess || res.BuildLookupState != model.CloudflareBuildLookupSuccess {
		t.Fatalf("collect: %+v %v", res, err)
	}
	p, err := s.QueryDeploymentObservation(t.Context(), b.Identity, clock, time.Hour)
	if err != nil || p.State != model.DeploymentStateValid || p.LastSuccessful == nil || !p.LatestFetch.FinishedAt.Equal(observed) || !p.LastSuccessful.ObservedAt.Equal(observed) {
		t.Fatalf("incorrect persisted timestamps: %+v %v", p, err)
	}
	v := p.LastSuccessful.Versions
	if len(v) != 2 || *v[0].TrafficBasisPoints != 10000 || *v[1].TrafficBasisPoints != 0 || v[0].CommitEvidence == nil || !v[0].CommitEvidence.ObservedAt.Equal(clock) || v[0].CommitEvidence.SHA != fixtureSHA || v[1].CommitEvidence != nil {
		t.Fatalf("incorrect allocation/evidence: %+v", v)
	}
	for _, value := range []any{p, res} {
		raw, err := json.Marshal(value)
		if err != nil || strings.Contains(string(raw), privateCanary) {
			t.Fatalf("provider field escaped: %v", err)
		}
	}
	assetsAfter, err := s.QueryAssets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	findingsAfter, err := s.QueryFindings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(assetsBefore, assetsAfter) || !reflect.DeepEqual(findingsBefore, findingsAfter) {
		t.Fatal("asset/finding state changed")
	}
}

func TestCloudflareCollectorDelayedEnrichmentCannotOverwriteNewerRollback(t *testing.T) {
	s, b := fixtureStore(t)
	enrichmentStarted := make(chan struct{})
	allowFinish := make(chan struct{})
	defer func() {
		select {
		case <-allowFinish:
		default:
			close(allowFinish)
		}
	}()
	clockX := observed
	x := collectorFixture(t, s, b, fixtureReader{
		active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
			return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
		},
		builds: func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error) {
			close(enrichmentStarted)
			<-allowFinish
			clockX = observed.Add(3 * time.Minute)
			return okResponse(b, buildDoc(versionA)), nil
		},
	}, func() time.Time { return clockX })
	errCh := make(chan error, 1)
	go func() { _, err := x.Collect(t.Context()); errCh <- err }()
	<-enrichmentStarted
	// The second response is the authoritative newer rollback, despite using a previously created version.
	clockY := observed.Add(time.Minute)
	y := collectorFixture(t, s, b, fixtureReader{
		active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
			return okResponse(b, deploymentDoc(deployB, 0, 100)), nil
		},
		builds: func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error) {
			return okResponse(b, buildDoc(versionB)), nil
		},
	}, func() time.Time { return clockY })
	if res, err := y.Collect(t.Context()); err != nil || res.Fetch.Result != model.DeploymentFetchSuccess {
		t.Fatalf("rollback: %+v %v", res, err)
	}
	close(allowFinish)
	if err := <-errCh; !errors.Is(err, store.ErrDeploymentObservationConflict) {
		t.Fatalf("late snapshot wasn't rejected: %v", err)
	}
	p, err := s.QueryDeploymentObservation(t.Context(), b.Identity, observed.Add(4*time.Minute), time.Hour)
	if err != nil || p.LastSuccessful == nil || p.LastSuccessful.DeploymentID != deployB || !p.LatestFetch.FinishedAt.Equal(clockY) || *p.LastSuccessful.Versions[1].TrafficBasisPoints != 10000 {
		t.Fatalf("rollback overwritten: %+v %v", p, err)
	}
}

func TestCloudflareCollectorClassifiesOutcomeAndKeepsHistoricalSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active func(CloudflareBinding) (CloudflareResponse, error)
		want   model.DeploymentState
		reason model.DeploymentFailureKind
	}{
		{"empty", func(b CloudflareBinding) (CloudflareResponse, error) {
			return okResponse(b, []byte(`{"success":true,"result":{"deployments":[]}}`)), nil
		}, model.DeploymentStateEmpty, ""},
		{"permission", func(b CloudflareBinding) (CloudflareResponse, error) {
			return CloudflareResponse{Identity: b.Identity, Status: 403, Body: []byte(privateCanary)}, nil
		}, model.DeploymentStateFailed, model.DeploymentFailurePermission},
		{"rate limited", func(b CloudflareBinding) (CloudflareResponse, error) {
			return CloudflareResponse{Identity: b.Identity, Status: 429}, nil
		}, model.DeploymentStateFailed, model.DeploymentFailureRateLimited},
		{"timeout", func(b CloudflareBinding) (CloudflareResponse, error) {
			return CloudflareResponse{}, fmt.Errorf("%s: %w", privateCanary, context.DeadlineExceeded)
		}, model.DeploymentStateFailed, model.DeploymentFailureTimeout},
		{"transport", func(b CloudflareBinding) (CloudflareResponse, error) {
			return CloudflareResponse{}, errors.New(privateCanary)
		}, model.DeploymentStateFailed, model.DeploymentFailureOther},
		{"malformed", func(b CloudflareBinding) (CloudflareResponse, error) {
			return okResponse(b, []byte(privateCanary)), nil
		}, model.DeploymentStateFailed, model.DeploymentFailureOther},
		{"foreign", func(b CloudflareBinding) (CloudflareResponse, error) {
			b.Identity.Environment = "other"
			return okResponse(b, deploymentDoc(deployB, 0, 100)), nil
		}, model.DeploymentStateFailed, model.DeploymentFailureOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, b := fixtureStore(t)
			b.WorkerTag = ""
			clock := observed
			r := fixtureReader{active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
				return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
			}, builds: func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error) {
				t.Fatal("unexpected builds lookup")
				return CloudflareResponse{}, nil
			}}
			c := collectorFixture(t, s, b, r, func() time.Time { return clock })
			if _, err := c.Collect(t.Context()); err != nil {
				t.Fatal(err)
			}
			clock = observed.Add(time.Minute)
			b.WorkerTag = workerTag
			r.active = func(context.Context, CloudflareBinding) (CloudflareResponse, error) { return tc.active(b) }
			c = collectorFixture(t, s, b, r, func() time.Time { return clock })
			res, err := c.Collect(t.Context())
			if err != nil || res.Fetch.FailureKind != tc.reason || res.BuildLookupState != model.CloudflareBuildLookupNotChecked {
				t.Fatalf("result: %+v %v", res, err)
			}
			p, err := s.QueryDeploymentObservation(t.Context(), b.Identity, clock, time.Hour)
			if err != nil || p.State != tc.want || p.LastSuccessful == nil || p.LastSuccessful.DeploymentID != deployA || p.LatestFetch.FailureKind != tc.reason {
				t.Fatalf("wrong projection %+v %v", p, err)
			}
		})
	}
}

func TestCloudflareCollectorOptionalBuildFailureKeepsFreshAllocation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		builds func(CloudflareBinding) (CloudflareResponse, error)
	}{
		{"not authorized", func(b CloudflareBinding) (CloudflareResponse, error) {
			return CloudflareResponse{Identity: b.Identity, Status: 403}, nil
		}},
		{"mismatched", func(b CloudflareBinding) (CloudflareResponse, error) {
			b.Identity.Target = "another"
			return okResponse(b, buildDoc(versionA)), nil
		}},
		{"malformed", func(b CloudflareBinding) (CloudflareResponse, error) {
			return okResponse(b, []byte(privateCanary)), nil
		}},
		{"timeout", func(CloudflareBinding) (CloudflareResponse, error) {
			return CloudflareResponse{}, context.DeadlineExceeded
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, b := fixtureStore(t)
			c := collectorFixture(t, s, b, fixtureReader{
				active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
					return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
				},
				builds: func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error) { return tc.builds(b) },
			}, func() time.Time { return observed })
			res, err := c.Collect(t.Context())
			if err != nil || res.Fetch.Result != model.DeploymentFetchSuccess || res.BuildLookupState != model.CloudflareBuildLookupFailed {
				t.Fatalf("result: %+v %v", res, err)
			}
			p, err := s.QueryDeploymentObservation(t.Context(), b.Identity, observed, time.Hour)
			if err != nil || p.State != model.DeploymentStateValid || p.LastSuccessful == nil || p.LastSuccessful.Versions[0].CommitEvidence != nil {
				t.Fatalf("allocation erased or invalid evidence attached: %+v %v", p, err)
			}
		})
	}
}

func TestCloudflareCollectorRefusesMissingDisabledOrCancelledBindingBeforeProvider(t *testing.T) {
	s, b := fixtureStore(t)
	reader := fixtureReader{active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
		t.Fatal("provider called unexpectedly")
		return CloudflareResponse{}, nil
	}}
	ctx := t.Context()
	if _, err := NewCloudflareCollector(ctx, b.Identity.AssetID, "unknown", reader, s); err == nil {
		t.Fatal("unconfigured environment accepted")
	}
	if _, err := NewCloudflareCollector(ctx, "does-not-exist", b.Identity.Environment, reader, s); !errors.Is(err, store.ErrDeploymentAssetMissing) {
		t.Fatalf("missing asset: %v", err)
	}
	c := collectorFixture(t, s, b, reader, func() time.Time { return observed })
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.Collect(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	cfg, err := s.GetCloudflareDeploymentBinding(ctx, b.Identity.AssetID, b.Identity.Environment)
	if err != nil || cfg == nil {
		t.Fatalf("fixture configuration: %v", err)
	}
	cfg.Enabled = false
	if _, err = s.SaveCloudflareDeploymentBinding(ctx, *cfg, func(ctx context.Context, id model.DeploymentIdentity) error {
		if id != b.Identity {
			return errors.New("wrong fixture identity")
		}
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCloudflareCollector(ctx, b.Identity.AssetID, b.Identity.Environment, reader, s); err == nil {
		t.Fatal("disabled configuration accepted")
	}
	if _, err := c.Collect(ctx); !errors.Is(err, store.ErrDeploymentBindingConflict) {
		t.Fatalf("stale collector should be blocked before provider: %v", err)
	}
	p, err := s.QueryDeploymentObservation(ctx, b.Identity, observed, time.Hour)
	if err != nil || p.State != model.DeploymentStateMissing {
		t.Fatalf("unexpected state: %+v %v", p, err)
	}
}

func TestCloudflareCollectorUsesOnlySavedDestination(t *testing.T) {
	s, b := fixtureStore(t)
	_ = saveCollectorBinding(t, s, b)
	reader := fixtureReader{active: func(_ context.Context, scoped CloudflareBinding) (CloudflareResponse, error) {
		if scoped != b {
			t.Fatal("wrong saved provider scope")
		}
		return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
	}}
	c, err := NewCloudflareCollector(t.Context(), b.Identity.AssetID, b.Identity.Environment, reader, s)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return observed }
	if result, err := c.Collect(t.Context()); err != nil || result.Fetch.Result != model.DeploymentFetchSuccess {
		t.Fatalf("configured scope failed: %+v %v", result, err)
	}
}

func TestCloudflareCollectorCancellationDuringMetadataPreventsPersistence(t *testing.T) {
	for _, phase := range []string{"active", "builds"} {
		t.Run(phase, func(t *testing.T) {
			s, b := fixtureStore(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := collectorFixture(t, s, b, fixtureReader{
				active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
					if phase == "active" {
						cancel()
					}
					return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
				},
				builds: func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error) {
					if phase == "active" {
						t.Fatal("lookup after cancellation")
					}
					cancel()
					return okResponse(b, buildDoc(versionA)), nil
				},
			}, func() time.Time { return observed })
			if _, err := c.Collect(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled during %s: %v", phase, err)
			}
			p, err := s.QueryDeploymentObservation(t.Context(), b.Identity, observed, time.Hour)
			if err != nil || p.State != model.DeploymentStateMissing {
				t.Fatalf("cancelled attempt persisted: %+v %v", p, err)
			}
		})
	}
}

func TestCloudflareCollectorRejectsBuildTimeBeforeActiveObservation(t *testing.T) {
	for _, badTime := range []time.Time{observed.Add(-time.Minute), {}} {
		s, b := fixtureStore(t)
		clock := observed
		clockRecovered := false
		c := collectorFixture(t, s, b, fixtureReader{
			active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
				return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
			},
			builds: func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error) {
				clock = badTime
				clockRecovered = true
				return okResponse(b, buildDoc(versionA)), nil
			},
		}, func() time.Time {
			at := clock
			if clockRecovered {
				clock = observed.Add(time.Minute)
			}
			return at
		})
		res, err := c.Collect(t.Context())
		if err != nil || res.BuildLookupState != model.CloudflareBuildLookupFailed || res.Fetch.Result != model.DeploymentFetchSuccess {
			t.Fatalf("bad time %v: %+v %v", badTime, res, err)
		}
		p, err := s.QueryDeploymentObservation(t.Context(), b.Identity, clock, time.Hour)
		if err != nil || p.State != model.DeploymentStateValid || p.LastSuccessful == nil || !p.LastSuccessful.ObservedAt.Equal(observed) || p.LastSuccessful.Versions[0].CommitEvidence != nil {
			t.Fatalf("bad build evidence accepted: %+v %v", p, err)
		}
	}
}

// A stale collector must not persist a response that arrives after an
// administrative disable/re-enable of the same target.
func TestCloudflareCollectorStaleRevisionCannotSaveAfterReenable(t *testing.T) {
	s, b := fixtureStore(t)
	authorize := func(_ context.Context, id model.DeploymentIdentity) error {
		if id != b.Identity {
			return errors.New("wrong fixture identity")
		}
		return nil
	}
	cfg, err := s.SaveCloudflareDeploymentBinding(t.Context(), store.CloudflareDeploymentBinding{Identity: b.Identity, WorkerTag: b.WorkerTag, Enabled: true}, authorize)
	if err != nil {
		t.Fatal(err)
	}
	clock := cfg.ConfiguredAt.Add(time.Hour)
	c := collectorFixture(t, s, b, fixtureReader{
		active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
			cfg.Enabled = false
			cfg, err = s.SaveCloudflareDeploymentBinding(t.Context(), cfg, authorize)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Enabled = true
			cfg, err = s.SaveCloudflareDeploymentBinding(t.Context(), cfg, authorize)
			if err != nil {
				t.Fatal(err)
			}
			clock = cfg.ConfiguredAt.Add(2 * time.Hour)
			return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
		},
		builds: func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error) {
			t.Error("build lookup after binding revocation")
			return okResponse(b, buildDoc(versionA)), nil
		},
	}, func() time.Time { return clock })
	if _, err := c.Collect(t.Context()); !errors.Is(err, store.ErrDeploymentBindingConflict) {
		t.Errorf("expected stale revision conflict, got %v", err)
	}
	p, err := s.QueryDeploymentObservation(t.Context(), b.Identity, clock, time.Hour)
	if err != nil || p.State != model.DeploymentStateMissing {
		t.Fatalf("stale revision persisted: %+v %v", p, err)
	}
}

func TestCloudflareCollectorRevisionChangeDuringBuildLookupCannotPersist(t *testing.T) {
	s, b := fixtureStore(t)
	cfg := saveCollectorBinding(t, s, b)
	clock := cfg.ConfiguredAt.Add(time.Hour)
	c := collectorFixture(t, s, b, fixtureReader{
		active: func(context.Context, CloudflareBinding) (CloudflareResponse, error) {
			return okResponse(b, deploymentDoc(deployA, 100, 0)), nil
		},
		builds: func(context.Context, CloudflareBinding, []string) (CloudflareResponse, error) {
			// Even editing the optional tag while keeping the same destination
			// creates a new revision. Do not save old data under the new scope.
			cfg.WorkerTag = ""
			newConfig, err := s.SaveCloudflareDeploymentBinding(t.Context(), cfg, func(ctx context.Context, id model.DeploymentIdentity) error {
				if id != b.Identity {
					return errors.New("wrong fixture identity")
				}
				return ctx.Err()
			})
			if err != nil {
				t.Fatal(err)
			}
			clock = newConfig.ConfiguredAt.Add(2 * time.Hour)
			return okResponse(b, buildDoc(versionA)), nil
		},
	}, func() time.Time { return clock })
	if _, err := c.Collect(t.Context()); !errors.Is(err, store.ErrDeploymentBindingConflict) {
		t.Fatalf("stale save should fail transaction guard: %v", err)
	}
	p, err := s.QueryDeploymentObservation(t.Context(), b.Identity, clock, time.Hour)
	if err != nil || p.State != model.DeploymentStateMissing {
		t.Fatalf("stale observation persisted: %+v %v", p, err)
	}
}
