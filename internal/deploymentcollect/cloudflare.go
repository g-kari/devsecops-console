// Package deploymentcollect connects authorized, read-only deployment metadata
// sources to normalized observations. It does not implement a network client,
// credential management, background scheduling, or finding transitions.
package deploymentcollect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// CloudflareBinding is one explicitly configured asset/environment destination.
// WorkerTag is optional; without it the collector does not look up build metadata.
type CloudflareBinding struct {
	Identity  model.DeploymentIdentity
	WorkerTag string
}

// CloudflareResponse carries a read-only metadata response and the independently
// established scope of that response. A reader must derive Identity from its
// authorized source, never from unauthenticated response content. Body is used
// only during normalization; it is neither persisted nor returned.
type CloudflareResponse struct {
	Identity model.DeploymentIdentity
	Status   int
	Body     []byte
}

// CloudflareMetadataReader is implemented by the existing authorized provider
// integration when wired. It receives only configured bindings and exact
// active version IDs; implementations must use the fixed official read-only
// metadata operations and honor cancellation.
type CloudflareMetadataReader interface {
	ActiveDeployment(context.Context, CloudflareBinding) (CloudflareResponse, error)
	VersionBuilds(context.Context, CloudflareBinding, []string) (CloudflareResponse, error)
}

// ObservationStore loads an explicitly persisted binding and atomically guards
// observation writes with its enabled revision. Implementations must not
// substitute an inferred or request-supplied target for saved configuration.
type ObservationStore interface {
	GetCloudflareDeploymentBinding(context.Context, string, string) (*store.CloudflareDeploymentBinding, error)
	QueryConfiguredCloudflareDeploymentObservation(context.Context, store.CloudflareDeploymentBinding, time.Time, time.Duration) (model.DeploymentProjection, error)
	RecordConfiguredCloudflareDeploymentObservation(context.Context, store.CloudflareDeploymentBinding, model.DeploymentFetch, *model.DeploymentSnapshot, time.Time) error
}

// CloudflareCollectionResult describes the recorded core attempt and optional
// enrichment outcome separately. A failed metadata attempt can be recorded
// successfully. Lookup state and links are returned for this attempt only;
// the current store persists normalized commit evidence but not lookup history.
type CloudflareCollectionResult struct {
	Fetch               model.DeploymentFetch
	BuildLookupState    model.CloudflareBuildLookupState
	BuildLinks          map[string]model.CloudflareVersionBuildLink
	VersionCommitStates map[string]model.DeploymentEnrichmentState
}

// CloudflareCollector binds an enabled persisted configuration revision to a
// read-only metadata reader and an observation store. Every attempt rechecks
// the revision before each provider read and atomically before saving. Future
// live integrations must also cancel in-flight provider reads on revocation;
// no database read lock is held across the provider call.
type CloudflareCollector struct {
	configured store.CloudflareDeploymentBinding
	binding    CloudflareBinding
	reader     CloudflareMetadataReader
	store      ObservationStore
	now        func() time.Time
}

// NewCloudflareCollector selects the saved exact asset/environment binding.
// The caller cannot provide a different provider/account/target for collection.
// The caller must have scope authorization for the asset and provision a
// reader whose read-only grant matches the configured destination.
func NewCloudflareCollector(ctx context.Context, assetID, environment string, reader CloudflareMetadataReader, observations ObservationStore) (*CloudflareCollector, error) {
	if reader == nil || observations == nil {
		return nil, errors.New("cloudflare collection: missing trusted dependency")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	configured, err := observations.GetCloudflareDeploymentBinding(ctx, assetID, environment)
	if err != nil {
		return nil, fmt.Errorf("read cloudflare collection configuration: %w", err)
	}
	if configured == nil || !configured.Enabled || configured.Revision <= 0 || configured.Identity.Provider != "cloudflare" ||
		configured.Identity.AssetID != assetID || configured.Identity.Environment != environment {
		return nil, errors.New("cloudflare collection: destination is not configured or enabled")
	}
	return &CloudflareCollector{configured: *configured, binding: CloudflareBinding{Identity: configured.Identity, WorkerTag: configured.WorkerTag}, reader: reader, store: observations, now: time.Now}, nil
}

func classifyFailure(response CloudflareResponse, err error, expected model.DeploymentIdentity) model.DeploymentFailureKind {
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return model.DeploymentFailureTimeout
		}
		return model.DeploymentFailureOther
	}
	if response.Identity != expected {
		return model.DeploymentFailureOther
	}
	switch response.Status {
	case 200:
		return ""
	case 401, 403:
		return model.DeploymentFailurePermission
	case 429:
		return model.DeploymentFailureRateLimited
	case 408, 504:
		return model.DeploymentFailureTimeout
	default:
		return model.DeploymentFailureOther
	}
}

// Collect records one metadata attempt. The authoritative deployment response
// receipt is the completion of that attempt; both fetch.FinishedAt and
// snapshot.ObservedAt use that instant, before any optional Builds lookup.
// Later build evidence has its own observation time. Consequently a delayed
// lookup cannot make a superseded deployment overwrite a newer observation.
// Provider failures are represented by classified, recorded results rather
// than raw errors. Cancellation or a persistence conflict returns an error
// and no successful result.
func (c *CloudflareCollector) Collect(ctx context.Context) (CloudflareCollectionResult, error) {
	if err := ctx.Err(); err != nil {
		return CloudflareCollectionResult{}, err
	}
	id := c.binding.Identity
	start := c.now()
	// Fail closed if the configured asset no longer exists or its stored
	// metadata is invalid. No provider operation is attempted in that case.
	if _, err := c.store.QueryConfiguredCloudflareDeploymentObservation(ctx, c.configured, start, time.Minute); err != nil {
		return CloudflareCollectionResult{}, fmt.Errorf("check configured deployment asset: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return CloudflareCollectionResult{}, err
	}
	response, err := c.reader.ActiveDeployment(ctx, c.binding)
	at := c.now()
	if err := ctx.Err(); err != nil {
		return CloudflareCollectionResult{}, err
	}
	if at.IsZero() || at.Before(start) {
		return CloudflareCollectionResult{}, errors.New("cloudflare collection: invalid observation clock")
	}
	fetch := model.DeploymentFetch{Identity: id, FinishedAt: at, Result: model.DeploymentFetchFailed}
	fetch.FailureKind = classifyFailure(response, err, id)
	var snapshot *model.DeploymentSnapshot
	if fetch.FailureKind == "" {
		snapshot, err = adapter.DecodeCloudflareActiveDeployment(id, response.Identity, response.Body, at)
		switch {
		case err != nil:
			fetch.FailureKind = model.DeploymentFailureOther
		case snapshot == nil:
			fetch.Result = model.DeploymentFetchEmpty
		default:
			fetch.Result = model.DeploymentFetchSuccess
		}
	}
	result := CloudflareCollectionResult{Fetch: fetch, BuildLookupState: model.CloudflareBuildLookupNotChecked}
	var lookup *model.CloudflareBuildLookup
	if snapshot != nil && c.binding.WorkerTag != "" {
		if err := ctx.Err(); err != nil {
			return CloudflareCollectionResult{}, err
		}
		if _, err := c.store.QueryConfiguredCloudflareDeploymentObservation(ctx, c.configured, at, time.Minute); err != nil {
			return CloudflareCollectionResult{}, fmt.Errorf("check configured cloudflare build scope: %w", err)
		}
		ids := make([]string, 0, len(snapshot.Versions))
		for _, version := range snapshot.Versions {
			ids = append(ids, version.VersionID)
		}
		// Keep the expected set independent from the reader's mutable slice.
		buildResponse, readErr := c.reader.VersionBuilds(ctx, c.binding, append([]string(nil), ids...))
		buildAt := c.now()
		if err := ctx.Err(); err != nil {
			return CloudflareCollectionResult{}, err
		}
		if classifyFailure(buildResponse, readErr, id) == "" {
			lookup, err = adapter.DecodeCloudflareVersionBuilds(id, buildResponse.Identity, c.binding.WorkerTag, snapshot, ids, buildResponse.Body, buildAt)
		}
		if lookup == nil || err != nil {
			lookup = &model.CloudflareBuildLookup{State: model.CloudflareBuildLookupFailed}
		}
	}
	now := c.now()
	if now.Before(at) {
		return CloudflareCollectionResult{}, errors.New("cloudflare collection: invalid persist clock")
	}
	composed, err := model.ComposeCloudflareDeployment(id, true, snapshot, &fetch, nil, nil, lookup, now, time.Minute)
	if err != nil {
		return CloudflareCollectionResult{}, fmt.Errorf("normalize cloudflare collection: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return CloudflareCollectionResult{}, err
	}
	if err := c.store.RecordConfiguredCloudflareDeploymentObservation(ctx, c.configured, fetch, composed.Deployment.Projection.LastSuccessful, now); err != nil {
		return CloudflareCollectionResult{}, fmt.Errorf("record cloudflare collection: %w", err)
	}
	result.BuildLookupState = composed.LookupState
	result.BuildLinks = composed.BuildLinks
	result.VersionCommitStates = composed.Deployment.VersionCommitStates
	return result, nil
}
