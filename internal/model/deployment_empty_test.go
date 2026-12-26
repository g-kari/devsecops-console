package model

import (
	"testing"
	"time"
)

func TestDeploymentExplicitEmptyIsNotFailedOrMissing(t *testing.T) {
	id, now, snapshot, _ := deploymentFixture()
	now = now.Add(time.Hour)
	fetch := &DeploymentFetch{Identity: id, FinishedAt: now, Result: DeploymentFetchEmpty}
	for _, previous := range []*DeploymentSnapshot{nil, snapshot} {
		p, err := ProjectDeployment(id, true, previous, fetch, nil, now, time.Minute)
		if err != nil || p.State != DeploymentStateEmpty || p.LatestFetch == nil || (p.LastSuccessful == nil) != (previous == nil) {
			t.Fatalf("explicit empty: %+v, %v", p, err)
		}
		if previous != nil && (!p.LastSuccessStale || p.LastSuccessful.DeploymentID != previous.DeploymentID) {
			t.Fatalf("retained historic snapshot: %+v", p)
		}
	}
	fetch.FailureKind = DeploymentFailureTimeout
	if _, err := ProjectDeployment(id, true, nil, fetch, nil, now, time.Minute); err == nil {
		t.Fatal("empty cannot include a failure")
	}
	fetch.FailureKind = ""
	fetch.FinishedAt = snapshot.ObservedAt
	if _, err := ProjectDeployment(id, true, snapshot, fetch, nil, now, time.Minute); err == nil {
		t.Fatal("empty cannot coincide with a successful snapshot")
	}
}

func TestDeploymentFetchFreshnessIsIndependentOfPreviousSnapshot(t *testing.T) {
	id, now, snapshot, _ := deploymentFixture()
	finished := now.Add(time.Hour)
	for _, result := range []DeploymentFetchResult{DeploymentFetchEmpty, DeploymentFetchFailed} {
		for _, previous := range []*DeploymentSnapshot{nil, snapshot} {
			fetch := &DeploymentFetch{Identity: id, FinishedAt: finished, Result: result}
			for _, age := range []time.Duration{time.Minute, 2 * time.Minute} {
				p, err := ProjectDeployment(id, true, previous, fetch, nil, finished.Add(age), time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				if p.LatestFetchStale != (age > time.Minute) {
					t.Fatalf("fetch recency not retained: %+v", p)
				}
			}
		}
	}
}
