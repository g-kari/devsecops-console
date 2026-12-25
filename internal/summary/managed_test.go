package summary

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/zalando/go-keyring"
)

type managedMemory struct {
	mu         sync.Mutex
	data       map[string]string
	fail       bool
	dropWrites bool
	dropDelete bool
	writes     int
}

func (m *managedMemory) vault() Vault {
	return Vault{
		get: func(service, account string) (string, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			x, ok := m.data[service+"/"+account]
			if !ok {
				return "", keyring.ErrNotFound
			}
			return x, nil
		},
		set: func(service, account, value string) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.fail {
				return errors.New("synthetic-storage-failure")
			}
			if !m.dropWrites {
				m.data[service+"/"+account] = value
			}
			m.writes++
			return nil
		},
		remove: func(service, account string) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			if !m.dropDelete {
				delete(m.data, service+"/"+account)
			}
			return nil
		},
	}
}

func TestManagedProfilesIsolationAndRevision(t *testing.T) {
	m := &managedMemory{data: map[string]string{}}
	legacy := m.vault()
	if err := legacy.Save("https://legacy.example/v1", "legacy", "fixture-legacy-key"); err != nil {
		t.Fatal(err)
	}
	v := newManagedVault(legacy, nil)
	a, err := v.Save("managed-1", "", "https://a.example/v1", "a-model", "fixture-a-key")
	if err != nil || a.Revision == "" {
		t.Fatalf("first save failed: %v", err)
	}
	b, err := v.Save("managed-2", "", "https://b.example/v1", "b-model", "fixture-b-key")
	if err != nil || b.Revision == "" || b.Revision == a.Revision {
		t.Fatalf("second save failed: %v", err)
	}
	a2, err := v.Save("managed-1", a.Revision, a.Base, a.Model, "fixture-a-key-rotated")
	if err != nil || a2.Revision == a.Revision {
		t.Fatalf("key-only update failed to advance revision: %v", err)
	}
	if _, err = v.Save("managed-1", a.Revision, a.Base, "bad-overwrite", "fixture-a-stale"); !errors.Is(err, ErrManagedChanged) {
		t.Fatalf("stale write not rejected: %v", err)
	}
	if _, err = v.Save("saved", "", "https://other.example/v1", "other", "fixture-other"); err == nil {
		t.Fatal("legacy ID must not be selectable")
	}
	read, err := v.Show("managed-2")
	if err != nil || read != b {
		t.Fatalf("B changed by A: %+v %v", read, err)
	}
	read, err = v.Show("managed-1")
	if err != nil || read != a2 {
		t.Fatalf("A saved state not preserved: %+v %v", read, err)
	}
	l, _, err := legacy.Inspect(t.Context(), false)
	if err != nil || l.Model != "legacy" {
		t.Fatalf("legacy changed: %v", err)
	}
	m.mu.Lock()
	m.fail = true
	m.mu.Unlock()
	if _, err = v.Save("managed-1", a2.Revision, a.Base, "new", "fixture-new-key"); err == nil {
		t.Fatal("expected synthetic write failure")
	}
	read, err = v.Show("managed-1")
	if err != nil || read != a2 {
		t.Fatalf("failed save changed record: %+v %v", read, err)
	}
}

func TestManagedProfileCheckRejectsStaleResponse(t *testing.T) {
	m := &managedMemory{data: map[string]string{}}
	started, release := make(chan struct{}), make(chan struct{})
	var h requester = fakeRequester(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://a.example/v1/models" || r.Header.Get("Authorization") != "Bearer fixture-a-key" {
			t.Error("wrong selected synthetic connection")
		}
		close(started)
		<-release
		return reply(200, list), nil
	})
	v := newManagedVault(m.vault(), h)
	a, err := v.Save("managed-1", "", "https://a.example/v1", "demo", "fixture-a-key")
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		models []string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		_, models, err := v.Check(context.Background(), "managed-1", a.Revision)
		done <- result{models, err}
	}()
	<-started
	if _, err := v.Save("managed-1", a.Revision, a.Base, a.Model, "fixture-a-new-key"); err != nil {
		t.Error(err)
	}
	close(release)
	got := <-done
	if !errors.Is(got.err, ErrManagedChanged) || len(got.models) != 0 {
		t.Fatalf("stale result escaped: %+v", got)
	}
}

func TestManagedProfileCLIUsesExactSavedConnectionAndPublicGate(t *testing.T) {
	m := &managedMemory{data: map[string]string{}}
	v := newManagedVault(m.vault(), nil)
	if _, err := v.Save("managed-1", "", "https://a.example/v1", "demo", "fixture-a-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Save("managed-2", "", "https://b.example/v1", "other", "fixture-b-key"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	h := fakeRequester(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Header.Get("Authorization") != "Bearer fixture-a-key" {
			t.Fatal("wrong managed key")
		}
		switch req.Method + " " + req.URL.String() {
		case "GET https://a.example/v1/models":
			return reply(200, list), nil
		case "POST https://a.example/v1/chat/completions":
			var body struct{ Model string }
			if json.NewDecoder(req.Body).Decode(&body) != nil || body.Model != "demo" {
				t.Fatal("wrong saved model")
			}
			payload, _ := json.Marshal(answer{Translation: translated, Summary: translated})
			msg, _ := json.Marshal(string(payload))
			return reply(200, `{"model":"demo-1","choices":[{"finish_reason":"stop","message":{"content":`+string(msg)+`}}]}`), nil
		default:
			t.Fatal("wrong synthetic endpoint")
			return nil, nil
		}
	})
	if err := runWithVaultAndManaged(t.Context(), []string{"generate", "--provider", "managed-1"}, strings.NewReader(sample), io.Discard, testEnv, h, m.vault(), v); err == nil || calls != 0 {
		t.Fatal("managed CLI bypassed explicit public-data gate")
	}
	var out strings.Builder
	if err := runWithVaultAndManaged(t.Context(), []string{"generate", "--provider", "managed-1", "--public", "--json"}, strings.NewReader(sample), &out, testEnv, h, m.vault(), v); err != nil || calls != 2 || !strings.Contains(out.String(), `"provider":"managed-1"`) || strings.Contains(out.String(), "fixture-a-key") {
		t.Fatalf("managed CLI failed: %v", err)
	}
}

func TestManagedDeleteRequiresExactRevisionAndKeepsOtherSlots(t *testing.T) {
	m := &managedMemory{data: map[string]string{}}
	v := newManagedVault(m.vault(), nil)
	a, err := v.Save("managed-1", "", "https://a.example/v1", "demo", "fixture-a-key")
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Save("managed-2", "", "https://b.example/v1", "other", "fixture-b-key")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Delete("managed-1", "wrong"); !errors.Is(err, ErrManagedChanged) {
		t.Fatalf("stale delete not rejected: %v", err)
	}
	if err := v.Delete("managed-1", a.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Show("managed-1"); !errors.Is(err, ErrManagedMissing) {
		t.Fatalf("record still present: %v", err)
	}
	other, err := v.Show("managed-2")
	if err != nil || other != b {
		t.Fatal("other slot changed")
	}
}

func TestManagedMutationRequiresReadback(t *testing.T) {
	m := &managedMemory{data: map[string]string{}}
	v := newManagedVault(m.vault(), nil)
	a, err := v.Save("managed-1", "", "https://a.example/v1", "demo", "fixture-a-key")
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.dropWrites = true
	m.mu.Unlock()
	if _, err := v.Save("managed-1", a.Revision, a.Base, "other", "fixture-new-key"); err == nil {
		t.Fatal("write without persisted readback reported success")
	}
	info, err := v.Show("managed-1")
	if err != nil || info != a {
		t.Fatal("prior record missing")
	}
	m.mu.Lock()
	m.dropDelete = true
	m.mu.Unlock()
	if err := v.Delete("managed-1", a.Revision); err == nil {
		t.Fatal("delete without absent readback reported success")
	}
	info, err = v.Show("managed-1")
	if err != nil || info != a {
		t.Fatal("prior record missing after ineffective delete")
	}
}
