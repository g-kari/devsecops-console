package summary

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"github.com/zalando/go-keyring"
)

// Managed connections use an independent service and fixed accounts; the
// legacy saved profile and environment-managed profiles are never overwritten.
const managedService = "devsecops-console.ai.managed.v1"

var (
	// ErrManagedMissing indicates that a particular managed slot has no record.
	ErrManagedMissing = errors.New("接続先は未設定です")
	// ErrManagedChanged indicates that an edit or result no longer matches the saved revision.
	ErrManagedChanged = errors.New("接続設定が変更されました")
)

// ManagedInfo is non-secret metadata for one saved revision.
type ManagedInfo struct {
	SavedInfo
	Revision string
}

type managedRecord struct {
	SavedInfo
	Key      string
	Revision string
}

// ManagedVault stores complete, independently selected connection records.
// The mutex serializes this console's explicit local writes and reads. It does
// not claim atomic compare-and-swap against other processes or OS tools.
type ManagedVault struct {
	mu    sync.Mutex
	vault Vault
	http  requester
}

func newManagedVault(v Vault, h requester) *ManagedVault {
	return &ManagedVault{vault: v, http: h}
}

// SystemManagedVault uses the existing OS credential store with no file fallback.
func SystemManagedVault() *ManagedVault {
	return newManagedVault(SystemVault(), newHTTPClient())
}

// ManagedProfileIDs enumerates fixed app-owned slots, not arbitrary account names.
func ManagedProfileIDs() []string {
	return []string{"managed-1", "managed-2", "managed-3", "managed-4", "managed-5", "managed-6", "managed-7", "managed-8"}
}

func validManagedID(id string) bool {
	for _, slot := range ManagedProfileIDs() {
		if id == slot {
			return true
		}
	}
	return false
}

func (r managedRecord) info() ManagedInfo {
	return ManagedInfo{SavedInfo: r.SavedInfo, Revision: r.Revision}
}

func (r managedRecord) connection(h requester) (client, error) {
	return (savedRecord{SavedInfo: r.SavedInfo, Key: r.Key}).client(h)
}

func (v *ManagedVault) readLocked(id string) (managedRecord, error) {
	if !validManagedID(id) {
		return managedRecord{}, errInvalid
	}
	raw, err := v.vault.get(managedService, id)
	if errors.Is(err, keyring.ErrNotFound) {
		return managedRecord{}, ErrManagedMissing
	}
	if err != nil {
		return managedRecord{}, errVault
	}
	var r managedRecord
	if json.Unmarshal([]byte(raw), &r) != nil {
		return managedRecord{}, errVault
	}
	b, err := hex.DecodeString(r.Revision)
	if err != nil || len(b) != 16 {
		return managedRecord{}, errVault
	}
	if _, err = r.connection(nil); err != nil {
		return managedRecord{}, errInvalid
	}
	return r, nil
}

// Show explicitly reads one saved slot without returning its key.
func (v *ManagedVault) Show(id string) (ManagedInfo, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	r, err := v.readLocked(id)
	if err != nil {
		return ManagedInfo{}, err
	}
	return r.info(), nil
}

// Save replaces a single complete validated record. An empty expected revision
// is accepted only for a missing record. A new opaque revision is generated
// for every successful save, including changes to the key alone.
func (v *ManagedVault) Save(id, expected, base, model, key string) (ManagedInfo, error) {
	if !validManagedID(id) {
		return ManagedInfo{}, errInvalid
	}
	r := managedRecord{SavedInfo: SavedInfo{Base: strings.TrimSpace(base), Model: strings.TrimSpace(model)}, Key: key}
	if _, err := r.connection(nil); err != nil {
		return ManagedInfo{}, errInvalid
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	old, err := v.readLocked(id)
	switch {
	case errors.Is(err, ErrManagedMissing):
		if expected != "" {
			return ManagedInfo{}, ErrManagedChanged
		}
	case err != nil:
		return ManagedInfo{}, err
	case old.Revision != expected:
		return ManagedInfo{}, ErrManagedChanged
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ManagedInfo{}, errVault
	}
	r.Revision = hex.EncodeToString(nonce[:])
	raw, err := json.Marshal(r)
	if err != nil || v.vault.set(managedService, id, string(raw)) != nil {
		return ManagedInfo{}, errVault
	}
	stored, err := v.readLocked(id)
	if err != nil || stored != r {
		return ManagedInfo{}, errVault
	}
	return stored.info(), nil
}

// Check explicitly retrieves a model list for one exact saved revision. A
// changed record cannot turn a delayed response into proof of current access.
func (v *ManagedVault) Check(ctx context.Context, id, expected string) (ManagedInfo, []string, error) {
	v.mu.Lock()
	r, err := v.readLocked(id)
	v.mu.Unlock()
	if err != nil {
		return ManagedInfo{}, nil, err
	}
	if expected == "" || r.Revision != expected {
		return ManagedInfo{}, nil, ErrManagedChanged
	}
	c, err := r.connection(v.http)
	if err != nil {
		return ManagedInfo{}, nil, err
	}
	ids, checkErr := c.models(ctx)
	current, err := v.Show(id)
	if err != nil || current.Revision != expected {
		return ManagedInfo{}, nil, ErrManagedChanged
	}
	if checkErr != nil {
		return current, nil, checkErr
	}
	return current, ids, nil
}

// Delete removes only the explicitly selected current managed record.
func (v *ManagedVault) Delete(id, expected string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	r, err := v.readLocked(id)
	if err != nil {
		return err
	}
	if expected == "" || r.Revision != expected {
		return ErrManagedChanged
	}
	if err := v.vault.remove(managedService, id); err != nil {
		return errVault
	}
	if _, err := v.readLocked(id); !errors.Is(err, ErrManagedMissing) {
		return errVault
	}
	return nil
}

// loadForCLI loads a single selected slot without altering stored settings.
// The existing CLI's explicit public-input gate applies to the resulting client.
func (v *ManagedVault) loadForCLI(id string, h requester) (SavedInfo, client, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	r, err := v.readLocked(id)
	if err != nil {
		return SavedInfo{}, client{}, err
	}
	c, err := r.connection(h)
	if err != nil {
		return SavedInfo{}, client{}, err
	}
	return r.SavedInfo, c, nil
}
