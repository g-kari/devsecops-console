package summary

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/zalando/go-keyring"
)

const service = "devsecops-console.ai.v1"
const account = "saved"

var errVault = errors.New("OS の資格情報を利用できません")
var errInvalid = errors.New("接続先・モデル・キーを確認してください")

// Vault keeps one complete connection in the current OS user's secret store.
type Vault struct {
	get    func(string, string) (string, error)
	set    func(string, string, string) error
	remove func(string, string) error
}

// SystemVault uses the OS credential store without a file fallback.
func SystemVault() Vault { return Vault{keyring.Get, keyring.Set, keyring.Delete} }

// SavedInfo contains only editable, non-secret metadata.
type SavedInfo struct{ Base, Model string }

type savedRecord struct {
	SavedInfo
	Key string
}

func (r savedRecord) client(h requester) (client, error) {
	if !modelID.MatchString(r.Model) || len(r.Base) > 512 || len(r.Key) > 1024 ||
		sensitive.MatchString(r.Model) || sensitive.MatchString(r.Base) ||
		(r.Key != "" && (strings.Contains(r.Base, r.Key) || strings.Contains(r.Model, r.Key))) {
		return client{}, errInvalid
	}
	return connection("compatible", func(name string) string {
		if name == "DEVSECOPS_AI_BASE_URL" {
			return r.Base
		}
		if name == "DEVSECOPS_AI_API_KEY" {
			return r.Key
		}
		return ""
	}, h)
}

// Save replaces the entire connection. A previous key never follows a URL edit.
func (v Vault) Save(base, model, key string) error {
	r := savedRecord{SavedInfo{strings.TrimSpace(base), strings.TrimSpace(model)}, key}
	if _, err := r.client(nil); err != nil {
		return errInvalid
	}
	data, err := json.Marshal(r)
	if err != nil || v.set(service, account, string(data)) != nil {
		return errVault
	}
	return nil
}

// Delete removes only the app-managed profile.
func (v Vault) Delete() error {
	if err := v.remove(service, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return errVault
	}
	return nil
}

func (v Vault) load(h requester) (SavedInfo, client, error) {
	raw, err := v.get(service, account)
	var record savedRecord
	if err != nil || json.Unmarshal([]byte(raw), &record) != nil {
		return SavedInfo{}, client{}, errVault
	}
	c, err := record.client(h)
	if err != nil {
		return SavedInfo{}, client{}, errInvalid
	}
	return record.SavedInfo, c, nil
}

// Inspect reads metadata and optionally checks the model list without generation.
func (v Vault) Inspect(ctx context.Context, test bool) (SavedInfo, []string, error) {
	info, c, err := v.load(newHTTPClient())
	if err != nil || !test {
		return info, nil, err
	}
	ids, err := c.models(ctx)
	return info, ids, err
}
