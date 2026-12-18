package awswire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxDepth = 48

// DecodePages decodes a bounded window of successful HTTP JSON bodies. It never
// retains a cursor. A pagination marker anywhere in the window is reported.
func DecodePages[W any](pages [][]byte, field string) (items []W, hasMore, ok bool) {
	if len(pages) == 0 || len(pages) > 16 {
		return nil, false, false
	}
	total := 0
	for _, b := range pages {
		total += len(b)
		if len(b) == 0 || len(b) > 2<<20 || total > 8<<20 || !utf8.Valid(b) || !uniqueJSON(b) {
			return nil, false, false
		}
		var envelope map[string]json.RawMessage
		if json.Unmarshal(b, &envelope) != nil {
			return nil, false, false
		}
		var page []W
		if json.Unmarshal(envelope[field], &page) != nil || page == nil || len(page) > 100 || len(items)+len(page) > 500 {
			return nil, false, false
		}
		for key, raw := range envelope {
			if strings.EqualFold(key, "NextToken") {
				var token *string
				if field != "Findings" || key != "NextToken" || json.Unmarshal(raw, &token) != nil {
					return nil, false, false
				}
				if token != nil {
					if strings.TrimSpace(*token) == "" || len(*token) > 8192 {
						return nil, false, false
					}
					hasMore = true
				}
			}
		}
		items = append(items, page...)
	}
	return items, hasMore, true
}

// Latest validates every version, even when a newer observation is already
// present. Reconcile ties before expanding a finding into per-asset records.
func Latest[W any, O interface{ Version() (string, time.Time) }](items []W, project func(W) (O, error), prefer func(O, O) (O, error)) ([]O, error) {
	type point struct {
		key string
		at  time.Time
	}
	versions := make(map[point]O, len(items))
	newest := make(map[string]time.Time)
	for i, w := range items {
		o, err := project(w)
		if err != nil {
			return nil, fmt.Errorf("finding %d: %w", i, err)
		}
		key, at := o.Version()
		p := point{key, at}
		if old, ok := versions[p]; ok {
			o, err = prefer(old, o)
			if err != nil {
				return nil, fmt.Errorf("finding %d: %w", i, err)
			}
		}
		versions[p] = o
		if prev, ok := newest[key]; !ok || prev.Before(at) {
			newest[key] = at
		}
	}
	out := make([]O, 0, len(newest))
	for _, k := range slices.Sorted(maps.Keys(newest)) {
		out = append(out, versions[point{k, newest[k]}])
	}
	return out, nil
}

// encoding/json otherwise accepts the last duplicate key, including a
// case-insensitive match to a struct field. Reject ambiguous documents first.
func uniqueJSON(b []byte) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if !uniqueValue(d, 0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func uniqueValue(d *json.Decoder, depth int) bool {
	if depth > maxDepth {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	switch tok {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return false
			}
			// Unicode simple case folding matches encoding/json's field comparison.
			name = strings.Map(func(r rune) rune {
				for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
					r = next
				}
				return unicode.SimpleFold(r)
			}, name)
			if _, duplicate := seen[name]; duplicate {
				return false
			}
			seen[name] = struct{}{}
			if !uniqueValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for n := 0; d.More(); n++ {
			if n >= 1024 || !uniqueValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	default:
		return true
	}
}
