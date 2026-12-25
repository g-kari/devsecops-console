package awswire

import (
	"slices"
	"strings"
	"testing"
)

func TestDecodePagesRejectsAmbiguousAndExcessiveWindows(t *testing.T) {
	page := []byte(`{"Findings":[]}`)
	hundred := []byte(`{"Findings":[` + strings.Repeat("{},", 99) + "{}]}")
	large := append(slices.Clone(page), strings.Repeat(" ", (2<<20)-len(page))...)
	for name, pages := range map[string][][]byte{
		"none":           nil,
		"page count":     slices.Repeat([][]byte{page}, 17),
		"window bytes":   slices.Repeat([][]byte{large}, 5),
		"window items":   slices.Repeat([][]byte{hundred}, 6),
		"casing":         {[]byte(`{"findings":[]}`)},
		"duplicate":      {[]byte(`{"Findings":[{"id":"1","ID":"2"}]}`)},
		"invalid utf8":   {append(slices.Clone(page), 0xff)},
		"token spelling": {[]byte(`{"Findings":[],"nextToken":"private"}`)},
		"trailing data":  {append(slices.Clone(page), page...)},
	} {
		t.Run(name, func(t *testing.T) {
			if items, more, ok := DecodePages[struct{}](pages, "Findings"); ok || more || items != nil {
				t.Fatal("invalid window returned observations")
			}
		})
	}
	if items, _, ok := DecodePages[struct{}](slices.Repeat([][]byte{hundred}, 5), "Findings"); !ok || len(items) != 500 {
		t.Fatalf("expected 500 findings, got %d", len(items))
	}
}
