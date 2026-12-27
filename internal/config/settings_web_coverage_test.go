package config

import (
	"encoding"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// settingsYAMLPaths walks the schema, never the configured values. A collection
// of objects is expanded with [] or {}[] markers; collections of scalars are
// classified as one field. Every new or removed leaf requires a table decision.
func settingsYAMLPaths(root reflect.Type) ([]string, error) {
	paths := map[string]bool{}
	active := map[reflect.Type]bool{}
	var walk func(reflect.Type, string) error
	add := func(path string) error {
		path = strings.TrimRight(path, "[]{}")
		if path == "" || paths[path] {
			return fmt.Errorf("empty or duplicate YAML path %q", path)
		}
		paths[path] = true
		return nil
	}
	walk = func(typ reflect.Type, path string) error {
		if active[typ] {
			return fmt.Errorf("recursive YAML schema at %q", path)
		}
		active[typ] = true
		defer delete(active, typ)
		if typ.Kind() == reflect.Pointer {
			return walk(typ.Elem(), path)
		}
		if typ == reflect.TypeOf(time.Time{}) {
			return add(path)
		}
		for _, iface := range []reflect.Type{
			reflect.TypeOf((*yaml.Marshaler)(nil)).Elem(),
			reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem(),
			reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem(),
			reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem(),
		} {
			if typ.Implements(iface) || reflect.PointerTo(typ).Implements(iface) {
				return fmt.Errorf("custom YAML representation requires schema review at %q", path)
			}
		}
		switch typ.Kind() {
		case reflect.Struct:
			siblings := map[string]bool{}
			for i := 0; i < typ.NumField(); i++ {
				field := typ.Field(i)
				tag, tagged := field.Tag.Lookup("yaml")
				if tag == "-" {
					continue
				}
				if field.PkgPath != "" {
					if field.Anonymous {
						return fmt.Errorf("unexported embedded YAML field requires schema review at %q field %s", path, field.Name)
					}
					continue
				}
				parts := strings.Split(tag, ",")
				key := parts[0]
				if !tagged || key == "" || strings.ContainsAny(key, ".[]{}| ") {
					return fmt.Errorf("explicit supported YAML tag required at %q field %s", path, field.Name)
				}
				for _, option := range parts[1:] {
					if option != "omitempty" && option != "flow" {
						return fmt.Errorf("unsupported YAML option %q at %q field %s", option, path, field.Name)
					}
				}
				if siblings[key] {
					return fmt.Errorf("duplicate YAML tag %q at %q", key, path)
				}
				siblings[key] = true
				child := key
				if path != "" {
					child = path + "." + key
				}
				if err := walk(field.Type, child); err != nil {
					return err
				}
			}
			if len(siblings) == 0 {
				return fmt.Errorf("empty YAML schema at %q", path)
			}
			return nil
		case reflect.Slice, reflect.Array:
			return walk(typ.Elem(), path+"[]")
		case reflect.Map:
			if typ.Key().Kind() != reflect.String {
				return fmt.Errorf("unsupported YAML map key type at %q", path)
			}
			return walk(typ.Elem(), path+"{}")
		case reflect.Bool, reflect.String,
			reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
			reflect.Float32, reflect.Float64:
			return add(path)
		default:
			return fmt.Errorf("unsupported YAML field type %s at %q", typ, path)
		}
	}
	if err := walk(root, ""); err != nil {
		return nil, err
	}
	return sortedSettingsCoverageKeys(paths), nil
}

const settingsCoverageHeading = "## YAML設定の対応表"

func settingsCoverageCategoryKnown(category string) bool {
	switch category {
	case "内部管理", "Webフォーム確認", "専用Web導線確認", "認証専用要整理",
		"起動時設定", "Web編集未確認", "Web表示確認", "外部管理":
		return true
	default:
		return false
	}
}

// The scoped table in the Markdown inventory is the classification source.
// The historical summary and other tables are intentionally not parsed.
func parseSettingsCoverage(doc string) (map[string]bool, error) {
	keys := map[string]bool{}
	seenHeading := false
	inTable := false
	header := false
	separator := false
	for _, raw := range strings.Split(doc, "\n") {
		line := strings.TrimSpace(raw)
		if line == settingsCoverageHeading {
			if seenHeading {
				return nil, fmt.Errorf("duplicate YAML coverage heading")
			}
			seenHeading = true
			inTable = true
			continue
		}
		if !inTable || line == "" {
			continue
		}
		if strings.HasPrefix(line, "## ") {
			inTable = false
			continue
		}
		if !header {
			if line != "|設定キー|現状|確認した導線・次の確認|" {
				return nil, fmt.Errorf("invalid YAML coverage table header")
			}
			header = true
			continue
		}
		if !separator {
			if line != "|---|---|---|" {
				return nil, fmt.Errorf("invalid YAML coverage table separator")
			}
			separator = true
			continue
		}
		columns := strings.Split(line, "|")
		if len(columns) != 5 || columns[0] != "" || columns[4] != "" {
			return nil, fmt.Errorf("invalid YAML coverage row")
		}
		cell := strings.TrimSpace(columns[1])
		if len(cell) < 3 || cell[0] != '`' || cell[len(cell)-1] != '`' {
			return nil, fmt.Errorf("invalid YAML coverage key %q", cell)
		}
		key := cell[1 : len(cell)-1]
		if strings.Contains(key, "`") || strings.TrimSpace(key) != key {
			return nil, fmt.Errorf("invalid YAML coverage key %q", cell)
		}
		if keys[key] {
			return nil, fmt.Errorf("duplicate YAML coverage key %q", key)
		}
		if !settingsCoverageCategoryKnown(strings.TrimSpace(columns[2])) {
			return nil, fmt.Errorf("unrecognised YAML coverage category for %q", key)
		}
		if strings.TrimSpace(columns[3]) == "" {
			return nil, fmt.Errorf("missing YAML coverage evidence or next step for %q", key)
		}
		keys[key] = true
	}
	if !separator || len(keys) == 0 {
		return nil, fmt.Errorf("missing or empty YAML coverage table")
	}
	return keys, nil
}

func sortedSettingsCoverageKeys(keys map[string]bool) []string {
	result := make([]string, 0, len(keys))
	for key := range keys {
		result = append(result, key)
	}
	sort.Strings(result)
	return result
}

func settingsCoverageDiff(schema []string, documented map[string]bool) (missing, stale []string) {
	actual := map[string]bool{}
	for _, key := range schema {
		actual[key] = true
		if !documented[key] {
			missing = append(missing, key)
		}
	}
	for _, key := range sortedSettingsCoverageKeys(documented) {
		if !actual[key] {
			stale = append(stale, key)
		}
	}
	return missing, stale
}

func TestSettingsWebCoverageMatchesYAMLSchema(t *testing.T) {
	schema, err := settingsYAMLPaths(reflect.TypeOf(Config{}))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../docs/settings-web-coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	documented, err := parseSettingsCoverage(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	missing, stale := settingsCoverageDiff(schema, documented)
	if len(missing) > 0 || len(stale) > 0 {
		t.Fatalf("YAML schema has %d leaves; %d documented rows; unclassified (%d): %v; stale (%d): %v", len(schema), len(documented), len(missing), missing, len(stale), stale)
	}
	t.Logf("%d YAML leaves classified (classification is not proof of working Web UI)", len(schema))
}

func TestSettingsCoverageWalkerCollections(t *testing.T) {
	type child struct {
		Name string     `yaml:"name"`
		When *time.Time `yaml:"when,omitempty"`
	}
	type sample struct {
		Object  child              `yaml:"object"`
		Items   []child            `yaml:"items"`
		Index   map[string][]child `yaml:"index"`
		Flags   []bool             `yaml:"flags"`
		Facts   map[string]string  `yaml:"facts"`
		Ignored string             `yaml:"-"`
	}
	got, err := settingsYAMLPaths(reflect.TypeOf(sample{}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"facts", "flags", "index{}[].name", "index{}[].when", "items[].name", "items[].when", "object.name", "object.when"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("schema = %v, want %v", got, want)
	}
	missing, stale := settingsCoverageDiff(got, map[string]bool{"facts": true, "object": true})
	if len(missing) != 7 || !reflect.DeepEqual(stale, []string{"object"}) {
		t.Fatalf("missing = %v; stale = %v", missing, stale)
	}
}

type coverageCustomYAML string

func (coverageCustomYAML) MarshalYAML() (any, error) { return "fixture", nil }

func TestSettingsCoverageWalkerRejectsUnsupported(t *testing.T) {
	type implicit struct {
		Name string
	}
	type dynamic struct {
		Value any `yaml:"value"`
	}
	type inline struct {
		Name string `yaml:",inline"`
	}
	type recursive []recursive
	for _, tc := range []struct {
		name string
		typ  reflect.Type
	}{
		{"implicit", reflect.TypeOf(implicit{})},
		{"dynamic", reflect.TypeOf(dynamic{})},
		{"inline", reflect.TypeOf(inline{})},
		{"recursive", reflect.TypeOf(recursive{})},
		{"custom YAML", reflect.TypeOf(coverageCustomYAML(""))},
		{"duplicate tags", reflect.StructOf([]reflect.StructField{
			{Name: "First", Type: reflect.TypeOf(""), Tag: `yaml:"same"`},
			{Name: "Second", Type: reflect.TypeOf(""), Tag: `yaml:"same"`},
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := settingsYAMLPaths(tc.typ); err == nil {
				t.Fatal("unsupported schema accepted")
			}
		})
	}
}

func TestSettingsCoverageTableRejectsIncompleteOrAmbiguousRows(t *testing.T) {
	const prefix = "## YAML設定の対応表\n\n|設定キー|現状|確認した導線・次の確認|\n|---|---|---|\n"
	const good = "|`poll_interval`|Webフォーム確認|settings form|\n"
	keys, err := parseSettingsCoverage(prefix + good + "\n## next\n|ignored|")
	if err != nil || !keys["poll_interval"] || len(keys) != 1 {
		t.Fatalf("valid table rejected: %v, %v", keys, err)
	}
	for _, tc := range []struct {
		name string
		doc  string
	}{
		{"missing heading", good},
		{"missing table rows", prefix},
		{"duplicate key", prefix + good + good},
		{"duplicate heading", prefix + good + "\n## next\n" + prefix + good},
		{"unknown category", prefix + "|`poll_interval`|done|settings form|\n"},
		{"aggregate category", prefix + "|`poll_interval`|構造体の追加棚卸し|settings form|\n"},
		{"missing evidence", prefix + "|`poll_interval`|Web編集未確認||\n"},
		{"malformed key", prefix + "|poll_interval|Webフォーム確認|settings form|\n"},
		{"malformed row", prefix + "|`poll_interval`|Webフォーム確認|\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseSettingsCoverage(tc.doc); err == nil {
				t.Fatal("invalid table accepted")
			}
		})
	}
}
