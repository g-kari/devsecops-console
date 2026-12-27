package config

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type cliEnvKey struct {
	kind string
	name string
}

const cliEnvCoverageHeading = "## 個別分類（CI対象）"

func TestCLIEnvCoverageMatchesScopedSource(t *testing.T) {
	actual := map[cliEnvKey]bool{}
	for _, path := range []string{"../../main.go", "config.go"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := collectCLIEnvCoverage(path, string(raw))
		if err != nil {
			t.Fatal(err)
		}
		for key := range keys {
			if actual[key] {
				t.Fatalf("duplicate scoped source key: %v", key)
			}
			actual[key] = true
		}
	}
	feedbackPath := "../web/feedback_mcp.go"
	feedback, err := os.ReadFile(feedbackPath)
	if err != nil {
		t.Fatal(err)
	}
	feedbackKeys, err := collectFeedbackCLIEnvCoverage(feedbackPath, string(feedback))
	if err != nil {
		t.Fatal(err)
	}
	for key := range feedbackKeys {
		if actual[key] {
			t.Fatalf("duplicate scoped source key: %v", key)
		}
		actual[key] = true
	}
	raw, err := os.ReadFile("../../docs/settings-cli-env-coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	documented, err := parseCLIEnvCoverage(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := compareCLIEnvCoverage(actual, documented); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d direct CLI/environment-name entries classified; this is not proof of working Web controls", len(actual))
}

func TestCLIEnvCoverageCollector(t *testing.T) {
	const source = `package example
import (f "flag"; env "os")
func example() {
    f.String("path", "", ""); f.BoolVar(new(bool), "enabled", false, "")
    f.Var(nil, "value", ""); f.Func("callback", "", nil)
    env.Getenv("EXAMPLE_ENV"); env.LookupEnv("SECOND_ENV")
    f.Parse(); f.Args(); f.Visit(func(*f.Flag){}); f.CommandLine.Output()
    _ = f.CommandLine.Usage; _ = env.Args
    _ = env.ReadFile
    { other := struct{ String func(string,string,string) *string }{}; other.String("unrelated","","") }
}
`
	want := []cliEnvKey{
		{"CLI", "path"}, {"CLI", "enabled"}, {"CLI", "value"}, {"CLI", "callback"},
		{"ENV", "EXAMPLE_ENV"}, {"ENV", "SECOND_ENV"},
	}
	keys, err := collectCLIEnvCoverage("fixture.go", source)
	if err != nil || len(keys) != len(want) {
		t.Fatalf("collector: keys=%v err=%v", keys, err)
	}
	for _, key := range want {
		if !keys[key] {
			t.Errorf("missing %v", key)
		}
	}
}

func TestCLIEnvCoverageCollectorRejectsAmbiguousSources(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"dynamic flag", `f.String(name, "", "")`, "literal"},
		{"dynamic env", `env.LookupEnv(name)`, "literal"},
		{"empty env", `env.Getenv("")`, "literal"},
		{"duplicate flag", `f.Bool("same", false, ""); f.String("same", "", "")`, "duplicate"},
		{"duplicate env", `env.Getenv("SAME"); env.LookupEnv("SAME")`, "duplicate"},
		{"unsupported flag method", `f.CommandLine.String("new", "", "")`, "unsupported"},
		{"flagset constructor", `f.NewFlagSet("custom", 0)`, "unsupported"},
		{"indirect flag registration", `_ = f.String`, "direct"},
		{"indirect env lookup", `_ = env.Getenv`, "direct"},
		{"flagset alias", `_ = f.CommandLine`, "unsupported"},
		{"shadowed import", `{ f := struct{ String func(string,string,string) *string }{}; f.String("hidden", "", "") }`, "shadow"},
		{"shadowed range", `for env := range values { _ = env }`, "shadow"},
		{"shadowed closure parameter", `func(env any) { _ = env }(nil)`, "shadow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "package example\nimport(f \"flag\"; env \"os\")\nfunc example(){" + tc.body + "}"
			_, err := collectCLIEnvCoverage("fixture.go", src)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
	for _, pkg := range []string{"flag", "os"} {
		t.Run("dot import "+pkg, func(t *testing.T) {
			_, err := collectCLIEnvCoverage("fixture.go", "package example\nimport . "+strconv.Quote(pkg))
			if err == nil || !strings.Contains(err.Error(), "dot import") {
				t.Fatalf("dot import accepted: %v", err)
			}
		})
	}
}

// Seeder's token name is a package-level constant used for both startup
// validation and the configured sender's later credential lookup.
func collectFeedbackCLIEnvCoverage(filename, source string) (map[cliEnvKey]bool, error) {
	return collectCLIEnvCoverageScoped(filename, source, cliEnvScope{
		envConstant:      "seederMCPTokenEnv",
		allowRepeatedEnv: true,
	})
}

func TestFeedbackCLIEnvCoverageConstantAndRepeatedRead(t *testing.T) {
	source := `package example
import env "os"
const seederMCPTokenEnv = "DEVSECOPS_SEEDER_FEEDBACK_ACCESS_TOKEN"
func configure() {
	env.Getenv("DEVSECOPS_SEEDER_FEEDBACK_ENABLED")
	env.Getenv("DEVSECOPS_SEEDER_FEEDBACK_PROJECT_ID")
	env.Getenv("DEVSECOPS_SEEDER_FEEDBACK_PROJECT_NAME")
	env.Getenv(seederMCPTokenEnv)
}
func credential() string { return env.Getenv(seederMCPTokenEnv) }
`
	keys, err := collectFeedbackCLIEnvCoverage("fixture.go", source)
	if err != nil || len(keys) != 4 {
		t.Fatalf("expected 4 unique name-only settings, got %v, %v", keys, err)
	}
	for _, name := range []string{"DEVSECOPS_SEEDER_FEEDBACK_ENABLED", "DEVSECOPS_SEEDER_FEEDBACK_PROJECT_ID", "DEVSECOPS_SEEDER_FEEDBACK_PROJECT_NAME", "DEVSECOPS_SEEDER_FEEDBACK_ACCESS_TOKEN"} {
		if !keys[cliEnvKey{"ENV", name}] {
			t.Errorf("unclassified expected setting %s", name)
		}
	}
}

func TestFeedbackCLIEnvCoverageRejectsUnresolvedOrShadowedNames(t *testing.T) {
	for _, tc := range []struct {
		name, declaration, body, want string
	}{
		{"dynamic identifier", `const seederMCPTokenEnv = "TOKEN"`, `env.Getenv(name)`, "literal"},
		{"unsupported constant expression", `const seederMCPTokenEnv = "TOKEN" + "_SUFFIX"`, `env.Getenv(seederMCPTokenEnv)`, "literal"},
		{"unapproved identifier", `const key = "TOKEN"; const seederMCPTokenEnv = "KNOWN"`, `env.Getenv(key)`, "literal"},
		{"constant shadow declaration", `const seederMCPTokenEnv = "TOKEN"`, `{ seederMCPTokenEnv := name; env.Getenv(seederMCPTokenEnv) }`, "shadow"},
		{"constant shadow parameter", `const seederMCPTokenEnv = "TOKEN"`, `func(seederMCPTokenEnv string) { env.Getenv(seederMCPTokenEnv) }(name)`, "shadow"},
		{"missing constant", `var seederMCPTokenEnv = "TOKEN"`, `env.Getenv(seederMCPTokenEnv)`, "literal"},
		{"duplicate CLI unchanged", `const seederMCPTokenEnv = "TOKEN"`, `f.Bool("same", false, ""); f.Bool("same", false, "")`, "duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "package example\nimport (env \"os\"; f \"flag\")\n" + tc.declaration + "\nfunc configure(){" + tc.body + "}"
			_, err := collectFeedbackCLIEnvCoverage("fixture.go", src)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

const cliEnvFixtureHeader = cliEnvCoverageHeading + "\n\n|種別|名前|分類|根拠・次の確認|\n|---|---|---|---|\n"
const cliEnvFixtureRow = "|CLI|`fixture`|起動時限定|fixture only|\n"

func TestCLIEnvCoverageTable(t *testing.T) {
	keys, err := parseCLIEnvCoverage(cliEnvFixtureHeader + cliEnvFixtureRow + "\n## 別章\n|ignored|")
	if err != nil || len(keys) != 1 || !keys[cliEnvKey{"CLI", "fixture"}] {
		t.Fatalf("valid row rejected: %v, %v", keys, err)
	}
	for _, tc := range []struct {
		name string
		text string
	}{
		{"missing heading", cliEnvFixtureRow},
		{"no row", cliEnvFixtureHeader},
		{"duplicate key", cliEnvFixtureHeader + cliEnvFixtureRow + cliEnvFixtureRow},
		{"duplicate heading", cliEnvFixtureHeader + cliEnvFixtureRow + "\n" + cliEnvFixtureHeader + cliEnvFixtureRow},
		{"unknown type", cliEnvFixtureHeader + strings.Replace(cliEnvFixtureRow, "CLI", "YAML", 1)},
		{"unknown category", cliEnvFixtureHeader + strings.Replace(cliEnvFixtureRow, "起動時限定", "完了", 1)},
		{"missing evidence", cliEnvFixtureHeader + strings.Replace(cliEnvFixtureRow, "fixture only", "", 1)},
		{"unquoted name", cliEnvFixtureHeader + strings.Replace(cliEnvFixtureRow, "`fixture`", "fixture", 1)},
		{"malformed row", cliEnvFixtureHeader + "|CLI|`fixture`|起動時限定|\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseCLIEnvCoverage(tc.text); err == nil {
				t.Fatal("invalid classification accepted")
			}
		})
	}
}

func TestCLIEnvCoverageComparison(t *testing.T) {
	a := cliEnvKey{"CLI", "old"}
	b := cliEnvKey{"CLI", "new"}
	e := cliEnvKey{"ENV", "new"}
	for _, tc := range []struct {
		name               string
		actual, documented map[cliEnvKey]bool
		want               []string
	}{
		{"exact", map[cliEnvKey]bool{a: true}, map[cliEnvKey]bool{a: true}, nil},
		{"added", map[cliEnvKey]bool{a: true, b: true}, map[cliEnvKey]bool{a: true}, []string{"unclassified", "CLI:new"}},
		{"renamed", map[cliEnvKey]bool{b: true}, map[cliEnvKey]bool{a: true}, []string{"unclassified", "CLI:new", "stale", "CLI:old"}},
		{"removed", map[cliEnvKey]bool{}, map[cliEnvKey]bool{a: true}, []string{"stale", "CLI:old"}},
		{"type distinct", map[cliEnvKey]bool{e: true}, map[cliEnvKey]bool{b: true}, []string{"ENV:new", "CLI:new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := compareCLIEnvCoverage(tc.actual, tc.documented)
			if len(tc.want) == 0 {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			for _, part := range tc.want {
				if err == nil || !strings.Contains(err.Error(), part) {
					t.Fatalf("want error containing %q, got %v", part, err)
				}
			}
		})
	}
}

// CLI/env coverage uses only Go syntax and documentation. No registration is
// executed, and no process environment or secret value is read.
type cliEnvScope struct {
	// Only an explicitly named package-level string literal constant can
	// identify an environment key in this additional source scope.
	envConstant      string
	allowRepeatedEnv bool
}

func collectCLIEnvCoverage(filename, source string) (map[cliEnvKey]bool, error) {
	return collectCLIEnvCoverageScoped(filename, source, cliEnvScope{})
}

func collectCLIEnvCoverageScoped(filename, source string, scope cliEnvScope) (map[cliEnvKey]bool, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, source, parser.SkipObjectResolution)
	if err != nil {
		// Do not include source fragments in failure diagnostics.
		return nil, fmt.Errorf("could not parse scoped Go source %s", filename)
	}
	imports := map[string]string{}
	for _, spec := range f.Imports {
		pkg, err := strconv.Unquote(spec.Path.Value)
		if err != nil || (pkg != "flag" && pkg != "os") {
			continue
		}
		local := pkg
		if spec.Name != nil {
			local = spec.Name.Name
		}
		if local == "." {
			return nil, fmt.Errorf("%s: scoped %s dot import requires coverage review", filename, pkg)
		}
		if local != "_" {
			imports[local] = pkg
		}
	}
	var envConstantDecl *ast.Ident
	var envConstantLiteral *ast.BasicLit
	if scope.envConstant != "" {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, name := range value.Names {
					if name.Name != scope.envConstant {
						continue
					}
					if envConstantDecl != nil || len(value.Names) != 1 || len(value.Values) != 1 {
						return nil, fmt.Errorf("%s: scoped environment constant requires a unique string literal", filename)
					}
					literal, ok := value.Values[0].(*ast.BasicLit)
					if !ok || literal.Kind != token.STRING {
						return nil, fmt.Errorf("%s: scoped environment constant requires a string literal", filename)
					}
					envConstantDecl, envConstantLiteral = name, literal
				}
			}
		}
		if envConstantDecl == nil {
			return nil, fmt.Errorf("%s: scoped environment constant requires a package-level string literal", filename)
		}
	}
	// Keep package selection deterministic without the deprecated parser object
	// resolver: new shadowing of a tracked import or name must receive review.
	var shadowErr error
	checkNames := func(names ...*ast.Ident) {
		for _, id := range names {
			if id != nil && id != envConstantDecl && shadowErr == nil &&
				(imports[id.Name] != "" || (scope.envConstant != "" && id.Name == scope.envConstant)) {
				shadowErr = fmt.Errorf("%s: tracked import alias or environment constant shadow requires coverage review", fset.Position(id.Pos()))
			}
		}
	}
	checkFields := func(fields *ast.FieldList) {
		if fields != nil {
			for _, field := range fields.List {
				checkNames(field.Names...)
			}
		}
	}
	checkExprs := func(exprs ...ast.Expr) {
		for _, expr := range exprs {
			if id, ok := expr.(*ast.Ident); ok {
				checkNames(id)
			}
		}
	}
	ast.Inspect(f, func(node ast.Node) bool {
		if shadowErr != nil {
			return false
		}
		switch n := node.(type) {
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				checkExprs(n.Lhs...)
			}
		case *ast.RangeStmt:
			if n.Tok == token.DEFINE {
				checkExprs(n.Key, n.Value)
			}
		case *ast.ValueSpec:
			checkNames(n.Names...)
		case *ast.TypeSpec:
			checkNames(n.Name)
			checkFields(n.TypeParams)
		case *ast.FuncDecl:
			checkFields(n.Recv)
		case *ast.FuncType:
			checkFields(n.Params)
			checkFields(n.Results)
			checkFields(n.TypeParams)
		}
		return true
	})
	if shadowErr != nil {
		return nil, shadowErr
	}
	// Index direct calls and members. A method reference, alias, or custom
	// FlagSet is deliberately not silently interpreted as direct registration.
	calls := map[*ast.SelectorExpr]*ast.CallExpr{}
	members := map[*ast.SelectorExpr]*ast.SelectorExpr{}
	ast.Inspect(f, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.CallExpr:
			if fun, ok := n.Fun.(*ast.SelectorExpr); ok {
				calls[fun] = n
			}
		case *ast.SelectorExpr:
			if receiver, ok := n.X.(*ast.SelectorExpr); ok {
				members[receiver] = n
			}
		}
		return true
	})
	keys := map[cliEnvKey]bool{}
	var foundErr error
	ast.Inspect(f, func(node ast.Node) bool {
		if foundErr != nil {
			return false
		}
		sel, ok := node.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		receiver, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkg := imports[receiver.Name]
		if pkg != "flag" && pkg != "os" {
			return true
		}
		name := sel.Sel.Name
		position := fset.Position(sel.Pos())
		kind, index := "", 0
		if pkg == "flag" {
			kind = "CLI"
			switch name {
			case "Bool", "BoolFunc", "Duration", "Float64", "Func", "Int", "Int64", "String", "Uint", "Uint64":
				index = 0
			case "BoolVar", "DurationVar", "Float64Var", "IntVar", "Int64Var", "StringVar", "TextVar", "UintVar", "Uint64Var", "Var":
				index = 1
			case "Arg", "Args", "NArg", "NFlag", "Parsed", "Parse", "PrintDefaults", "Set", "Visit", "VisitAll", "Lookup",
				"Usage", "Flag", "Value", "Getter", "ErrorHandling", "ContinueOnError", "ExitOnError", "PanicOnError", "ErrHelp":
				return true
			case "CommandLine":
				if member, ok := members[sel]; ok {
					switch member.Sel.Name {
					case "Usage", "Arg", "Args", "NArg", "NFlag", "Parsed", "Parse", "PrintDefaults", "Set", "Visit", "VisitAll", "Lookup", "Name", "ErrorHandling", "Output", "SetOutput":
						return true
					}
				}
				foundErr = fmt.Errorf("%s: unsupported flag.CommandLine use; classify the new registration mechanism", position)
				return false
			default:
				foundErr = fmt.Errorf("%s: unsupported flag selector %s; review the coverage scope", position, name)
				return false
			}
		} else {
			if name != "Getenv" && name != "LookupEnv" {
				return true
			}
			kind = "ENV"
		}
		call := calls[sel]
		if call == nil {
			foundErr = fmt.Errorf("%s: %s name requires a direct call", position, kind)
			return false
		}
		if index >= len(call.Args) {
			foundErr = fmt.Errorf("%s: %s name requires a non-empty string literal", position, kind)
			return false
		}
		literal, ok := call.Args[index].(*ast.BasicLit)
		if !ok && kind == "ENV" && envConstantLiteral != nil {
			if id, ok := call.Args[index].(*ast.Ident); ok && id.Name == scope.envConstant {
				literal = envConstantLiteral
			}
		}
		if literal == nil || literal.Kind != token.STRING {
			foundErr = fmt.Errorf("%s: %s name requires a non-empty string literal", position, kind)
			return false
		}
		value, err := strconv.Unquote(literal.Value)
		if err != nil || value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t|`") {
			foundErr = fmt.Errorf("%s: %s name requires a supported non-empty string literal", position, kind)
			return false
		}
		key := cliEnvKey{kind, value}
		if keys[key] && !(kind == "ENV" && scope.allowRepeatedEnv) {
			foundErr = fmt.Errorf("%s: duplicate %s name %q", position, kind, value)
			return false
		}
		keys[key] = true
		return true
	})
	if foundErr != nil {
		return nil, foundErr
	}
	return keys, nil
}

func cliEnvCategoryKnown(category string) bool {
	switch category {
	case "起動時限定", "実行モード", "設定元表示要確認", "更新管理", "内部管理", "資格情報外部管理":
		return true
	default:
		return false
	}
}

func parseCLIEnvCoverage(doc string) (map[cliEnvKey]bool, error) {
	keys := map[cliEnvKey]bool{}
	seen, active, header, separator := false, false, false, false
	for _, raw := range strings.Split(doc, "\n") {
		line := strings.TrimSpace(raw)
		if line == cliEnvCoverageHeading {
			if seen {
				return nil, fmt.Errorf("duplicate CLI/env coverage heading")
			}
			seen, active = true, true
			continue
		}
		if !active || line == "" {
			continue
		}
		if strings.HasPrefix(line, "## ") {
			active = false
			continue
		}
		if !header {
			if line != "|種別|名前|分類|根拠・次の確認|" {
				return nil, fmt.Errorf("invalid CLI/env coverage header")
			}
			header = true
			continue
		}
		if !separator {
			if line != "|---|---|---|---|" {
				return nil, fmt.Errorf("invalid CLI/env coverage separator")
			}
			separator = true
			continue
		}
		columns := strings.Split(line, "|")
		if len(columns) != 6 || columns[0] != "" || columns[5] != "" {
			return nil, fmt.Errorf("invalid CLI/env coverage row")
		}
		kind, cell := strings.TrimSpace(columns[1]), strings.TrimSpace(columns[2])
		if kind != "CLI" && kind != "ENV" {
			return nil, fmt.Errorf("unknown CLI/env coverage kind")
		}
		if len(cell) < 3 || cell[0] != '`' || cell[len(cell)-1] != '`' {
			return nil, fmt.Errorf("invalid CLI/env coverage name")
		}
		name := cell[1 : len(cell)-1]
		if strings.ContainsAny(name, "\r\n\t|`") || strings.TrimSpace(name) != name || name == "" {
			return nil, fmt.Errorf("invalid CLI/env coverage name")
		}
		key := cliEnvKey{kind, name}
		if keys[key] {
			return nil, fmt.Errorf("duplicate CLI/env coverage entry %s:%s", kind, name)
		}
		if !cliEnvCategoryKnown(strings.TrimSpace(columns[3])) || strings.TrimSpace(columns[4]) == "" {
			return nil, fmt.Errorf("invalid classification or missing evidence for %s:%s", kind, name)
		}
		keys[key] = true
	}
	if !separator || len(keys) == 0 {
		return nil, fmt.Errorf("missing or empty CLI/env coverage table")
	}
	return keys, nil
}

func compareCLIEnvCoverage(actual, documented map[cliEnvKey]bool) error {
	var missing, stale []string
	for key := range actual {
		if !documented[key] {
			missing = append(missing, key.kind+":"+key.name)
		}
	}
	for key := range documented {
		if !actual[key] {
			stale = append(stale, key.kind+":"+key.name)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 || len(stale) > 0 {
		return fmt.Errorf("scoped CLI/env entries %d; classifications %d; unclassified: %v; stale: %v", len(actual), len(documented), missing, stale)
	}
	return nil
}
