// Command import-trivy imports an explicitly selected local Trivy JSON report.
// It does not run a scanner, load application configuration, or start services.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/trivyartifact"
	"github.com/g-kari/dependabot-alert-notice/internal/trivyingest"
)

const usage = `Usage: import-trivy --input PATH|- --scope ACCOUNT --observed-at RFC3339 [--db PATH | --dry-run] [--run-id UUID]
       import-trivy --input PATH|- --scope ACCOUNT --ci-manifest PATH --ci-expected PATH [--db PATH | --dry-run]

Offline import only. Reads at most 10 MiB of local Trivy JSON.
--input and --scope must be explicit.
--db explicitly selects a SQLite file that may be created or migrated; back it up first.
--dry-run validates and normalizes without opening any database.
Local mode requires --observed-at. Without --run-id the UUID binds scope and report bytes.
CI replay requires a sidecar and an independently trusted verification record (8 KiB each).
CI identity determines the UUID and observation time. No producer authentication is performed.
`

type options struct {
	input      string
	scope      string
	database   string
	runID      string
	observedAt time.Time
	ciManifest string
	ciExpected string
	dryRun     bool
}

type summary struct {
	RunID        string `json:"run_id"`
	Findings     int    `json:"findings"`
	Observations int    `json:"observations"`
	Replay       bool   `json:"replay"`
	DryRun       bool   `json:"dry_run"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseOptions(args)
	if errors.Is(err, flag.ErrHelp) {
		if _, err := io.WriteString(stdout, usage); err != nil {
			_, _ = io.WriteString(stderr, "cannot write command help\n")
			return 1
		}
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}

	ingestRun, items, err := prepareImport(opts, stdin)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	out := summary{RunID: ingestRun.ID, DryRun: opts.dryRun}
	if opts.dryRun {
		findings, observations := make(map[string]struct{}), make(map[string]struct{})
		for _, item := range items {
			findings[item.Finding.ID] = struct{}{}
			observations[item.Observation.ID] = struct{}{}
		}
		out.Findings, out.Observations = len(findings), len(observations)
	} else {
		// The parser must finish before this call: opening a Store can migrate
		// the explicitly selected file, even when the import later conflicts.
		s, err := store.NewWithPath(opts.database)
		if err != nil {
			_, _ = io.WriteString(stderr, "cannot open or migrate the explicitly selected database\n")
			return 1
		}
		result, importErr := s.ImportSecurityFindings(context.Background(), ingestRun, items)
		closeErr := s.Close()
		if opts.ciExpected != "" && errors.Is(importErr, store.ErrIngestConflict) {
			_, _ = io.WriteString(stderr, "cannot import CI report: run ID conflict with stored receipt\n")
			return 1
		}
		if importErr != nil {
			_, _ = io.WriteString(stderr, "cannot import report: validation, database operation, or run ID conflict failed\n")
			return 1
		}
		if closeErr != nil {
			_, _ = io.WriteString(stderr, "import committed, but database close failed; verify the run ID before retrying\n")
			return 1
		}
		out.Findings, out.Observations, out.Replay = result.Findings, result.Observations, result.Replay
	}
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		_, _ = io.WriteString(stderr, "cannot write result summary; verify the run ID before retrying an import\n")
		return 1
	}
	return 0
}

func prepareImport(opts options, stdin io.Reader) (model.IngestRun, []model.SecurityFinding, error) {
	var expected trivyartifact.Expected
	var manifest []byte
	if opts.ciExpected != "" {
		record, err := readInput(opts.ciExpected, nil, trivyartifact.MaxManifestBytes)
		if err != nil {
			return model.IngestRun{}, nil, fmt.Errorf("read CI expectation: %w", err)
		}
		expected, err = trivyartifact.ParseExpected(record)
		if err != nil {
			return model.IngestRun{}, nil, fmt.Errorf("check CI expectation: %w", err)
		}
		manifest, err = readInput(opts.ciManifest, nil, trivyartifact.MaxManifestBytes)
		if err != nil {
			return model.IngestRun{}, nil, fmt.Errorf("read CI manifest: %w", err)
		}
	}
	report, err := readInput(opts.input, stdin, trivyartifact.MaxReportBytes)
	if err != nil {
		return model.IngestRun{}, nil, err
	}
	if opts.ciExpected != "" {
		// Import the already verified batch. Never reopen the report or fall
		// back to the local run identity when CI verification fails.
		run, items, err := trivyingest.Prepare(opts.scope, expected, manifest, report)
		if err != nil {
			message := "CI verification or Trivy report validation failed"
			// Only a report-stage rejection can produce a format hint.
			// Missing or oversized reports have no hint; other report
			// envelope errors occur after the existing receipt/hash check.
			if errors.Is(err, trivyartifact.ErrReport) {
				message += trivyartifact.UnsupportedReportHint(report)
			}
			return model.IngestRun{}, nil, errors.New(message)
		}
		return run, items, nil
	}
	if opts.runID == "" {
		opts.runID = reportRunID(opts.scope, report)
	}
	items, err := adapter.ParseTrivyJSON(bytes.NewReader(report), adapter.TrivyOptions{
		Scope: opts.scope, RunID: opts.runID, ObservedAt: opts.observedAt,
	})
	if err != nil {
		return model.IngestRun{}, nil, errors.New("input validation failed: invalid or unsupported Trivy JSON" + trivyartifact.UnsupportedReportHint(report))
	}
	at := opts.observedAt
	digest := sha256.Sum256(report)
	ingestRun := model.IngestRun{
		ID: opts.runID, Connector: "trivy", Scope: opts.scope,
		StartedAt: at, FinishedAt: &at, Result: model.IngestResultSuccess,
		Coverage: model.IngestCoveragePartial, Cursor: "sha256:" + hex.EncodeToString(digest[:]),
	}
	if err := store.ValidateSecurityImport(ingestRun, items); err != nil {
		return model.IngestRun{}, nil, errors.New("normalized report validation failed")
	}
	return ingestRun, items, nil
}

func parseOptions(args []string) (options, error) {
	var opts options
	var observedAt string
	flags := flag.NewFlagSet("import-trivy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.input, "input", "", "explicit local JSON file, or - for stdin")
	flags.StringVar(&opts.scope, "scope", "", "explicit source-account scope")
	flags.StringVar(&observedAt, "observed-at", "", "explicit RFC3339 observation timestamp")
	flags.StringVar(&opts.database, "db", "", "explicit SQLite file path")
	flags.StringVar(&opts.runID, "run-id", "", "optional stable UUID")
	flags.StringVar(&opts.ciManifest, "ci-manifest", "", "local Trivy CI sidecar")
	flags.StringVar(&opts.ciExpected, "ci-expected", "", "separately trusted local CI verification record")
	flags.BoolVar(&opts.dryRun, "dry-run", false, "validate without opening a database")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, flag.ErrHelp
		}
		return opts, errors.New("invalid flags; use --help for command usage")
	}
	if flags.NArg() != 0 {
		return opts, errors.New("unexpected positional arguments; use --help for command usage")
	}
	if opts.input == "" || (opts.input != "-" && !localPath(opts.input)) {
		return opts, errors.New("--input requires an explicit local file path or - for stdin")
	}
	if opts.scope == "" || len(opts.scope) > 256 || strings.TrimSpace(opts.scope) != opts.scope || !utf8.ValidString(opts.scope) || strings.ContainsFunc(opts.scope, func(r rune) bool {
		return r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) {
		return opts, errors.New("--scope requires a nonempty source-account scope of at most 256 bytes without control or format characters")
	}
	set := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["ci-manifest"] || set["ci-expected"] {
		if set["observed-at"] || set["run-id"] {
			return opts, errors.New("CI replay does not accept --observed-at or --run-id")
		}
		for _, path := range []string{opts.ciManifest, opts.ciExpected} {
			if path == "" || path == "-" || !localPath(path) {
				return opts, errors.New("CI replay requires both --ci-manifest and --ci-expected as local file paths")
			}
		}
	} else {
		at, err := time.Parse(time.RFC3339, observedAt)
		if err != nil || at.IsZero() {
			return opts, errors.New("--observed-at requires an explicit, nonzero RFC3339 timestamp")
		}
		opts.observedAt = at.UTC()
		if set["run-id"] {
			if !validUUID(opts.runID) {
				return opts, errors.New("--run-id requires a canonical UUID")
			}
			opts.runID = strings.ToLower(opts.runID)
		}
	}
	if !opts.dryRun {
		if opts.database == "" || !localPath(opts.database) || opts.database == ":memory:" || strings.ContainsAny(opts.database, "?#") {
			return opts, errors.New("--db requires an explicit local SQLite file path unless --dry-run is used")
		}
		absolute, err := filepath.Abs(opts.database)
		if err != nil {
			return opts, errors.New("cannot resolve explicitly selected database path")
		}
		opts.database = absolute
	}
	return opts, nil
}

func localPath(path string) bool {
	// Windows treats either slash as a separator. Reject UNC, mixed-separator
	// and device namespace paths before Stat/Open can initiate SMB access.
	if len(path) >= 2 && strings.ContainsRune("/\\", rune(path[0])) && strings.ContainsRune("/\\", rune(path[1])) {
		return false
	}
	if strings.IndexByte(path, 0) >= 0 {
		return false
	}
	colon := strings.IndexByte(path, ':')
	if colon < 0 {
		return true
	}
	// Preserve Windows drive paths without accepting URI or SQLite DSN input.
	if colon == 1 && len(path) > 2 && (path[2] == '/' || path[2] == '\\') && ((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z')) {
		return true
	}
	for _, c := range path[:colon] {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
			return true
		}
	}
	return false
}

func validUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func readInput(path string, stdin io.Reader, limit int64) ([]byte, error) {
	reader := stdin
	var file *os.File
	if path != "-" {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("cannot read input: expected an accessible regular local file")
		}
		file, err = os.Open(path)
		if err != nil {
			return nil, errors.New("cannot open explicitly selected input file")
		}
		info, err = file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			_ = file.Close()
			return nil, errors.New("cannot read input: expected an accessible regular local file")
		}
		reader = file
	}
	if reader == nil {
		return nil, errors.New("cannot read input: stdin is unavailable")
	}
	body, readErr := io.ReadAll(io.LimitReader(reader, limit+1))
	var closeErr error
	if file != nil {
		closeErr = file.Close()
	}
	if readErr != nil {
		return nil, errors.New("cannot read input")
	}
	if closeErr != nil {
		return nil, errors.New("cannot close input file after reading")
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("input exceeds the %d byte limit", limit)
	}
	return body, nil
}

func reportRunID(scope string, report []byte) string {
	h := sha256.New()
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(scope)))
	_, _ = h.Write(length[:])
	_, _ = io.WriteString(h, scope)
	_, _ = h.Write(report)
	id := h.Sum(nil)[:16]
	// Version 8 identifies this application's deterministic SHA-256 UUID.
	id[6] = (id[6] & 0x0f) | 0x80
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}
