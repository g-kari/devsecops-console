// Command import-sbom checks a local CycloneDX inventory or advisory snapshot
// against an independently specified distribution. It never runs a scanner.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"modernc.org/sqlite"
)

const usage = `Usage: import-sbom --asset NAME --build NUMBER --artifact sha256:HEX
  (--db LOCAL_PATH | --dry-run) --kind sbom|feed --observed-at RFC3339
  --status complete|partial|missing|failed
  or --db LOCAL_PATH (--current | --history [--offset N])

Reads one bounded JSON document on stdin (empty for missing or failed).
An import may create or migrate the selected SQLite file. Back it up first.
Read modes never migrate. Dry run validates the input without reading a DB.
`

func main() {
	if err := execute(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execute(args []string, in io.Reader, out io.Writer) error {
	var req adapter.SBOMRequest
	fs := flag.NewFlagSet("import-sbom", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&req.Target.Asset, "asset", "", "")
	fs.StringVar(&req.Target.Build, "build", "", "")
	fs.StringVar(&req.Target.Artifact, "artifact", "", "")
	fs.StringVar(&req.Kind, "kind", "", "")
	fs.StringVar(&req.Status, "status", "", "")
	clock := fs.String("observed-at", "", "")
	path := fs.String("db", "", "")
	dry := fs.Bool("dry-run", false, "")
	current := fs.Bool("current", false, "")
	history := fs.Bool("history", false, "")
	offset := fs.Int("offset", 0, "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err := io.WriteString(out, usage)
		return err
	} else if err != nil || fs.NArg() != 0 {
		return errors.New("invalid flags, see --help")
	}
	if _, err := req.Target.Scope(); err != nil {
		return err
	}
	// An explicitly supplied empty value or zero still selects an operation's
	// option. Check presence instead of allowing conflicting controls to vanish.
	supplied := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { supplied[f.Name] = true })
	read := *current || *history
	if (*current && *history) || (supplied["offset"] && !*history) || (*dry && (read || supplied["db"])) ||
		(read && (supplied["kind"] || supplied["status"] || supplied["observed-at"])) {
		return errors.New("select exactly one operation, see --help")
	}
	if !*dry && strings.TrimSpace(*path) == "" {
		return errors.New("--db requires an explicit local SQLite file path unless --dry-run is used")
	}
	var raw []byte
	if !read {
		at, err := time.Parse(time.RFC3339Nano, *clock)
		if err != nil {
			return errors.New("invalid observation time")
		}
		req.ObservedAt = at
		raw, err = io.ReadAll(io.LimitReader(in, adapter.MaxSBOMBytes+1))
		if err != nil {
			return errors.New("cannot read local input")
		}
		// Validate before opening a path which could create or migrate a DB.
		update, err := adapter.ParseSBOMUpdate(req, raw)
		if err != nil {
			return err
		}
		if *dry {
			return json.NewEncoder(out).Encode(update)
		}
	}
	db, err := openLocal(*path, read)
	if err != nil {
		message := "cannot open explicitly selected local database"
		if stage := store.SchemaMigrationStage(err); stage != "" {
			message += " (" + stage + ")"
		}
		return databaseError(message, err)
	}
	var result any
	ctx := context.Background()
	switch {
	case *history:
		result, err = db.QuerySBOMHistory(ctx, req.Target, 10, *offset)
	case *current:
		result, err = db.QuerySBOMCurrent(ctx, req.Target)
	default:
		result, err = db.ImportSBOM(ctx, req, raw)
	}
	closeErr := db.Close()
	if errors.Is(err, store.ErrIngestConflict) {
		return store.ErrIngestConflict
	}
	if err != nil || closeErr != nil {
		return databaseError("SBOM operation or database close failed, verify history before retrying", errors.Join(err, closeErr))
	}
	return json.NewEncoder(out).Encode(result)
}

// Use the driver's static primary result description. The original message
// can contain a local path, schema text or data from the input file.
func databaseError(message string, err error) error {
	var cause *sqlite.Error
	if errors.As(err, &cause) {
		if description, ok := sqlite.ErrorCodeString[cause.Code()&0xff]; ok {
			return fmt.Errorf("%s: %s", message, description)
		}
	}
	return errors.New(message)
}

func openLocal(path string, read bool) (*store.Store, error) {
	slash := strings.ReplaceAll(path, `\`, "/")
	if strings.TrimSpace(path) == "" || strings.HasPrefix(slash, "//") || strings.ContainsAny(strings.TrimPrefix(path, filepath.VolumeName(path)), ":?#\x00") {
		return nil, errors.New("expected a local SQLite file")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite file: %w", err)
	}
	if read {
		return store.OpenConsoleStore(absolute, true)
	}
	// Wait only for transient SQLite contention. Reserve the writer before
	// reading the prior receipt so concurrent imports cannot both decide to
	// insert it. The timeout is local to this connection, in milliseconds.
	return store.NewWithPath(localWriterDSN(absolute))
}

func localWriterDSN(absolute string) string {
	return absolute + "?_busy_timeout=2000&_txlock=immediate"
}
