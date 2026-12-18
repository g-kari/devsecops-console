package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// This opt-in measurement always creates fresh temporary databases. Compare
// exactly the same history and SQL with and without the three range indexes.
func TestDailyTrendPerformance(t *testing.T) {
	if os.Getenv("K285_SYNTHETIC") != "1" {
		t.Skip("set K285_SYNTHETIC=1 for the large temporary SQLite measurement")
	}
	for _, name := range []string{"baseline", "indexed"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "synthetic.db")
			s, err := NewWithPath(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			if name == "baseline" {
				if _, err := s.db.Exec("DROP INDEX observations_daily; DROP INDEX events_daily; DROP INDEX ingest_runs_daily"); err != nil {
					t.Fatal(err)
				}
			}
			started := time.Now()
			if _, err := s.db.Exec(trendSyntheticSQL); err != nil {
				t.Fatal(err)
			}
			load := time.Since(started)
			stat, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			q := TrendQuery{Source: "dependabot", Start: at, End: at.AddDate(0, 0, 7)}
			var elapsed []time.Duration
			var allocated uint64
			for i := range 21 {
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				started = time.Now()
				days, err := s.QuerySecurityTrends(t.Context(), q)
				took := time.Since(started)
				runtime.ReadMemStats(&after)
				if err != nil || len(days) != 7 || days[0].Observed != 10000 || days[0].New != 10000 || days[1].ObservedResolutions != 10000 || days[0].Open != 2000 || days[1].Scopes != 100 || days[1].FullReceipts != 100 {
					t.Fatalf("trend results %+v, err=%v", days, err)
				}
				if i > 0 {
					elapsed = append(elapsed, took)
					allocated = max(allocated, after.TotalAlloc-before.TotalAlloc)
				}
			}
			slices.Sort(elapsed)
			q.Start, q.End = at.AddDate(0, 0, -3), at
			started = time.Now()
			days, err := s.QuerySecurityTrends(t.Context(), q)
			if !errors.Is(err, ErrTrendLimit) || days != nil {
				t.Fatalf("expected bounded overflow: %+v %v", days, err)
			}
			t.Logf("size=%d load=%s p50=%s p95=%s max=%s maxAllocated=%d overflow=%s", stat.Size(), load, elapsed[9], elapsed[18], elapsed[19], allocated, time.Since(started))
		})
	}
}

// The two batches deliberately share one timestamp per batch. This catches
// an accidental scan of all same-second observations on each creation.
const trendSyntheticSQL = `
BEGIN;
CREATE TEMP TABLE seq AS WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100000)
 SELECT i,printf('f%06d',i) AS id, CASE WHEN i<=10000 THEN '2026-12-01' ELSE '2026-11-28' END AS day1,
 CASE WHEN i<=10000 THEN '2026-12-02' ELSE '2026-11-29' END AS day2 FROM n;
INSERT INTO assets SELECT 'a'||i,'repository','github','example','','example/repo'||i,'','','{}' FROM seq WHERE i<=100;
INSERT INTO findings SELECT id,'vulnerability','a'||(i%100+1),id,'high','new','resolved',
 day1||'T00:00:00Z',day2||'T00:00:00Z','fixed','{}' FROM seq;
INSERT INTO ingest_runs(id,connector,scope,started_at,finished_at,result,coverage,body_json)
 SELECT 'r1-'||id,'dependabot','example/repo'||(i%100+1),day1||'T00:00:00Z',day1||'T01:00:00Z','success','full','{}' FROM seq WHERE i<=100 OR i>10000
 UNION ALL SELECT 'r2-'||id,'dependabot','example/repo'||(i%100+1),day2||'T00:00:00Z',day2||'T01:00:00Z','success','full','{}' FROM seq WHERE i<=100 OR i>10000;
INSERT INTO dependabot_run_origins SELECT id,'attempt' FROM ingest_runs;
INSERT INTO observations SELECT 'o1-'||id,'dependabot','example',id,id,'r1-'||printf('f%06d',CASE WHEN i>10000 THEN i ELSE (i-1)%100+1 END),'',
 day1||'T00:00:00Z','open','{"observed_source_status":"active"}' FROM seq
 UNION ALL SELECT 'o2-'||id,'dependabot','example',id,id,'r2-'||printf('f%06d',CASE WHEN i>10000 THEN i ELSE (i-1)%100+1 END),'',
 day2||'T00:00:00Z','fixed','{"observed_source_status":"resolved"}' FROM seq;
INSERT INTO events SELECT 'e1-'||id,id,'finding.created','dependabot',day1||'T00:00:00Z','','open','{}' FROM seq
 UNION ALL SELECT 'e2-'||id,id,'finding.source_status_changed','dependabot',day2||'T00:00:00Z','open','fixed',
 json_object('observation_id','o2-'||id,'ingest_run_id','r2-'||printf('f%06d',CASE WHEN i>10000 THEN i ELSE (i-1)%100+1 END),
 'previous_source_status','active','next_source_status','resolved') FROM seq;
INSERT INTO investigation_revisions SELECT id,1,'{"at":"2026-11-29T00:00:00Z","due":"2026-12-03T00:00:00Z","status":"new"}'
 FROM seq WHERE i<=2000;
COMMIT;`
