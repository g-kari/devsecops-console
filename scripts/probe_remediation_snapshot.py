#!/usr/bin/env python3
"""Synthetic read-side contract probe using the checked-in SQLite migration.

This is not runtime code. No real database, network, provider, or credentials.
"""
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import re
import sqlite3
import sys
import tempfile
import unittest


SCHEMA = None
SCHEMA_SHA256 = "eafc1a9cf2438975b0d6f498d91b5e85e5537eabc4537402563459852e3e7f19"
TS = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")
BASE = "2099-06-01T12:00:"
SQL = """
SELECT f.id, a.id AS asset, a.environment,
       json_extract(f.body_json, '$.package_ecosystem') AS ecosystem,
       json_extract(f.body_json, '$.package_name') AS package,
       json_extract(f.body_json, '$.installed_version') AS installed,
       json_extract(f.body_json, '$.fixed_version') AS fixed,
       o.id AS observation, o.source, o.account, o.observed_at,
       r.id AS run, r.connector, r.scope, r.result, r.coverage,
       r.started_at, r.finished_at
FROM findings f JOIN assets a ON a.id=f.asset_id
LEFT JOIN observations o ON o.finding_id=f.id
LEFT JOIN ingest_runs r ON r.id=o.ingest_run_id
WHERE f.category='vulnerability'
  AND a.id IN (SELECT value FROM json_each(?))
ORDER BY f.id, o.id
LIMIT ?
"""


def nanos(value):
    match = TS.fullmatch(value or "")
    if not match:
        return None
    try:
        instant = datetime.fromisoformat(match[1]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(instant.timestamp()) * 10**9 + int((match[2] or "").ljust(9, "0"))


def grouped(db, allow_assets, scope_by_source_account, *, at, offset=0,
            limit=20, cap=100, max_age_ns=86400 * 10**9):
    """Fixture-only projection. allow_assets and scope map are trusted fixture inputs."""
    if not 1 <= limit <= 100 or offset < 0 or not 1 <= cap <= 1000:
        raise ValueError("bounds")
    at_ns = nanos(at)
    if at_ns is None:
        raise ValueError("as_of")
    rows = db.execute(SQL, (json.dumps(sorted(set(allow_assets))), cap + 1)).fetchall()
    if len(rows) > cap:
        raise ValueError("input exceeds probe bound")
    findings = defaultdict(list)
    for row in rows:
        findings[row["id"]].append(row)
    groups = defaultdict(list)
    for identity, observations in findings.items():
        row = observations[0]
        key = tuple(row[k] for k in ("asset", "environment", "ecosystem",
                                     "package", "installed", "fixed"))
        observed = [(nanos(o["observed_at"]), o) for o in observations if o["observation"]]
        source = None
        reason = "groupable"
        if not all(isinstance(value, str) and value.strip() for value in key):
            reason = "missing_fields"
        elif not observed:
            reason = "missing_observation"
        elif any(t is None for t, _ in observed):
            reason = "invalid_observation_time"
        else:
            latest = max(t for t, _ in observed)
            recent = [o for t, o in observed if t == latest]
            if len(recent) != 1:
                reason = "ambiguous_observation"
            else:
                item = recent[0]
                source = item["source"]
                begin, end = nanos(item["started_at"]), nanos(item["finished_at"])
                known = scope_by_source_account.get((source, item["account"]))
                if not item["run"] or not known or known != (item["connector"], item["scope"]):
                    reason = "unverified_run_scope"
                elif not (0 <= at_ns - latest <= max_age_ns):
                    reason = "outside_freshness"
                elif begin is None or end is None or not (begin <= latest <= end <= at_ns):
                    reason = "invalid_run_time"
                elif item["result"] != "success" or item["coverage"] != "full":
                    reason = "incomplete_run"
        bucket = ("group",) + key if reason == "groupable" else ("single", identity)
        groups[bucket].append((identity, source, reason))
    ordered = [sorted(groups[k]) for k in sorted(groups)]
    return {"candidate_count": len(ordered), "groups": ordered[offset:offset + limit]}


class Probe(unittest.TestCase):
    trusted = {("alpha", "fixture"): ("alpha", "fixture/alpha"),
               ("beta", "fixture"): ("beta", "fixture/beta")}
    at = BASE + "59Z"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.file = Path(self.temp.name, "fixture.db")
        self.write = sqlite3.connect(self.file, isolation_level=None)
        self.addCleanup(self.write.close)
        self.write.execute("PRAGMA journal_mode=WAL")
        self.write.execute("PRAGMA foreign_keys=ON")
        schema = SCHEMA.read_bytes()
        if hashlib.sha256(schema).hexdigest() != SCHEMA_SHA256:
            raise ValueError("probe schema hash did not match the reviewed migration")
        self.write.executescript(schema.decode("utf-8"))
        self.view = sqlite3.connect(self.file.as_uri() + "?mode=ro", uri=True,
                                    isolation_level=None)
        self.addCleanup(self.view.close)
        self.view.row_factory = sqlite3.Row
        self.view.execute("PRAGMA query_only=ON")
        self.addCleanup(lambda: self.view.rollback() if self.view.in_transaction else None)

    def finding(self, identity, *, asset="fixture-a", environment="fixture-env",
                fixed="2", installed="1"):
        self.write.execute(
            "INSERT OR IGNORE INTO assets VALUES(?,?,?,?,?,?,?,?,?)",
            (asset, "repository", "fixture", "fixture", "fixture", asset, environment, "",
             "{}"),
        )
        body = {"package_ecosystem": "npm", "package_name": "fictional",
                "installed_version": installed, "fixed_version": fixed}
        self.write.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (identity, "vulnerability", asset, "synthetic", "high", "new",
                            "active", self.at, self.at, "fixture-fingerprint", json.dumps(body)))

    def observation(self, finding, oid, *, source="alpha", observed=BASE + "05Z",
                    result="success", coverage="full", scope=None, end=BASE + "10Z"):
        rid = "fixture-run-" + oid
        self.write.execute("INSERT INTO ingest_runs VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (rid, source, scope or f"fixture/{source}", BASE + "01Z",
                            end, result, coverage, "", "", "{}"))
        self.write.execute("INSERT INTO observations VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (oid, source, "fixture", oid, finding, rid, "dummy-do-not-project",
                            observed, "fixture-fingerprint", "{}"))

    def project(self, *, assets=("fixture-a", "fixture-b"), **kwargs):
        return grouped(self.view, assets, self.trusted, at=self.at, **kwargs)

    def reason(self, **kwargs):
        return self.project(**kwargs)["groups"][0][0][2]

    def test_match_two_sources_by_asset_and_version(self):
        for identity, source in (("f1", "alpha"), ("f2", "beta")):
            self.finding(identity)
            self.observation(identity, identity, source=source)
        self.assertEqual(self.project(), {"candidate_count": 1,
                         "groups": [[("f1", "alpha", "groupable"),
                                     ("f2", "beta", "groupable")]]})

    def test_distinct_asset_and_fixed_version_do_not_combine(self):
        for ident, asset, fixed in (("f1", "fixture-a", "2"), ("f2", "fixture-b", "2"),
                                    ("f3", "fixture-a", "3")):
            self.finding(ident, asset=asset, fixed=fixed)
            self.observation(ident, ident)
        self.assertEqual(3, self.project()["candidate_count"])

    def test_no_fallback_from_new_partial_to_old_full(self):
        self.finding("f")
        self.observation("f", "old")
        self.observation("f", "new", observed=BASE + "06Z", coverage="partial")
        self.assertEqual("incomplete_run", self.reason())

    def test_scope_not_inferred_from_connector(self):
        self.finding("f")
        self.observation("f", "ob", scope="fixture/unrelated")
        self.assertEqual("unverified_run_scope", self.reason())

    def test_nanosecond_order_not_text_or_millisecond_order(self):
        self.finding("f")
        old, new = BASE + "05Z", BASE + "05.000000001Z"
        self.assertLess(new, old)  # SQLite textual order in the opposite direction.
        self.assertGreater(nanos(new), nanos(old))
        self.observation("f", "o1", observed=old)
        self.observation("f", "o2", observed=new, coverage="partial")
        self.assertEqual("incomplete_run", self.reason())

    def test_equal_latest_observations_remain_ambiguous(self):
        self.finding("f")
        self.observation("f", "o1")
        self.observation("f", "o2", source="beta")
        self.assertEqual("ambiguous_observation", self.reason())

    def test_missing_observation_does_not_become_groupable(self):
        self.finding("f")
        self.assertEqual("missing_observation", self.reason())

    def test_malformed_clock_fails_closed(self):
        self.finding("f")
        self.observation("f", "o", observed="bad")
        self.assertEqual("invalid_observation_time", self.reason())

    def test_scope_before_count_and_paging(self):
        for ident, asset in (("f1", "fixture-a"), ("f2", "fixture-b")):
            self.finding(ident, asset=asset)
            self.observation(ident, ident)
        self.assertEqual(1, self.project(assets=("fixture-a",), limit=1)["candidate_count"])
        self.assertNotIn("f2", repr(self.project(assets=("fixture-a",))))
        self.assertEqual([], self.project(assets=("fixture-a",), limit=1, offset=1)["groups"])
        self.assertEqual(0, self.project(assets=())["candidate_count"])

    def test_view_is_read_only_and_no_raw_ref_in_projection(self):
        self.finding("f")
        self.observation("f", "o")
        old = self.write.execute("SELECT raw_ref FROM observations").fetchone()
        self.assertNotIn("dummy-do-not-project", json.dumps(self.project()))
        with self.assertRaises(sqlite3.OperationalError):
            self.view.execute("DELETE FROM observations")
        self.assertEqual(old, self.write.execute("SELECT raw_ref FROM observations").fetchone())

    def test_reader_snapshot_does_not_see_concurrent_commit_until_next_transaction(self):
        self.finding("f")
        self.observation("f", "o1")
        self.view.execute("BEGIN")
        first = self.project()
        self.observation("f", "o2", observed=BASE + "06Z", coverage="partial")
        self.assertEqual(first, self.project())
        self.view.execute("COMMIT")
        self.assertEqual("incomplete_run", self.reason())

    def test_cutoff_and_incomplete_input_are_not_success(self):
        self.finding("f")
        self.observation("f", "o1")
        self.assertEqual("outside_freshness", self.reason(max_age_ns=1))
        self.observation("f", "o2", observed=BASE + "06Z")
        with self.assertRaisesRegex(ValueError, "exceeds probe bound"):
            self.project(cap=1)


if __name__ == "__main__":
    SCHEMA = (Path(sys.argv.pop(1)) if len(sys.argv) > 1 else
              Path(__file__).resolve().parents[1] / "internal/store/migrations/002_security.sql")
    unittest.main(verbosity=2)
