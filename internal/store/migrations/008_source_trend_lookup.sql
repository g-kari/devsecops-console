-- Index only source lifecycle events; do not rewrite retained evidence.
CREATE INDEX IF NOT EXISTS events_source_trend_lookup
    ON events(entity_id,actor,timestamp)
 WHERE event_type='finding.source_status_changed';
