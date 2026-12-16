-- Match securityTimeDescending, including its UTC fractional-second padding.
-- The last two columns break timestamp ties and cover the source projection.
CREATE INDEX IF NOT EXISTS observations_latest_finding ON observations(
 finding_id,
 substr(observed_at,1,19) DESC,
 substr(replace(substr(observed_at,21),'Z','') || '000000000',1,9) DESC,
 id DESC,
 source
);
