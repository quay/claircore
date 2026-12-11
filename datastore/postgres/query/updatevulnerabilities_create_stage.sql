CREATE TEMP TABLE _claircore_vuln_stage ON
COMMIT
DROP AS
SELECT
  0::bigint AS ordinal,
  vuln.*,
  ARRAY[]::text[] AS alias_spaces,
  ARRAY[]::text[] AS alias_names,
  NULL::text AS self_space,
  NULL::text AS self_name
FROM
  vuln
WITH
  NO DATA;
