-- Join by hash to recover IDs for both new rows and rows skipped by ON CONFLICT.
INSERT INTO
  uo_vuln (uo, vuln)
SELECT DISTINCT
  $1::bigint,
  vuln.id
FROM
  _claircore_vuln_stage AS stage
  JOIN vuln USING (hash_kind, hash)
ORDER BY
  vuln.id
ON CONFLICT DO NOTHING;
