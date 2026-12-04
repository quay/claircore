INSERT INTO
  uo_vuln (uo, vuln)
SELECT
  $1,
  uv.vuln
FROM
  latest_update_operations AS latest
  JOIN uo_vuln AS uv ON uv.uo = latest.id
  JOIN vuln AS v ON v.id = uv.vuln
WHERE
  latest.updater = $2
  AND latest.kind = 'vulnerability'
  AND v.updater = $2
  AND NOT EXISTS (
    SELECT
      1
    FROM
      unnest($3::text[]) AS excluded (name)
    WHERE
      excluded.name = v.name
  )
ON CONFLICT DO NOTHING;
