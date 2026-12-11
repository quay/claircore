INSERT INTO
  alias_namespace (namespace)
SELECT
  namespace
FROM
  (
    SELECT
      a.namespace
    FROM
      _claircore_vuln_stage AS stage
      CROSS JOIN LATERAL unnest(stage.alias_spaces) AS a (namespace)
    UNION
    SELECT
      self_space AS namespace
    FROM
      _claircore_vuln_stage
    WHERE
      self_space IS NOT NULL
  ) AS namespaces
ORDER BY
  namespace
ON CONFLICT (namespace) DO NOTHING;
