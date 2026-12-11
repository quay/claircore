-- Concurrent updaters can share new aliases. Insert shared keys in the same order
-- even when the feeds list them in opposite orders.
WITH
  aliases AS (
    SELECT
      a.namespace,
      a.name
    FROM
      _claircore_vuln_stage AS stage
      CROSS JOIN LATERAL unnest(stage.alias_spaces, stage.alias_names) AS a (namespace, name)
    UNION
    SELECT
      self_space AS namespace,
      self_name AS name
    FROM
      _claircore_vuln_stage
    WHERE
      self_space IS NOT NULL
  )
INSERT INTO
  alias (namespace, name)
SELECT
  alias_namespace.id,
  aliases.name
FROM
  aliases
  JOIN alias_namespace ON alias_namespace.namespace = aliases.namespace
ORDER BY
  aliases.namespace,
  aliases.name
ON CONFLICT (namespace, name) DO NOTHING;
